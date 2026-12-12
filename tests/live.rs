// SPDX-License-Identifier: GPL-3.0-or-later
//! The app server against a real XMPP server: a user registers and enables
//! push, goes offline, gets a message, and the endpoint receives an
//! encrypted wake-up, signed with the key the app server advertises; a
//! burst of messages wakes it once; a gone endpoint ends the registration.
//!
//! Needs an ejabberd like Conflux's test server (see the README): users
//! made through its HTTP API, `mod_push`, and a component listener for
//! `push.localhost` with the secret `conflux-test`. Run with
//! `SSL_CERT_FILE=<test CA> CONFLUX_PUSH_TEST_XMPP=127.0.0.1:5222 cargo test
//! --test live -- --ignored`.

use std::process::{Child, Command};
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::Duration;

use aws_lc_rs::agreement::{ECDH_P256, PrivateKey};
use aws_lc_rs::encoding::{AsBigEndian as _, EcPrivateKeyBin};
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use tokio_rustls::rustls::pki_types::pem::PemObject as _;
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName};
use tokio_rustls::rustls::{ClientConfig, RootCertStore};
use tokio_xmpp::jid::BareJid;

const DOMAIN: &str = "localhost";
const APP_SERVER: &str = "push.localhost";
const PASSWORD: &str = "conflux-push-test";
const WAIT: Duration = Duration::from_secs(20);

fn server() -> Option<String> {
    std::env::var("CONFLUX_PUSH_TEST_XMPP").ok()
}

async fn register_user(prefix: &str) -> BareJid {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let user = format!("{prefix}{nanos:x}");
    let response = reqwest::Client::new()
        .post("https://localhost:5443/api/register")
        .header("content-type", "application/json")
        .body(format!(
            r#"{{"user":"{user}","host":"{DOMAIN}","password":"{PASSWORD}"}}"#
        ))
        .send()
        .await
        .unwrap();
    assert!(
        response.status().is_success(),
        "{:?}",
        response.text().await
    );
    BareJid::new(&format!("{user}@{DOMAIN}")).unwrap()
}

/// A signed-in user, speaking raw XML: enough to register, enable push
/// and send messages.
struct User {
    tls: TlsStream<TcpStream>,
    buffer: String,
}

impl User {
    async fn sign_in(jid: &BareJid) -> Self {
        let mut tcp = TcpStream::connect(server().unwrap()).await.unwrap();
        let mut buffer = String::new();
        tcp.write_all(stream_header().as_bytes()).await.unwrap();
        read_through(&mut tcp, &mut buffer, "</stream:features>").await;
        tcp.write_all(b"<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>")
            .await
            .unwrap();
        read_through(&mut tcp, &mut buffer, "<proceed").await;
        read_through(&mut tcp, &mut buffer, ">").await;
        let tls = tls_connector()
            .connect(ServerName::try_from(DOMAIN).unwrap(), tcp)
            .await
            .unwrap();
        let mut user = Self {
            tls,
            buffer: String::new(),
        };
        user.write(&stream_header()).await;
        user.read_through("</stream:features>").await;
        let plain = STANDARD.encode(format!("\0{}\0{PASSWORD}", jid.node().unwrap()));
        user.write(&format!(
            "<auth xmlns='urn:ietf:params:xml:ns:xmpp-sasl' mechanism='PLAIN'>{plain}</auth>"
        ))
        .await;
        user.read_through("<success").await;
        user.write(&stream_header()).await;
        user.read_through("</stream:features>").await;
        user.ask(
            "bind",
            "<iq type='set' id='bind'><bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'/></iq>",
        )
        .await;
        // Initial presence, so that messages wait offline once it is gone.
        user.write("<presence/>").await;
        user
    }

    async fn write(&mut self, xml: &str) {
        self.tls.write_all(xml.as_bytes()).await.unwrap();
    }

    async fn read_through(&mut self, needle: &str) -> String {
        read_through(&mut self.tls, &mut self.buffer, needle).await
    }

    /// Sends an IQ and returns its answer, as text.
    async fn ask(&mut self, id: &str, iq: &str) -> String {
        self.write(iq).await;
        tokio::time::timeout(WAIT, async {
            loop {
                if let Some(end) = find_iq(&self.buffer, id) {
                    let answer: String = self.buffer.drain(..end).collect();
                    return answer;
                }
                let mut chunk = [0u8; 4096];
                let n = self.tls.read(&mut chunk).await.unwrap();
                assert!(n > 0, "the server closed the stream");
                self.buffer.push_str(&String::from_utf8_lossy(&chunk[..n]));
            }
        })
        .await
        .expect("an answer in time")
    }

    async fn send_message(&mut self, to: &BareJid, text: &str) {
        self.write(&format!(
            "<message to='{to}' type='chat' id='{}'><body>{text}</body></message>",
            rand_id()
        ))
        .await;
    }

    /// Ends the session cleanly, as Conflux does when it quits.
    async fn sign_out(mut self) {
        self.write("</stream:stream>").await;
        self.read_through("</stream:stream>").await;
        self.tls.shutdown().await.ok();
    }
}

fn stream_header() -> String {
    format!(
        "<?xml version='1.0'?><stream:stream to='{DOMAIN}' version='1.0' \
         xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams'>"
    )
}

/// Reads until the buffer holds `needle`, and takes everything through it.
async fn read_through<S: AsyncRead + Unpin>(
    stream: &mut S,
    buffer: &mut String,
    needle: &str,
) -> String {
    tokio::time::timeout(WAIT, async {
        loop {
            if let Some(at) = buffer.find(needle) {
                return buffer.drain(..at + needle.len()).collect();
            }
            let mut chunk = [0u8; 4096];
            let n = stream.read(&mut chunk).await.unwrap();
            assert!(n > 0, "the server closed the stream before {needle}");
            buffer.push_str(&String::from_utf8_lossy(&chunk[..n]));
        }
    })
    .await
    .unwrap_or_else(|_| panic!("no {needle} in time"))
}

/// Where the IQ with this id ends in the buffer, once all of it is there.
fn find_iq(buffer: &str, id: &str) -> Option<usize> {
    let mut from = 0;
    while let Some(start) = buffer[from..].find("<iq").map(|i| i + from) {
        let tag_end = buffer[start..].find('>')? + start;
        let tag = &buffer[start..=tag_end];
        if tag.contains(&format!("id='{id}'")) || tag.contains(&format!("id=\"{id}\"")) {
            if tag.ends_with("/>") {
                return Some(tag_end + 1);
            }
            return buffer[tag_end..]
                .find("</iq>")
                .map(|i| tag_end + i + "</iq>".len());
        }
        from = tag_end;
    }
    None
}

/// TLS that trusts the test CA in `SSL_CERT_FILE`.
fn tls_connector() -> TlsConnector {
    let mut roots = RootCertStore::empty();
    let ca = std::env::var("SSL_CERT_FILE").expect("set SSL_CERT_FILE to the test CA");
    for cert in CertificateDer::pem_file_iter(ca).unwrap() {
        roots.add(cert.unwrap()).unwrap();
    }
    let provider = Arc::new(tokio_rustls::rustls::crypto::aws_lc_rs::default_provider());
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    TlsConnector::from(Arc::new(config))
}

/// The value of an attribute in a bit of XML.
fn attribute(xml: &str, name: &str) -> Option<String> {
    let start = xml.find(&format!(" {name}="))? + name.len() + 2;
    let quote = xml[start..].chars().next()?;
    let value = &xml[start + 1..];
    Some(value[..value.find(quote)?].to_owned())
}

/// A UnifiedPush endpoint that keeps what it receives.
struct Endpoint {
    url: String,
    received: mpsc::UnboundedReceiver<(String, Vec<u8>)>,
    status: Arc<AtomicU16>,
}

impl Endpoint {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/up/test", listener.local_addr().unwrap());
        let (sender, received) = mpsc::unbounded_channel();
        let status = Arc::new(AtomicU16::new(201));
        let answer = status.clone();
        tokio::spawn(async move {
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut request = Vec::new();
                let mut buffer = [0u8; 4096];
                let (head, body) = loop {
                    let n = socket.read(&mut buffer).await.unwrap();
                    if n == 0 {
                        break (String::new(), Vec::new());
                    }
                    request.extend_from_slice(&buffer[..n]);
                    let Some(end) = request.windows(4).position(|w| w == b"\r\n\r\n") else {
                        continue;
                    };
                    let head = String::from_utf8_lossy(&request[..end]).into_owned();
                    let length: usize = head
                        .lines()
                        .find_map(|l| {
                            let (name, value) = l.split_once(':')?;
                            name.eq_ignore_ascii_case("content-length")
                                .then(|| value.trim().parse().ok())?
                        })
                        .unwrap_or(0);
                    while request.len() < end + 4 + length {
                        let n = socket.read(&mut buffer).await.unwrap();
                        request.extend_from_slice(&buffer[..n]);
                    }
                    break (head, request[end + 4..end + 4 + length].to_vec());
                };
                let code = answer.load(Ordering::SeqCst);
                let reply =
                    format!("HTTP/1.1 {code} X\r\ncontent-length: 0\r\nconnection: close\r\n\r\n");
                socket.write_all(reply.as_bytes()).await.ok();
                sender.send((head, body)).ok();
            }
        });
        Self {
            url,
            received,
            status,
        }
    }

    async fn next(&mut self) -> (String, Vec<u8>) {
        tokio::time::timeout(WAIT, self.received.recv())
            .await
            .expect("a push in time")
            .unwrap()
    }
}

/// The app server binary, stopped when dropped.
struct AppServer(Child);

impl AppServer {
    fn start(key_file: &std::path::Path) -> Self {
        let child = Command::new(env!("CARGO_BIN_EXE_conflux-push"))
            .env("CONFLUX_PUSH_JID", APP_SERVER)
            .env("CONFLUX_PUSH_SERVER", "127.0.0.1:5347")
            .env("CONFLUX_PUSH_SECRET", "conflux-test")
            .env("CONFLUX_PUSH_KEY_FILE", key_file)
            .env("CONFLUX_PUSH_ALLOW_LOCAL", "1")
            .env("RUST_LOG", "debug")
            .spawn()
            .unwrap();
        Self(child)
    }
}

impl Drop for AppServer {
    fn drop(&mut self) {
        self.0.kill().ok();
        self.0.wait().ok();
    }
}

#[tokio::test]
#[ignore = "needs a local XMPP server; see the module docs"]
async fn offline_messages_wake_the_endpoint() {
    if server().is_none() {
        panic!("set CONFLUX_PUSH_TEST_XMPP to the test server's address");
    }
    let dir = std::env::temp_dir().join(format!("conflux-push-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let key_file = dir.join("token.key");
    std::fs::remove_file(&key_file).ok();
    let _app_server = AppServer::start(&key_file);
    let mut endpoint = Endpoint::start().await;

    // The phone's Web Push keys, as UnifiedPush makes them.
    let receiver = PrivateKey::generate(&ECDH_P256).unwrap();
    let p256dh = receiver.compute_public_key().unwrap();
    let private: EcPrivateKeyBin = receiver.as_be_bytes().unwrap();
    let private: [u8; 32] = private.as_ref().try_into().unwrap();
    let auth = [42u8; 16];

    let alice = register_user("pushalice").await;
    let bob = register_user("pushbob").await;
    let mut phone = User::sign_in(&alice).await;
    let register = format!(
        "<register xmlns='https://conflux.rocks/protocol/push' endpoint='{}' p256dh='{}' auth='{}'/>",
        endpoint.url,
        URL_SAFE_NO_PAD.encode(p256dh.as_ref()),
        URL_SAFE_NO_PAD.encode(auth),
    );
    // The component may still be connecting.
    let node = tokio::time::timeout(WAIT, async {
        loop {
            let id = format!("register-{}", rand_id());
            let answer = phone
                .ask(
                    &id,
                    &format!("<iq type='set' id='{id}' to='{APP_SERVER}'>{register}</iq>"),
                )
                .await;
            if answer.contains("type='result'") || answer.contains("type=\"result\"") {
                return attribute(&answer, "node").expect("a node");
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    })
    .await
    .expect("the app server registers the endpoint");
    // The key it signs with, for the distributor.
    let info = phone
        .ask(
            "info",
            &format!(
                "<iq type='get' id='info' to='{APP_SERVER}'>\
                   <query xmlns='http://jabber.org/protocol/disco#info'/></iq>"
            ),
        )
        .await;
    let vapid = form_value(&info, "vapid").expect("a VAPID key in the disco#info");
    let answer = phone
        .ask(
            "enable",
            &format!(
                "<iq type='set' id='enable'>\
                   <enable xmlns='urn:xmpp:push:0' jid='{APP_SERVER}' node='{node}'/></iq>"
            ),
        )
        .await;
    assert!(answer.contains("result"), "{answer}");
    phone.sign_out().await;

    let mut friend = User::sign_in(&bob).await;
    friend.send_message(&alice, "Are you awake?").await;
    let (head, body) = endpoint.next().await;
    let lower = head.to_ascii_lowercase();
    assert!(lower.starts_with("post /up/test "), "{head}");
    assert!(lower.contains("content-encoding: aes128gcm"), "{head}");
    let plain = conflux_push::webpush::decrypt(&private, &auth, &body).unwrap();
    // Nothing of the message itself.
    assert_eq!(plain, b"{\"wake\":true}");
    check_signature(&head, &vapid, &endpoint.url);

    // Right after a wake-up, another is not needed.
    friend.send_message(&alice, "Still there?").await;
    let more = tokio::time::timeout(Duration::from_secs(3), endpoint.received.recv()).await;
    assert!(more.is_err(), "woke the endpoint twice in a moment");
    tokio::time::sleep(Duration::from_secs(4)).await;

    // The phone gave the endpoint up: the server stops pushing to it.
    endpoint.status.store(410, Ordering::SeqCst);
    friend.send_message(&alice, "Hello?").await;
    endpoint.next().await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    friend.send_message(&alice, "Anyone?").await;
    let more = tokio::time::timeout(Duration::from_secs(5), endpoint.received.recv()).await;
    assert!(more.is_err(), "pushed to a gone endpoint again");
    friend.sign_out().await;
    std::fs::remove_dir_all(&dir).ok();
}

/// The value of a field in the data form of an IQ's answer.
fn form_value(xml: &str, var: &str) -> Option<String> {
    let field = xml
        .find(&format!("var='{var}'"))
        .or_else(|| xml.find(&format!("var=\"{var}\"")))?;
    let start = field + xml[field..].find("<value>")? + "<value>".len();
    let end = start + xml[start..].find("</value>")?;
    Some(xml[start..end].to_owned())
}

/// The push's `Authorization` is a VAPID signature (RFC 8292) for the
/// endpoint's origin, with the advertised key.
fn check_signature(head: &str, vapid: &str, endpoint: &str) {
    let value = head
        .lines()
        .find_map(|l| {
            let (name, value) = l.split_once(':')?;
            name.eq_ignore_ascii_case("authorization")
                .then_some(value.trim())
        })
        .expect("an Authorization header");
    let (jwt, key) = value
        .strip_prefix("vapid t=")
        .and_then(|v| v.split_once(", k="))
        .expect("a VAPID Authorization");
    assert_eq!(key, vapid);
    let (signed, signature) = jwt.rsplit_once('.').unwrap();
    UnparsedPublicKey::new(
        &ECDSA_P256_SHA256_FIXED,
        URL_SAFE_NO_PAD.decode(key).unwrap(),
    )
    .verify(
        signed.as_bytes(),
        &URL_SAFE_NO_PAD.decode(signature).unwrap(),
    )
    .expect("a valid signature");
    let claims = URL_SAFE_NO_PAD
        .decode(signed.split('.').nth(1).unwrap())
        .unwrap();
    let claims = String::from_utf8(claims).unwrap();
    let origin = endpoint.trim_end_matches("/up/test");
    assert!(
        claims.starts_with(&format!("{{\"aud\":\"{origin}\",\"exp\":")),
        "{claims}"
    );
}

fn rand_id() -> u64 {
    let mut bytes = [0u8; 8];
    aws_lc_rs::rand::fill(&mut bytes).unwrap();
    u64::from_le_bytes(bytes)
}
