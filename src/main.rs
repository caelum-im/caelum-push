// SPDX-License-Identifier: Apache-2.0
//! Runs the app server as a component of the XMPP server it connects to,
//! reconnecting whenever the connection is lost. Configured from the
//! environment; see the README.

use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use caelum_push::gateway;
use caelum_push::relay::Relay;
use caelum_push::service::{Action, Service};
use caelum_push::vapid::Vapid;
use rustanza::{BareJid, Component, Iq};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::time::Instant;

/// How often the app server pings itself through its server.
const KEEPALIVE: Duration = Duration::from_secs(60);
/// Silence after which the connection counts as dead.
const SILENCE: Duration = Duration::from_secs(180);
/// How long the server may take to read what it is sent.
const SENDING: Duration = Duration::from_secs(30);
const MAX_BACKOFF: Duration = Duration::from_secs(60);

struct Config {
    jid: BareJid,
    server: String,
    secret: String,
    key: [u8; 32],
    contact: Option<String>,
    allow_local: bool,
    /// Where to take pushes from homeservers, if at all.
    http: Option<String>,
}

fn config() -> Result<Config> {
    let var = |name: &str| std::env::var(name).ok().filter(|v| !v.is_empty());
    let jid = var("CAELUM_PUSH_JID").context("set CAELUM_PUSH_JID to the component's domain")?;
    let jid = BareJid::new(&jid).context("CAELUM_PUSH_JID is not a domain")?;
    if jid.node().is_some() {
        bail!("CAELUM_PUSH_JID is a domain, such as push.example.org");
    }
    let secret = match var("CAELUM_PUSH_SECRET_FILE") {
        Some(path) => std::fs::read_to_string(&path)
            .with_context(|| format!("reading {path}"))?
            .trim()
            .to_owned(),
        None => var("CAELUM_PUSH_SECRET").context(
            "set CAELUM_PUSH_SECRET_FILE (or CAELUM_PUSH_SECRET) to the component's secret",
        )?,
    };
    let key_file = var("CAELUM_PUSH_KEY_FILE")
        .context("set CAELUM_PUSH_KEY_FILE to where the token key is kept")?;
    Ok(Config {
        jid,
        server: var("CAELUM_PUSH_SERVER").unwrap_or_else(|| "127.0.0.1:5347".into()),
        secret,
        key: token_key(Path::new(&key_file))?,
        contact: var("CAELUM_PUSH_CONTACT"),
        allow_local: var("CAELUM_PUSH_ALLOW_LOCAL").as_deref() == Some("1"),
        http: var("CAELUM_PUSH_HTTP"),
    })
}

/// The key that seals tokens, made the first time. Losing it loses every
/// registration: phones register again when Vireo next starts.
fn token_key(path: &Path) -> Result<[u8; 32]> {
    match std::fs::read_to_string(path) {
        Ok(text) => {
            let key = STANDARD
                .decode(text.trim())
                .ok()
                .and_then(|k| <[u8; 32]>::try_from(k).ok());
            key.with_context(|| format!("{} does not hold a 32-byte base64 key", path.display()))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let mut key = [0u8; 32];
            aws_lc_rs::rand::fill(&mut key).map_err(|_| anyhow::anyhow!("no randomness"))?;
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
            let mut file = options
                .open(path)
                .with_context(|| format!("creating {}", path.display()))?;
            std::io::Write::write_all(&mut file, format!("{}\n", STANDARD.encode(key)).as_bytes())?;
            log::info!("made a new token key in {}", path.display());
            Ok(key)
        }
        Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    let config = config()?;
    let service = Arc::new(Service::new(config.jid.clone(), &config.key));
    let vapid =
        Vapid::derive(&config.key, config.contact.clone()).context("CAELUM_PUSH_CONTACT")?;
    log::info!("signing pushes with the VAPID key {}", vapid.public_key());
    let relay = Arc::new(Relay::new(config.allow_local, vapid)?);
    if config.allow_local {
        log::warn!("pushing to local and plain HTTP endpoints too (CAELUM_PUSH_ALLOW_LOCAL)");
    }
    if config.contact.is_none() {
        log::warn!("Safari takes no pushes until CAELUM_PUSH_CONTACT is set");
    }
    if let Some(address) = &config.http {
        let listener = tokio::net::TcpListener::bind(address)
            .await
            .with_context(|| format!("CAELUM_PUSH_HTTP: listening on {address}"))?;
        log::info!("Matrix push gateway on http://{}", listener.local_addr()?);
        let router = gateway::router(relay.clone());
        tokio::spawn(async move {
            if let Err(e) = axum::serve(listener, router).await {
                log::error!("the Matrix push gateway stopped: {e}");
            }
        });
    }
    // Answers to publishes outlive a connection that drops meanwhile.
    let (answer, mut answers) = mpsc::unbounded_channel();
    let mut stop = std::pin::pin!(stopped());
    let mut backoff = Duration::from_secs(1);
    loop {
        let connecting = async {
            // Resolved anew each time: a host name may move, as a
            // Kubernetes Service's address does when it is recreated.
            let mut failed = anyhow::anyhow!("no address");
            for addr in tokio::net::lookup_host(&config.server).await? {
                let component = async {
                    let tcp = TcpStream::connect(addr).await?;
                    tcp.set_nodelay(true)?;
                    Component::open(tcp, &config.jid, &config.secret).await
                };
                match component.await {
                    Ok(component) => return Ok(component),
                    Err(e) => failed = anyhow::anyhow!("{addr}: {e}"),
                }
            }
            Err(failed)
        };
        let connected: Result<_> = tokio::select! {
            connected = connecting => connected,
            _ = &mut stop => return Ok(()),
        };
        match connected {
            Ok(component) => {
                log::info!("connected to {} as {}", config.server, config.jid);
                backoff = Duration::from_secs(1);
                let session = Session {
                    service: &service,
                    relay: &relay,
                    answer: &answer,
                };
                if session.serve(component, &mut answers, stop.as_mut()).await {
                    return Ok(());
                }
                log::warn!("lost the connection to {}", config.server);
            }
            Err(e) => log::warn!("cannot connect to {}: {e}", config.server),
        }
        tokio::select! {
            _ = tokio::time::sleep(backoff) => {}
            _ = &mut stop => return Ok(()),
        }
        backoff = (backoff * 2).min(MAX_BACKOFF);
    }
}

struct Session<'a> {
    service: &'a Arc<Service>,
    relay: &'a Arc<Relay>,
    answer: &'a mpsc::UnboundedSender<Iq>,
}

impl Session<'_> {
    /// Serves until the connection is lost, or returns `true` when asked
    /// to stop.
    async fn serve(
        &self,
        mut component: Component,
        answers: &mut mpsc::UnboundedReceiver<Iq>,
        mut stop: Pin<&mut impl Future<Output = ()>>,
    ) -> bool {
        let mut keepalive = tokio::time::interval(KEEPALIVE);
        keepalive.tick().await;
        let mut pings = 0u64;
        let mut heard = Instant::now();
        loop {
            let reply = tokio::select! {
                stanza = component.next() => {
                    let stanza = match stanza {
                        Ok(stanza) => stanza,
                        Err(e) => {
                            log::warn!("receiving: {e}");
                            return false;
                        }
                    };
                    heard = Instant::now();
                    match self.service.handle(stanza, self.relay) {
                        Action::Reply(reply) => *reply,
                        Action::Push(publish) => {
                            let (service, relay, answer) =
                                (self.service.clone(), self.relay.clone(), self.answer.clone());
                            tokio::spawn(async move {
                                let outcome = relay.push(&publish.registration).await;
                                answer.send(service.published(publish, outcome)).ok();
                            });
                            continue;
                        }
                        Action::Ignore => continue,
                    }
                }
                Some(answer) = answers.recv() => answer,
                _ = keepalive.tick() => {
                    pings += 1;
                    self.service.keepalive(format!("keepalive-{pings}"))
                }
                _ = tokio::time::sleep_until(heard + SILENCE) => {
                    log::warn!("the server says nothing any more");
                    return false;
                }
                _ = &mut stop => {
                    log::info!("stopping");
                    component.close().await.ok();
                    return true;
                }
            };
            match tokio::time::timeout(SENDING, component.send(reply)).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    log::warn!("sending: {e}");
                    return false;
                }
                Err(_) => {
                    log::warn!("sending: the server does not read");
                    return false;
                }
            }
        }
    }
}

/// Resolves when the process is asked to stop.
async fn stopped() {
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("SIGTERM can be caught");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    tokio::signal::ctrl_c().await.ok();
}
