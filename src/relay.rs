// SPDX-License-Identifier: GPL-3.0-or-later
//! Sends pushes to UnifiedPush and browsers' endpoints over HTTP.
//!
//! Anyone with an XMPP account can register an endpoint, so endpoints are
//! held to public HTTPS addresses: the app server must not become a way
//! into the network it runs in. Names resolve through a resolver that drops
//! private addresses, and redirects are not followed.
//!
//! Each push is signed (VAPID). Pushes to an endpoint that was woken a
//! moment ago are not sent again: a server releasing what it held back
//! for an inactive client pushes once per stanza, and one wake-up does.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use tokio::sync::Semaphore;
use url::{Host, Url};

use crate::token::{MAX_ENDPOINT, Registration};
use crate::vapid::Vapid;
use crate::webpush;

/// What a push carries: nothing about the message, only that there is one.
pub const WAKE: &[u8] = b"{\"wake\":true}";
/// How long the push service keeps a push for a phone that is away.
const TTL_SECONDS: u32 = 24 * 60 * 60;
/// Pushes sent at once; more wait.
const IN_FLIGHT: usize = 64;
const TIMEOUT: Duration = Duration::from_secs(15);
/// A push to an endpoint woken less than this long ago is not sent.
const COALESCE: Duration = Duration::from_secs(5);
/// Endpoints remembered for coalescing before the old ones are dropped.
const REMEMBERED: usize = 1024;

/// How a push went.
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    Delivered,
    /// The endpoint is gone: the chat server should forget it.
    Gone,
    /// It may work later.
    Failed(String),
}

pub struct Relay {
    http: reqwest::Client,
    allow_local: bool,
    in_flight: Semaphore,
    vapid: Vapid,
    /// When each endpoint was last woken.
    woken: Mutex<HashMap<String, Instant>>,
}

impl Relay {
    /// With `allow_local`, endpoints may be plain HTTP and private
    /// addresses, for tests on one machine.
    pub fn new(allow_local: bool, vapid: Vapid) -> anyhow::Result<Self> {
        let mut http = reqwest::Client::builder()
            .user_agent(concat!("caelum-push/", env!("CARGO_PKG_VERSION")))
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .timeout(TIMEOUT);
        if !allow_local {
            http = http.dns_resolver(Arc::new(PublicResolver));
        }
        Ok(Self {
            http: http.build()?,
            allow_local,
            in_flight: Semaphore::new(IN_FLIGHT),
            vapid,
            woken: Mutex::new(HashMap::new()),
        })
    }

    /// The public key pushes are signed with, base64url.
    pub fn vapid_key(&self) -> &str {
        self.vapid.public_key()
    }

    /// Whether endpoints on this machine and network are pushed to, for
    /// tests.
    pub fn allows_local(&self) -> bool {
        self.allow_local
    }

    /// Whether the endpoint was woken a moment ago; if not, it counts as
    /// woken now.
    fn recently_woken(&self, endpoint: &str) -> bool {
        let mut woken = self.woken.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        if woken
            .get(endpoint)
            .is_some_and(|at| now.duration_since(*at) < COALESCE)
        {
            return true;
        }
        if woken.len() >= REMEMBERED {
            woken.retain(|_, at| now.duration_since(*at) < COALESCE);
        }
        woken.insert(endpoint.to_owned(), now);
        false
    }

    /// The endpoint was not woken after all.
    fn not_woken(&self, endpoint: &str) {
        let mut woken = self.woken.lock().unwrap_or_else(|e| e.into_inner());
        woken.remove(endpoint);
    }

    /// Why an endpoint cannot be used, if it cannot.
    pub fn refuse(&self, endpoint: &str) -> Option<&'static str> {
        if endpoint.len() > MAX_ENDPOINT {
            return Some("the endpoint is too long");
        }
        let Ok(url) = Url::parse(endpoint) else {
            return Some("the endpoint is not a URL");
        };
        match url.scheme() {
            "https" => {}
            "http" if self.allow_local => {}
            _ => return Some("the endpoint must be HTTPS"),
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Some("the endpoint must not carry credentials");
        }
        let public = match url.host() {
            None => return Some("the endpoint has no host"),
            Some(Host::Domain(_)) => true,
            Some(Host::Ipv4(ip)) => is_public(IpAddr::V4(ip)),
            Some(Host::Ipv6(ip)) => is_public(IpAddr::V6(ip)),
        };
        (!public && !self.allow_local).then_some("the endpoint is not a public address")
    }

    /// Pushes a wake-up to the registration's endpoint.
    pub async fn push(&self, registration: &Registration) -> Outcome {
        let Registration {
            endpoint,
            p256dh,
            auth,
            ..
        } = registration;
        self.send_push(endpoint, p256dh, auth, WAKE).await
    }

    /// Pushes `content` to an endpoint, encrypted for its keys.
    pub async fn send_push(
        &self,
        endpoint: &str,
        p256dh: &[u8; 65],
        auth: &[u8; 16],
        content: &[u8],
    ) -> Outcome {
        // Checked at registration too; a token outlives a change of rules.
        if let Some(reason) = self.refuse(endpoint) {
            log::debug!("endpoint refused: {reason}");
            return Outcome::Gone;
        }
        let body = match webpush::encrypt(p256dh, auth, content) {
            Ok(body) => body,
            Err(e) => {
                log::debug!("cannot encrypt for the endpoint: {e:#}");
                return Outcome::Gone;
            }
        };
        if self.recently_woken(endpoint) {
            log::debug!("the endpoint was woken a moment ago");
            return Outcome::Delivered;
        }
        let outcome = self.send(endpoint, body).await;
        if outcome != Outcome::Delivered {
            self.not_woken(endpoint);
        }
        outcome
    }

    async fn send(&self, endpoint: &str, body: Vec<u8>) -> Outcome {
        let Ok(_permit) = self.in_flight.acquire().await else {
            return Outcome::Failed("shutting down".into());
        };
        let mut request = self.http.post(endpoint);
        match Url::parse(endpoint)
            .map_err(anyhow::Error::from)
            .and_then(|url| self.vapid.authorization(&url, SystemTime::now()))
        {
            Ok(authorization) => request = request.header("Authorization", authorization),
            Err(e) => log::warn!("cannot sign the push: {e:#}"),
        }
        let sent = request
            .header("Content-Encoding", "aes128gcm")
            .header("Content-Type", "application/octet-stream")
            .header("TTL", TTL_SECONDS.to_string())
            .header("Urgency", "high")
            // A newer wake-up replaces one the phone has not received yet.
            .header("Topic", "caelum-wake")
            .body(body)
            .send()
            .await;
        match sent {
            Ok(response) if response.status().is_success() => Outcome::Delivered,
            Ok(response) if matches!(response.status().as_u16(), 404 | 410) => Outcome::Gone,
            Ok(response) => {
                Outcome::Failed(format!("the push service answered {}", response.status()))
            }
            Err(e) => Outcome::Failed(format!("{e}")),
        }
    }
}

/// Resolves names to public addresses only.
struct PublicResolver;

impl Resolve for PublicResolver {
    fn resolve(&self, name: Name) -> Resolving {
        Box::pin(async move {
            let found = tokio::net::lookup_host((name.as_str(), 0)).await?;
            let public: Vec<SocketAddr> = found.filter(|a| is_public(a.ip())).collect();
            if public.is_empty() {
                return Err("the endpoint has no public address".into());
            }
            Ok(Box::new(public.into_iter()) as Addrs)
        })
    }
}

/// Whether an address is on the public internet.
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => is_public_v4(ip),
        IpAddr::V6(ip) => {
            if let Some(v4) = ip.to_ipv4_mapped() {
                return is_public_v4(v4);
            }
            let s = ip.segments();
            // NAT64 (64:ff9b::/96) leads to the IPv4 address within.
            if s[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
                let [a, b] = s[6].to_be_bytes();
                let [c, d] = s[7].to_be_bytes();
                return is_public_v4(Ipv4Addr::new(a, b, c, d));
            }
            !(ip.is_unspecified()
                || ip.is_loopback()
                || ip.is_multicast()
                || s[0] & 0xfe00 == 0xfc00 // unique local
                || s[0] & 0xffc0 == 0xfe80 // link-local
                || s[0] & 0xffc0 == 0xfec0 // site-local, deprecated
                || (s[0] == 0x2001 && s[1] == 0x0db8) // documentation
                || (s[0] == 0x0100 && s[1..4] == [0, 0, 0])) // discard
        }
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(a == 0 // "this network"
        || a == 10
        || a == 127
        || (a == 100 && (64..128).contains(&b)) // shared (CGNAT)
        || (a == 169 && b == 254)
        || (a == 172 && (16..32).contains(&b))
        || (a == 192 && b == 0 && c == 0) // protocol assignments
        || (a == 192 && b == 0 && c == 2) // documentation
        || (a == 192 && b == 168)
        || (a == 198 && (18..20).contains(&b)) // benchmarking
        || (a == 198 && b == 51 && c == 100) // documentation
        || (a == 203 && b == 0 && c == 113) // documentation
        || a >= 224) // multicast, reserved, broadcast
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_public_addresses_are_public() {
        for public in [
            "1.1.1.1",
            "8.8.8.8",
            "2606:4700:4700::1111",
            "::ffff:1.1.1.1",
        ] {
            assert!(is_public(public.parse().unwrap()), "{public}");
        }
        for private in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "255.255.255.255",
            "::1",
            "::",
            "fd00::1",
            "fe80::1",
            "::ffff:127.0.0.1",
            "64:ff9b::a00:1",
            "2001:db8::1",
        ] {
            assert!(!is_public(private.parse().unwrap()), "{private}");
        }
    }

    fn vapid() -> Vapid {
        Vapid::derive(&[5; 32], None).unwrap()
    }

    #[test]
    fn a_burst_wakes_an_endpoint_once() {
        let relay = Relay::new(false, vapid()).unwrap();
        assert!(!relay.recently_woken("https://a.example.net/1"));
        assert!(relay.recently_woken("https://a.example.net/1"));
        assert!(!relay.recently_woken("https://a.example.net/2"));
        relay.not_woken("https://a.example.net/1");
        assert!(!relay.recently_woken("https://a.example.net/1"));
    }

    #[test]
    fn endpoints_must_be_public_https() {
        let relay = Relay::new(false, vapid()).unwrap();
        assert_eq!(relay.refuse("https://ntfy.example.net/upAbc?up=1"), None);
        assert!(relay.refuse("http://ntfy.example.net/up").is_some());
        assert!(relay.refuse("https://127.0.0.1/up").is_some());
        assert!(relay.refuse("https://[::1]/up").is_some());
        assert!(
            relay
                .refuse("https://user:pass@ntfy.example.net/up")
                .is_some()
        );
        assert!(relay.refuse("file:///etc/passwd").is_some());
        assert!(relay.refuse("not a url").is_some());
        let long = format!("https://ntfy.example.net/{}", "a".repeat(MAX_ENDPOINT));
        assert!(relay.refuse(&long).is_some());
        let local = Relay::new(true, vapid()).unwrap();
        assert_eq!(local.refuse("http://127.0.0.1:8090/up"), None);
    }
}
