// SPDX-License-Identifier: GPL-3.0-or-later
//! Registration tokens, which the chat server keeps as the push node.
//!
//! The app server stores nothing. A token carries the UnifiedPush endpoint
//! and its Web Push keys, sealed with the app server's key, so only the app
//! server can read it or make one. It also carries the domain of the
//! account that registered, so that only that account's server can push
//! with it.

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

/// The token format, first in every token, to change it later.
const VERSION: u8 = 1;
/// Binds the seal to this use of the key.
const AAD: &[u8] = b"conflux-push registration";
/// The longest endpoint accepted, which keeps tokens short enough for any
/// server to store.
pub const MAX_ENDPOINT: usize = 1024;

/// What a token stands for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Registration {
    /// The domain of the account, whose server pushes with the token.
    pub domain: String,
    /// The UnifiedPush endpoint, where pushes go.
    pub endpoint: String,
    /// The receiver's P-256 public key, uncompressed.
    pub p256dh: [u8; 65],
    /// The receiver's authentication secret.
    pub auth: [u8; 16],
}

/// Seals and opens tokens with the app server's key.
pub struct Sealer {
    key: LessSafeKey,
}

impl Sealer {
    pub fn new(key: &[u8; 32]) -> Self {
        let key = UnboundKey::new(&AES_256_GCM, key).expect("a 32-byte key fits AES-256-GCM");
        Self {
            key: LessSafeKey::new(key),
        }
    }

    /// The token for a registration. Each call gives a different token.
    pub fn seal(&self, registration: &Registration) -> String {
        let domain = registration.domain.as_bytes();
        let endpoint = registration.endpoint.as_bytes();
        assert!(domain.len() <= usize::from(u8::MAX) && endpoint.len() <= MAX_ENDPOINT);
        let mut nonce = [0u8; NONCE_LEN];
        aws_lc_rs::rand::fill(&mut nonce).expect("the system has randomness");
        let mut sealed = Vec::with_capacity(1 + NONCE_LEN + 3 + domain.len() + endpoint.len() + 97);
        sealed.push(VERSION);
        sealed.extend_from_slice(&nonce);
        let start = sealed.len();
        sealed.push(domain.len() as u8);
        sealed.extend_from_slice(domain);
        sealed.extend_from_slice(&(endpoint.len() as u16).to_be_bytes());
        sealed.extend_from_slice(endpoint);
        sealed.extend_from_slice(&registration.p256dh);
        sealed.extend_from_slice(&registration.auth);
        let mut body = sealed.split_off(start);
        self.key
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(AAD),
                &mut body,
            )
            .expect("sealing a short buffer succeeds");
        sealed.extend_from_slice(&body);
        URL_SAFE_NO_PAD.encode(sealed)
    }

    /// The registration a token stands for, if this app server made it.
    pub fn open(&self, token: &str) -> Option<Registration> {
        let mut sealed = URL_SAFE_NO_PAD.decode(token).ok()?;
        if sealed.len() < 1 + NONCE_LEN || sealed[0] != VERSION {
            return None;
        }
        let nonce = Nonce::try_assume_unique_for_key(&sealed[1..1 + NONCE_LEN]).ok()?;
        let plain = self
            .key
            .open_in_place(nonce, Aad::from(AAD), &mut sealed[1 + NONCE_LEN..])
            .ok()?;
        let mut reader = Reader(plain);
        let domain_len = usize::from(reader.take(1)?[0]);
        let domain = std::str::from_utf8(reader.take(domain_len)?)
            .ok()?
            .to_owned();
        let endpoint_len = u16::from_be_bytes(reader.take(2)?.try_into().ok()?);
        let endpoint = std::str::from_utf8(reader.take(usize::from(endpoint_len))?)
            .ok()?
            .to_owned();
        let p256dh = reader.take(65)?.try_into().ok()?;
        let auth = reader.take(16)?.try_into().ok()?;
        reader.0.is_empty().then_some(Registration {
            domain,
            endpoint,
            p256dh,
            auth,
        })
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (taken, rest) = self.0.split_at(n);
        self.0 = rest;
        Some(taken)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn registration() -> Registration {
        Registration {
            domain: "example.org".into(),
            endpoint: "https://push.example.net/up/abc?x=1".into(),
            p256dh: [4; 65],
            auth: [7; 16],
        }
    }

    #[test]
    fn tokens_open_to_what_they_seal() {
        let sealer = Sealer::new(&[1; 32]);
        let token = sealer.seal(&registration());
        assert_eq!(sealer.open(&token), Some(registration()));
        // A fresh nonce each time.
        assert_ne!(sealer.seal(&registration()), token);
        // The node of an XMPP server must stay printable.
        assert!(
            token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        );
    }

    #[test]
    fn other_keys_and_changed_tokens_open_nothing() {
        let token = Sealer::new(&[1; 32]).seal(&registration());
        assert_eq!(Sealer::new(&[2; 32]).open(&token), None);
        let mut bytes = URL_SAFE_NO_PAD.decode(&token).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        let sealer = Sealer::new(&[1; 32]);
        assert_eq!(sealer.open(&URL_SAFE_NO_PAD.encode(bytes)), None);
        assert_eq!(sealer.open("not a token"), None);
        assert_eq!(sealer.open(""), None);
    }
}
