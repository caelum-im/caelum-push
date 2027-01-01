// SPDX-License-Identifier: Apache-2.0
//! VAPID (RFC 8292): every push is signed with the gateway's key. A browser
//! subscribes with the public half, and its push service then refuses
//! pushes to the endpoint from anyone else. Anemo gets the public key from
//! the gateway's `/vapid`.
//!
//! The key is derived from the one in the key file. How must not change:
//! the browsers subscribed with one key take no pushes signed with another.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Result, anyhow, bail};
use aws_lc_rs::agreement::{ECDH_P256, PrivateKey};
use aws_lc_rs::hkdf::{HKDF_SHA256, KeyType, Salt};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use url::Url;

/// How long a signature holds: at most 24 hours (RFC 8292 §2).
const LIFETIME: Duration = Duration::from_secs(12 * 60 * 60);
/// The JWT header, base64url: `{"typ":"JWT","alg":"ES256"}`.
const JWT_HEADER: &str = "eyJ0eXAiOiJKV1QiLCJhbGciOiJFUzI1NiJ9";

pub struct Vapid {
    key: EcdsaKeyPair,
    /// The public key, uncompressed and base64url, as push services take
    /// it.
    public: String,
    /// Who runs the gateway, for push services to reach: a `mailto:` or
    /// `https:` URI.
    contact: Option<String>,
    rng: SystemRandom,
}

impl Vapid {
    /// The VAPID key that belongs to the `secret` in the key file.
    pub fn derive(secret: &[u8; 32], contact: Option<String>) -> Result<Self> {
        if let Some(contact) = &contact
            && !(contact.starts_with("mailto:") || contact.starts_with("https://"))
        {
            bail!("the contact is a mailto: or https:// URI");
        }
        let salt = Salt::new(HKDF_SHA256, b"caelum-push");
        let prk = salt.extract(secret);
        // A scalar outside the curve's order is rejected; the next counter
        // gives another (with odds of about 2^-32 that it is needed).
        for counter in 0u8..=255 {
            let mut scalar = [0u8; 32];
            prk.expand(&[b"VAPID key", &[counter]], Len32)
                .and_then(|okm| okm.fill(&mut scalar))
                .map_err(|_| anyhow!("HKDF failed"))?;
            let Ok(agreement) = PrivateKey::from_private_key(&ECDH_P256, &scalar) else {
                continue;
            };
            let public = agreement
                .compute_public_key()
                .map_err(|_| anyhow!("no public key"))?;
            let key = EcdsaKeyPair::from_private_key_and_public_key(
                &ECDSA_P256_SHA256_FIXED_SIGNING,
                &scalar,
                public.as_ref(),
            )
            .map_err(|e| anyhow!("not a signing key: {e}"))?;
            return Ok(Self {
                key,
                public: URL_SAFE_NO_PAD.encode(public.as_ref()),
                contact,
                rng: SystemRandom::new(),
            });
        }
        bail!("no VAPID key from the key file")
    }

    /// The public key, uncompressed and base64url.
    pub fn public_key(&self) -> &str {
        &self.public
    }

    /// The `Authorization` header for a push to `endpoint`, valid from `now`.
    pub fn authorization(&self, endpoint: &Url, now: SystemTime) -> Result<String> {
        let audience = endpoint.origin().ascii_serialization();
        if audience == "null" {
            bail!("the endpoint has no origin");
        }
        let expires = (now + LIFETIME)
            .duration_since(UNIX_EPOCH)
            .map_err(|_| anyhow!("the clock is before 1970"))?
            .as_secs();
        let mut claims = format!("{{\"aud\":{},\"exp\":{expires}", json_string(&audience));
        if let Some(contact) = &self.contact {
            claims.push_str(&format!(",\"sub\":{}", json_string(contact)));
        }
        claims.push('}');
        let signing_input = format!("{JWT_HEADER}.{}", URL_SAFE_NO_PAD.encode(claims));
        let signature = self
            .key
            .sign(&self.rng, signing_input.as_bytes())
            .map_err(|_| anyhow!("signing failed"))?;
        Ok(format!(
            "vapid t={signing_input}.{}, k={}",
            URL_SAFE_NO_PAD.encode(signature.as_ref()),
            self.public
        ))
    }
}

struct Len32;

impl KeyType for Len32 {
    fn len(&self) -> usize {
        32
    }
}

/// A JSON string literal.
fn json_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};

    /// The JWT and key of an `Authorization: vapid` header.
    fn parts(header: &str) -> (String, String) {
        let rest = header.strip_prefix("vapid t=").unwrap();
        let (jwt, key) = rest.split_once(", k=").unwrap();
        (jwt.to_owned(), key.to_owned())
    }

    #[test]
    fn signs_pushes_for_the_endpoint_origin() {
        let vapid = Vapid::derive(&[7; 32], Some("mailto:push@example.net".into())).unwrap();
        let endpoint = Url::parse("https://push.example.net:8443/upAbc?up=1").unwrap();
        let now = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let (jwt, key) = parts(&vapid.authorization(&endpoint, now).unwrap());
        assert_eq!(key, vapid.public_key());

        let (signing_input, signature) = jwt.rsplit_once('.').unwrap();
        let public = URL_SAFE_NO_PAD.decode(&key).unwrap();
        assert_eq!(public.len(), 65);
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &public)
            .verify(
                signing_input.as_bytes(),
                &URL_SAFE_NO_PAD.decode(signature).unwrap(),
            )
            .expect("a valid signature");

        let (header, claims) = signing_input.split_once('.').unwrap();
        assert_eq!(
            URL_SAFE_NO_PAD.decode(header).unwrap(),
            br#"{"typ":"JWT","alg":"ES256"}"#
        );
        assert_eq!(
            String::from_utf8(URL_SAFE_NO_PAD.decode(claims).unwrap()).unwrap(),
            r#"{"aud":"https://push.example.net:8443","exp":1800043200,"sub":"mailto:push@example.net"}"#
        );
    }

    #[test]
    fn the_key_follows_the_secret() {
        let a = Vapid::derive(&[1; 32], None).unwrap();
        assert_eq!(
            a.public_key(),
            Vapid::derive(&[1; 32], None).unwrap().public_key()
        );
        assert_ne!(
            a.public_key(),
            Vapid::derive(&[2; 32], None).unwrap().public_key()
        );
        // Browsers hold on to it, so the way it is derived stays.
        assert_eq!(
            a.public_key(),
            "BE90cz5jvcAi6DmaFQSW-bF48s7IOLY3CRmHl3_K8tm9Y4OfRx-2fRsV0el6rO4jkENvVNkDp37m8dDO5TjzKtM"
        );
    }

    #[test]
    fn without_a_contact_there_is_no_subject() {
        let vapid = Vapid::derive(&[3; 32], None).unwrap();
        let endpoint = Url::parse("https://push.example.net/x").unwrap();
        let (jwt, _) = parts(&vapid.authorization(&endpoint, UNIX_EPOCH).unwrap());
        let claims = jwt.split('.').nth(1).unwrap();
        assert_eq!(
            URL_SAFE_NO_PAD.decode(claims).unwrap(),
            br#"{"aud":"https://push.example.net","exp":43200}"#
        );
        assert!(Vapid::derive(&[3; 32], Some("someone".into())).is_err());
    }

    #[test]
    fn json_strings_are_escaped() {
        assert_eq!(json_string("a\"b\\c\n"), r#""a\"b\\c\u000a""#);
    }
}
