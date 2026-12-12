// SPDX-License-Identifier: GPL-3.0-or-later
//! Web Push message encryption (RFC 8291, with the aes128gcm content coding
//! of RFC 8188), so that the push service between here and the phone sees
//! only an opaque blob. UnifiedPush receivers decrypt it.

use anyhow::{Result, anyhow, bail};
use aws_lc_rs::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::agreement::{self, ECDH_P256, PrivateKey, UnparsedPublicKey};
use aws_lc_rs::hkdf::{HKDF_SHA256, KeyType, Salt};

/// The record size in the header. A push is one record, well under this.
const RECORD_SIZE: u32 = 4096;
/// The header: salt, record size, key id length and the key id, which is
/// the sender's public key.
const HEADER_LEN: usize = 16 + 4 + 1 + 65;
/// The delimiter after the last (and only) record's plaintext.
const LAST_RECORD: u8 = 2;
/// AES-GCM's tag.
const TAG_LEN: usize = 16;

/// Encrypts a push for a receiver's public key and authentication secret,
/// with a fresh key pair and salt.
pub fn encrypt(p256dh: &[u8; 65], auth: &[u8; 16], plaintext: &[u8]) -> Result<Vec<u8>> {
    let sender = PrivateKey::generate(&ECDH_P256).map_err(|_| anyhow!("no key pair"))?;
    let mut salt = [0u8; 16];
    aws_lc_rs::rand::fill(&mut salt).map_err(|_| anyhow!("no randomness"))?;
    encrypt_with(&sender, &salt, p256dh, auth, plaintext)
}

fn encrypt_with(
    sender: &PrivateKey,
    salt: &[u8; 16],
    p256dh: &[u8; 65],
    auth: &[u8; 16],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    if plaintext.len() + 1 + TAG_LEN > RECORD_SIZE as usize {
        bail!(
            "a push holds at most {} bytes",
            RECORD_SIZE as usize - 1 - TAG_LEN
        );
    }
    let sender_public = sender
        .compute_public_key()
        .map_err(|_| anyhow!("no public key"))?;
    let sender_public: [u8; 65] = sender_public
        .as_ref()
        .try_into()
        .map_err(|_| anyhow!("public key not uncompressed P-256"))?;
    let secret = agreement::agree(
        sender,
        UnparsedPublicKey::new(&ECDH_P256, p256dh),
        anyhow!("the receiver's public key is not a P-256 point"),
        |shared| Ok(shared.to_vec()),
    )?;
    let (key, nonce) = content_keys(&secret, auth, p256dh, &sender_public, salt)?;
    let mut body = plaintext.to_vec();
    body.push(LAST_RECORD);
    key.seal_in_place_append_tag(nonce, Aad::empty(), &mut body)
        .map_err(|_| anyhow!("encryption failed"))?;
    let mut message = Vec::with_capacity(HEADER_LEN + body.len());
    message.extend_from_slice(salt);
    message.extend_from_slice(&RECORD_SIZE.to_be_bytes());
    message.push(65);
    message.extend_from_slice(&sender_public);
    message.extend_from_slice(&body);
    Ok(message)
}

/// Decrypts a push with the receiver's key pair and authentication secret,
/// as a UnifiedPush receiver does. For tests and debugging.
pub fn decrypt(private: &[u8; 32], auth: &[u8; 16], message: &[u8]) -> Result<Vec<u8>> {
    if message.len() < HEADER_LEN + TAG_LEN || message[20] != 65 {
        bail!("not an aes128gcm push with a P-256 key id");
    }
    let salt: [u8; 16] = message[..16].try_into()?;
    let sender_public: [u8; 65] = message[21..HEADER_LEN].try_into()?;
    let receiver = PrivateKey::from_private_key(&ECDH_P256, private)
        .map_err(|_| anyhow!("not a P-256 private key"))?;
    let receiver_public: [u8; 65] = receiver
        .compute_public_key()
        .map_err(|_| anyhow!("no public key"))?
        .as_ref()
        .try_into()?;
    let secret = agreement::agree(
        &receiver,
        UnparsedPublicKey::new(&ECDH_P256, &sender_public),
        anyhow!("the sender's key id is not a P-256 point"),
        |shared| Ok(shared.to_vec()),
    )?;
    let (key, nonce) = content_keys(&secret, auth, &receiver_public, &sender_public, &salt)?;
    let mut body = message[HEADER_LEN..].to_vec();
    let plain = key
        .open_in_place(nonce, Aad::empty(), &mut body)
        .map_err(|_| anyhow!("decryption failed"))?;
    // Padding is zeros after the delimiter.
    let end = plain
        .iter()
        .rposition(|&b| b != 0)
        .filter(|&i| plain[i] == LAST_RECORD)
        .ok_or_else(|| anyhow!("no last-record delimiter"))?;
    Ok(plain[..end].to_vec())
}

/// The content encryption key and nonce (RFC 8291 §3.4, RFC 8188 §2.2).
fn content_keys(
    ecdh_secret: &[u8],
    auth: &[u8; 16],
    receiver_public: &[u8; 65],
    sender_public: &[u8; 65],
    salt: &[u8; 16],
) -> Result<(LessSafeKey, Nonce)> {
    let key_info = [
        b"WebPush: info\0".as_slice(),
        receiver_public,
        sender_public,
    ]
    .concat();
    let ikm: [u8; 32] = expand(&Salt::new(HKDF_SHA256, auth), ecdh_secret, &key_info)?;
    let prk = Salt::new(HKDF_SHA256, salt);
    let cek: [u8; 16] = expand(&prk, &ikm, b"Content-Encoding: aes128gcm\0")?;
    let nonce: [u8; 12] = expand(&prk, &ikm, b"Content-Encoding: nonce\0")?;
    let key = UnboundKey::new(&AES_128_GCM, &cek).map_err(|_| anyhow!("bad key"))?;
    Ok((LessSafeKey::new(key), Nonce::assume_unique_for_key(nonce)))
}

/// HKDF-SHA-256 extract with the salt, then expand to `N` bytes.
fn expand<const N: usize>(salt: &Salt, ikm: &[u8], info: &[u8]) -> Result<[u8; N]> {
    struct Len(usize);
    impl KeyType for Len {
        fn len(&self) -> usize {
            self.0
        }
    }
    let mut out = [0u8; N];
    salt.extract(ikm)
        .expand(&[info], Len(N))
        .and_then(|okm| okm.fill(&mut out))
        .map_err(|_| anyhow!("HKDF failed"))?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    fn b64(s: &str) -> Vec<u8> {
        URL_SAFE_NO_PAD.decode(s).unwrap()
    }

    // RFC 8291, Section 5 and Appendix A.
    const PLAINTEXT: &str = "V2hlbiBJIGdyb3cgdXAsIEkgd2FudCB0byBiZSBhIHdhdGVybWVsb24";
    const AS_PRIVATE: &str = "yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw";
    const UA_PUBLIC: &str =
        "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4";
    const UA_PRIVATE: &str = "q1dXpw3UpT5VOmu_cf_v6ih07Aems3njxI-JWgLcM94";
    const SALT: &str = "DGv6ra1nlYgDCS1FRnbzlw";
    const AUTH: &str = "BTBZMqHH6r4Tts7J_aSIgg";
    const HEADER: &str = "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27ml\
                          mlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8";
    const CIPHERTEXT: &str =
        "8pfeW0KbunFT06SuDKoJH9Ql87S1QUrdirN6GcG7sFz1y1sqLgVi1VhjVkHsUoEsbI_0LpXMuGvnzQ";

    fn message() -> Vec<u8> {
        [b64(HEADER), b64(CIPHERTEXT)].concat()
    }

    #[test]
    fn encrypts_the_rfc_example() {
        let sender = PrivateKey::from_private_key(&ECDH_P256, &b64(AS_PRIVATE)).unwrap();
        let encrypted = encrypt_with(
            &sender,
            &b64(SALT).try_into().unwrap(),
            &b64(UA_PUBLIC).try_into().unwrap(),
            &b64(AUTH).try_into().unwrap(),
            &b64(PLAINTEXT),
        )
        .unwrap();
        assert_eq!(encrypted, message());
    }

    #[test]
    fn decrypts_the_rfc_example() {
        let plain = decrypt(
            &b64(UA_PRIVATE).try_into().unwrap(),
            &b64(AUTH).try_into().unwrap(),
            &message(),
        )
        .unwrap();
        assert_eq!(plain, b"When I grow up, I want to be a watermelon");
    }

    #[test]
    fn what_it_encrypts_decrypts() {
        use aws_lc_rs::encoding::{AsBigEndian as _, EcPrivateKeyBin};
        let receiver = PrivateKey::generate(&ECDH_P256).unwrap();
        let public: [u8; 65] = receiver
            .compute_public_key()
            .unwrap()
            .as_ref()
            .try_into()
            .unwrap();
        let private: EcPrivateKeyBin = receiver.as_be_bytes().unwrap();
        let private: [u8; 32] = private.as_ref().try_into().unwrap();
        let auth = [9; 16];
        let message = encrypt(&public, &auth, b"{\"wake\":true}").unwrap();
        assert_eq!(
            decrypt(&private, &auth, &message).unwrap(),
            b"{\"wake\":true}"
        );
        assert!(decrypt(&private, &[8; 16], &message).is_err());
    }
}
