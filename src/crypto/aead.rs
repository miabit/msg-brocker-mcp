use aes_gcm_siv::{Aes256GcmSiv, Nonce as AesNonce};
use anyhow::{Context, Result};
use chacha20poly1305::{XChaCha20Poly1305, XNonce, aead::{Aead, KeyInit, Payload}};
use rand::{Rng, rng};

use crate::crypto::envelope::{CipherSuiteId, CryptoEnvelope, SecureKey};

pub fn encrypt(
    suite_id: CipherSuiteId,
    key: &SecureKey,
    key_epoch: u32,
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>> {
    let (nonce, ciphertext_with_tag) = match suite_id {
        CipherSuiteId::XChaCha20Poly1305 => encrypt_xchacha20(key, plaintext, aad)?,
        CipherSuiteId::Aes256GcmSiv => encrypt_aes_gcm_siv(key, plaintext, aad)?,
    };
    Ok(CryptoEnvelope::new(suite_id, key_epoch, nonce, ciphertext_with_tag).serialize())
}

pub fn decrypt(key: &SecureKey, encrypted_data: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let envelope = CryptoEnvelope::deserialize(encrypted_data)?;
    match envelope.suite_id {
        CipherSuiteId::XChaCha20Poly1305 => decrypt_xchacha20(key, &envelope, aad),
        CipherSuiteId::Aes256GcmSiv => decrypt_aes_gcm_siv(key, &envelope, aad),
    }
}

fn encrypt_xchacha20(
    key: &SecureKey,
    plaintext: &[u8],
    aad: &[u8],
) -> Result<(Vec<u8>, Vec<u8>)> {
    let cipher = XChaCha20Poly1305::new_from_slice(&key[..])
        .context("invalid XChaCha20-Poly1305 key")?;
    let mut nonce = [0u8; 24];
    rng().fill_bytes(&mut nonce);
    let ciphertext = cipher
        .encrypt(&XNonce::try_from(&nonce[..])?, Payload { msg: plaintext, aad })
        .map_err(|_| anyhow::anyhow!("XChaCha20-Poly1305 encryption failed"))?;
    Ok((nonce.to_vec(), ciphertext))
}

fn decrypt_xchacha20(
    key: &SecureKey,
    envelope: &CryptoEnvelope,
    aad: &[u8],
) -> Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new_from_slice(&key[..])
        .context("invalid XChaCha20-Poly1305 key")?;
    cipher
        .decrypt(
            &XNonce::try_from(&envelope.nonce[..])?,
            Payload {
                msg: &envelope.ciphertext_with_tag,
                aad,
            },
        )
        .map_err(|_| anyhow::anyhow!("XChaCha20-Poly1305 authentication failed"))
}

fn encrypt_aes_gcm_siv(
    key: &SecureKey,
    plaintext: &[u8],
    aad: &[u8],
) -> Result<(Vec<u8>, Vec<u8>)> {
    let cipher = Aes256GcmSiv::new_from_slice(&key[..]).context("invalid AES-256-GCM-SIV key")?;
    let mut nonce = [0u8; 12];
    rng().fill_bytes(&mut nonce);
    let ciphertext = cipher
        .encrypt(&AesNonce::try_from(&nonce[..])?, Payload { msg: plaintext, aad })
        .map_err(|_| anyhow::anyhow!("AES-256-GCM-SIV encryption failed"))?;
    Ok((nonce.to_vec(), ciphertext))
}

fn decrypt_aes_gcm_siv(
    key: &SecureKey,
    envelope: &CryptoEnvelope,
    aad: &[u8],
) -> Result<Vec<u8>> {
    let cipher = Aes256GcmSiv::new_from_slice(&key[..]).context("invalid AES-256-GCM-SIV key")?;
    cipher
        .decrypt(
            &AesNonce::try_from(&envelope.nonce[..])?,
            Payload {
                msg: &envelope.ciphertext_with_tag,
                aad,
            },
        )
        .map_err(|_| anyhow::anyhow!("AES-256-GCM-SIV authentication failed"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::envelope::generate_secure_key;

    #[test]
    fn both_suites_round_trip() {
        let key = generate_secure_key();
        let message = b"cipher suite test";
        for suite in [CipherSuiteId::XChaCha20Poly1305, CipherSuiteId::Aes256GcmSiv] {
            let ciphertext = encrypt(suite, &key, 7, message, b"table:key").unwrap();
            assert_eq!(decrypt(&key, &ciphertext, b"table:key").unwrap(), message);
            assert_eq!(CryptoEnvelope::deserialize(&ciphertext).unwrap().key_epoch, 7);
        }
    }

    #[test]
    fn rejects_tampering_wrong_key_and_swapped_aad() {
        let key = generate_secure_key();
        let wrong_key = generate_secure_key();
        for suite in [CipherSuiteId::XChaCha20Poly1305, CipherSuiteId::Aes256GcmSiv] {
            let mut ciphertext = encrypt(suite, &key, 1, b"secret", b"accounts:user").unwrap();
            assert!(decrypt(&wrong_key, &ciphertext, b"accounts:user").is_err());
            assert!(decrypt(&key, &ciphertext, b"accounts:other-user").is_err());
            *ciphertext.last_mut().unwrap() ^= 1;
            assert!(decrypt(&key, &ciphertext, b"accounts:user").is_err());
        }
    }
}