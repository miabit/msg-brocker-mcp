use anyhow::{Result, bail};
use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::SimpleHkdf;
use rand::{Rng, rng};
use sha3::Sha3_384;
use zeroize::Zeroizing;

use crate::crypto::envelope::SecureKey;

pub const ARGON2_MEMORY_KIB: u32 = 65_536;
pub const ARGON2_ITERATIONS: u32 = 3;
pub const ARGON2_PARALLELISM: u32 = 4;
pub const KEY_LEN: usize = 32;

pub fn derive_skek(master_secret: &[u8], boot_salt: &[u8]) -> Result<SecureKey> {
    if boot_salt.len() != 32 {
        bail!("boot salt must be exactly 32 bytes");
    }
    if master_secret.is_empty() {
        bail!("master secret must not be empty");
    }

    let params = Params::new(
        ARGON2_MEMORY_KIB,
        ARGON2_ITERATIONS,
        ARGON2_PARALLELISM,
        Some(KEY_LEN),
    )
    .map_err(|e| anyhow::anyhow!("invalid Argon2id parameters: {e}"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    argon2
        .hash_password_into(master_secret, boot_salt, &mut *key)
        .map_err(|e| anyhow::anyhow!("Argon2id SKEK derivation failed: {e}"))?;
    Ok(key)
}

pub fn derive_subkey(input_key_material: &[u8], info: &str) -> Result<SecureKey> {
    if input_key_material.len() < 16 {
        bail!("HKDF input key material must be at least 16 bytes");
    }
    let hkdf = SimpleHkdf::<Sha3_384>::new(None, input_key_material);
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    hkdf.expand(info.as_bytes(), &mut *key)
        .map_err(|_| anyhow::anyhow!("HKDF-SHA3-384 expansion failed"))?;
    Ok(key)
}

pub fn generate_boot_salt() -> [u8; 32] {
    let mut salt = [0u8; 32];
    rng().fill_bytes(&mut salt);
    salt
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derives_repeatable_skek_and_domain_separated_subkeys() {
        let salt = generate_boot_salt();
        let first = derive_skek(b"test master secret", &salt).unwrap();
        let second = derive_skek(b"test master secret", &salt).unwrap();
        assert_eq!(&*first, &*second);

        let accounts = derive_subkey(&first[..], "table:accounts:epoch:1").unwrap();
        let inbox = derive_subkey(&first[..], "table:inbox:epoch:1").unwrap();
        assert_ne!(&*accounts, &*inbox);
    }

    #[test]
    fn rejects_invalid_kdf_inputs() {
        assert!(derive_skek(b"secret", b"short").is_err());
        assert!(derive_subkey(b"too short", "table:users").is_err());
    }
}