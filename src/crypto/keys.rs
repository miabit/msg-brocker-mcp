use anyhow::{Result, bail};

use crate::crypto::{
    aead,
    envelope::{CipherSuiteId, CryptoEnvelope, SecureKey, generate_secure_key},
    kdf,
};

pub fn generate_udek() -> SecureKey {
    generate_secure_key()
}

pub fn wrap_udek(skek: &SecureKey, user_id: &str, udek: &SecureKey, key_epoch: u32) -> Result<Vec<u8>> {
    let aad = udek_aad(user_id, key_epoch);
    aead::encrypt(
        CipherSuiteId::XChaCha20Poly1305,
        skek,
        key_epoch,
        &udek[..],
        aad.as_bytes(),
    )
}

pub fn unwrap_udek(skek: &SecureKey, user_id: &str, wrapped: &[u8]) -> Result<SecureKey> {
    let envelope = CryptoEnvelope::deserialize(wrapped)?;
    let aad = udek_aad(user_id, envelope.key_epoch);
    let plaintext = aead::decrypt(skek, wrapped, aad.as_bytes())?;
    if plaintext.len() != 32 {
        bail!("unwrapped tenant key has an invalid length");
    }
    let mut udek = SecureKey::default();
    udek.copy_from_slice(&plaintext);
    Ok(udek)
}

pub fn derive_table_key(udek: &SecureKey, table_name: &str, key_epoch: u32) -> Result<SecureKey> {
    kdf::derive_subkey(&udek[..], &format!("table:{table_name}:epoch:{key_epoch}"))
}

fn udek_aad(user_id: &str, key_epoch: u32) -> String {
    CryptoEnvelope::aad_for_record(
        1,
        CipherSuiteId::XChaCha20Poly1305,
        key_epoch,
        "users",
        &format!("{user_id}:wrapped_udek"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tenant_key_wrap_round_trip_and_identity_binding() {
        let skek = generate_secure_key();
        let udek = generate_udek();
        let wrapped = wrap_udek(&skek, "tenant-a", &udek, 3).unwrap();
        let unwrapped = unwrap_udek(&skek, "tenant-a", &wrapped).unwrap();
        assert_eq!(&*udek, &*unwrapped);
        assert!(unwrap_udek(&skek, "tenant-b", &wrapped).is_err());

        let accounts = derive_table_key(&udek, "accounts", 3).unwrap();
        let inbox = derive_table_key(&udek, "inbox", 3).unwrap();
        assert_ne!(&*accounts, &*inbox);
    }
}