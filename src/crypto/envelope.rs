use anyhow::{Result, bail};
use rand::{Rng, rng};
use zeroize::Zeroizing;

const VERSION: u8 = 1;
const HEADER_LEN: usize = 6;
const TAG_LEN: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CipherSuiteId {
    XChaCha20Poly1305 = 0x01,
    Aes256GcmSiv = 0x02,
}

impl TryFrom<u8> for CipherSuiteId {
    type Error = anyhow::Error;

    fn try_from(value: u8) -> Result<Self> {
        match value {
            0x01 => Ok(Self::XChaCha20Poly1305),
            0x02 => Ok(Self::Aes256GcmSiv),
            _ => bail!("unknown cipher suite ID: 0x{value:02x}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CryptoEnvelope {
    pub version: u8,
    pub suite_id: CipherSuiteId,
    pub key_epoch: u32,
    pub nonce: Vec<u8>,
    pub ciphertext_with_tag: Vec<u8>,
}

impl CryptoEnvelope {
    pub fn new(
        suite_id: CipherSuiteId,
        key_epoch: u32,
        nonce: Vec<u8>,
        ciphertext_with_tag: Vec<u8>,
    ) -> Self {
        Self {
            version: VERSION,
            suite_id,
            key_epoch,
            nonce,
            ciphertext_with_tag,
        }
    }

    pub fn serialize(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(
            HEADER_LEN + self.nonce.len() + self.ciphertext_with_tag.len(),
        );
        bytes.push(self.version);
        bytes.push(self.suite_id as u8);
        bytes.extend_from_slice(&self.key_epoch.to_be_bytes());
        bytes.extend_from_slice(&self.nonce);
        bytes.extend_from_slice(&self.ciphertext_with_tag);
        bytes
    }

    pub fn deserialize(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < HEADER_LEN {
            bail!("envelope is shorter than its header");
        }
        if bytes[0] != VERSION {
            bail!("unsupported envelope version: {}", bytes[0]);
        }

        let suite_id = CipherSuiteId::try_from(bytes[1])?;
        let nonce_len = match suite_id {
            CipherSuiteId::XChaCha20Poly1305 => 24,
            CipherSuiteId::Aes256GcmSiv => 12,
        };
        let payload_start = HEADER_LEN + nonce_len;
        if bytes.len() < payload_start + TAG_LEN {
            bail!("envelope is truncated or has no authentication tag");
        }

        Ok(Self {
            version: bytes[0],
            suite_id,
            key_epoch: u32::from_be_bytes(bytes[2..6].try_into()?),
            nonce: bytes[HEADER_LEN..payload_start].to_vec(),
            ciphertext_with_tag: bytes[payload_start..].to_vec(),
        })
    }

    pub fn aad_for_record(
        version: u8,
        suite_id: CipherSuiteId,
        key_epoch: u32,
        table_name: &str,
        record_key: &str,
    ) -> String {
        format!("{version}:{}:{key_epoch}:{table_name}:{record_key}", suite_id as u8)
    }
}

pub type SecureKey = Zeroizing<[u8; 32]>;

pub fn generate_secure_key() -> SecureKey {
    let mut key = SecureKey::default();
    rng().fill_bytes(&mut key[..]);
    key
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn envelope_round_trip_preserves_fields() {
        let envelope = CryptoEnvelope::new(
            CipherSuiteId::Aes256GcmSiv,
            0x0102_0304,
            vec![7; 12],
            vec![9; 32],
        );

        assert_eq!(CryptoEnvelope::deserialize(&envelope.serialize()).unwrap(), envelope);
    }

    #[test]
    fn rejects_unknown_suite_and_truncated_data() {
        assert!(CryptoEnvelope::deserialize(&[1, 0xff, 0, 0, 0, 1]).is_err());
        assert!(CryptoEnvelope::deserialize(&[1, 1, 0, 0, 0, 1]).is_err());
    }
}