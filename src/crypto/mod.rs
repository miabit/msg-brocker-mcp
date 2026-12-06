pub mod aead;
pub mod envelope;
pub mod kdf;
pub mod keys;

use sha3::{Digest, Sha3_384};

/// Hex-encoded SHA3-384 digest (tokens, idempotency and provider-id index keys).
pub fn sha3_384_hex(data: &[u8]) -> String {
    hex::encode(Sha3_384::digest(data))
}
