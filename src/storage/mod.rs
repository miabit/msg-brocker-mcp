pub mod db;
pub mod repo;
pub mod tables;

use anyhow::{Result, bail};

pub use db::{Db, ReadTx, Scope, TxRead, WriteTx};

/// User, account and token identifiers become key segments, so `:` and other separators are banned.
pub fn validate_id(what: &str, id: &str) -> Result<()> {
    let valid = !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    if !valid {
        bail!("invalid {what} id {id:?}: use 1-64 characters from [A-Za-z0-9._-]");
    }
    Ok(())
}

pub fn now_secs() -> i64 {
    chrono::Utc::now().timestamp()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn id_validation_rejects_separators() {
        assert!(validate_id("user", "user-1.a_b").is_ok());
        assert!(validate_id("user", "a:b").is_err());
        assert!(validate_id("user", "").is_err());
        assert!(validate_id("user", &"x".repeat(65)).is_err());
    }
}
