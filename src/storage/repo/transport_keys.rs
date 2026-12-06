use anyhow::{Result, bail};

use crate::storage::tables::TRANSPORT_KEYS;
use crate::storage::{Scope, TxRead, WriteTx};

/// Addresses `{user}:{account}:{kind}:{ns}:{key}` inside `transport_keys`.
#[derive(Debug, Clone)]
pub struct KeyPath {
    pub user_id: String,
    pub account_id: String,
    pub kind: String,
}

impl KeyPath {
    pub fn new(user_id: &str, account_id: &str, kind: &str) -> Self {
        Self {
            user_id: user_id.to_string(),
            account_id: account_id.to_string(),
            kind: kind.to_string(),
        }
    }

    fn prefix(&self, ns: &str) -> Result<String> {
        if ns.is_empty() || ns.contains(':') {
            bail!("invalid key namespace {ns:?}");
        }
        Ok(format!("{}:{}:{}:{ns}:", self.user_id, self.account_id, self.kind))
    }

    fn full(&self, ns: &str, key: &str) -> Result<String> {
        if key.is_empty() {
            bail!("key must not be empty");
        }
        Ok(format!("{}{key}", self.prefix(ns)?))
    }

    fn scope(&self) -> Scope<'_> {
        Scope::Tenant(&self.user_id)
    }
}

pub fn get(r: &impl TxRead, path: &KeyPath, ns: &str, key: &str) -> Result<Option<Vec<u8>>> {
    Ok(r
        .get_bytes(TRANSPORT_KEYS, path.scope(), &path.full(ns, key)?)?
        .map(|v| v.to_vec()))
}

pub fn put(tx: &WriteTx<'_>, path: &KeyPath, ns: &str, key: &str, value: &[u8]) -> Result<()> {
    tx.put_bytes(TRANSPORT_KEYS, path.scope(), &path.full(ns, key)?, value)
}

pub fn delete(tx: &WriteTx<'_>, path: &KeyPath, ns: &str, key: &str) -> Result<bool> {
    tx.remove(TRANSPORT_KEYS, &path.full(ns, key)?)
}

pub fn list(r: &impl TxRead, path: &KeyPath, ns: &str) -> Result<Vec<String>> {
    let prefix = path.prefix(ns)?;
    Ok(r
        .keys(TRANSPORT_KEYS, &prefix)?
        .into_iter()
        .filter_map(|k| k.strip_prefix(&prefix).map(str::to_string))
        .collect())
}
