use anyhow::Result;
use serde::{Deserialize, Serialize};

use crate::storage::repo::users;
use crate::storage::tables::{
    ACCOUNTS, INBOX_EVENTS, OUTBOX_IDEM, OUTBOX_PROVIDER_IDX, OUTBOX_STATUS, TRANSPORT_KEYS,
};
use crate::storage::{Scope, TxRead, WriteTx, validate_id};

pub const DEFAULT_INBOX_TTL_SECS: u64 = 24 * 60 * 60;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AccountRecord {
    pub account_id: String,
    /// Transport kind, e.g. `mock`, later `whatsapp` or `signal`.
    pub kind: String,
    pub label: String,
    pub identifier: String,
    pub enabled: bool,
    pub inbox_ttl_secs: u64,
    #[serde(default)]
    pub config: serde_json::Value,
    pub created_at: i64,
}

fn key(user_id: &str, account_id: &str) -> String {
    format!("{user_id}:{account_id}")
}

pub fn put(tx: &WriteTx<'_>, user_id: &str, account: &AccountRecord) -> Result<()> {
    validate_id("account", &account.account_id)?;
    tx.put(
        ACCOUNTS,
        Scope::Tenant(user_id),
        &key(user_id, &account.account_id),
        account,
    )
}

pub fn get(r: &impl TxRead, user_id: &str, account_id: &str) -> Result<Option<AccountRecord>> {
    r.get(ACCOUNTS, Scope::Tenant(user_id), &key(user_id, account_id))
}

pub fn list(r: &impl TxRead, user_id: &str) -> Result<Vec<AccountRecord>> {
    Ok(r
        .scan(ACCOUNTS, Scope::Tenant(user_id), &format!("{user_id}:"))?
        .into_iter()
        .map(|(_, account)| account)
        .collect())
}

/// Every account of every tenant, used at boot and by the sweeper.
pub fn list_all(r: &impl TxRead) -> Result<Vec<(String, AccountRecord)>> {
    let mut out = Vec::new();
    for user_id in users::list_ids(r)? {
        for account in list(r, &user_id)? {
            out.push((user_id.clone(), account));
        }
    }
    Ok(out)
}

/// Removes the account together with its transport keys, inbox and outbox records.
/// Orphaned `outbox_expiry` entries are dropped later by the sweeper.
pub fn delete(tx: &WriteTx<'_>, user_id: &str, account_id: &str) -> Result<bool> {
    let existed = tx.remove(ACCOUNTS, &key(user_id, account_id))?;
    let prefix = format!("{user_id}:{account_id}:");
    for table in [
        TRANSPORT_KEYS,
        INBOX_EVENTS,
        OUTBOX_STATUS,
        OUTBOX_PROVIDER_IDX,
        OUTBOX_IDEM,
    ] {
        tx.remove_prefix(table, &prefix)?;
    }
    Ok(existed)
}
