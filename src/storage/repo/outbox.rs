use anyhow::Result;
use serde::{Deserialize, Serialize};

use crate::crypto::sha3_384_hex;
use crate::storage::tables::{OUTBOX_EXPIRY, OUTBOX_IDEM, OUTBOX_PROVIDER_IDX, OUTBOX_STATUS};
use crate::storage::{Scope, TxRead, WriteTx};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MessageStatus {
    Queued,
    Dispatched,
    Delivered,
    Read,
    Failed,
}

impl MessageStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Dispatched => "dispatched",
            Self::Delivered => "delivered",
            Self::Read => "read",
            Self::Failed => "failed",
        }
    }

    fn rank(self) -> u8 {
        match self {
            Self::Queued => 0,
            Self::Dispatched => 1,
            Self::Delivered => 2,
            Self::Read => 3,
            Self::Failed => 4,
        }
    }

    /// Receipts can arrive out of order; never move a message backwards.
    pub fn can_transition_to(self, next: Self) -> bool {
        match next {
            Self::Failed => matches!(self, Self::Queued | Self::Dispatched),
            _ => self != Self::Failed && next.rank() > self.rank(),
        }
    }
}

impl std::fmt::Display for MessageStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OutboxRecord {
    pub message_id: String,
    pub account_id: String,
    pub recipient_hash: String,
    pub status: MessageStatus,
    pub provider_message_id: Option<String>,
    pub idempotency_key_hash: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
    pub expires_at: i64,
    pub error: Option<String>,
}

/// Plaintext value of `outbox_expiry`; lets the sweeper drop indexes without decrypting records.
#[derive(Debug, Default, Serialize, Deserialize)]
struct ExpiryEntry {
    idem_key: Option<String>,
    provider_key: Option<String>,
}

fn record_key(user_id: &str, account_id: &str, message_id: &str) -> String {
    format!("{user_id}:{account_id}:{message_id}")
}

fn idem_key(user_id: &str, account_id: &str, idempotency_key: &str) -> String {
    format!("{user_id}:{account_id}:{}", sha3_384_hex(idempotency_key.as_bytes()))
}

fn provider_key(user_id: &str, account_id: &str, provider_id: &str) -> String {
    format!("{user_id}:{account_id}:{}", sha3_384_hex(provider_id.as_bytes()))
}

fn expiry_key(expires_at: i64, user_id: &str, account_id: &str, message_id: &str) -> String {
    format!("{:016x}:{user_id}:{account_id}:{message_id}", expires_at.max(0) as u64)
}

pub fn insert(
    tx: &WriteTx<'_>,
    user_id: &str,
    record: &OutboxRecord,
    idempotency_key: Option<&str>,
) -> Result<()> {
    let scope = Scope::Tenant(user_id);
    let account = &record.account_id;
    tx.put(OUTBOX_STATUS, scope, &record_key(user_id, account, &record.message_id), record)?;
    let mut entry = ExpiryEntry::default();
    if let Some(idem) = idempotency_key {
        let key = idem_key(user_id, account, idem);
        tx.put(OUTBOX_IDEM, scope, &key, &record.message_id)?;
        entry.idem_key = Some(key);
    }
    write_expiry(tx, user_id, record, &entry)
}

pub fn get(r: &impl TxRead, user_id: &str, account_id: &str, message_id: &str) -> Result<Option<OutboxRecord>> {
    r.get(
        OUTBOX_STATUS,
        Scope::Tenant(user_id),
        &record_key(user_id, account_id, message_id),
    )
}

pub fn find_by_idempotency_key(
    r: &impl TxRead,
    user_id: &str,
    account_id: &str,
    idempotency_key: &str,
) -> Result<Option<OutboxRecord>> {
    let message_id: Option<String> = r.get(
        OUTBOX_IDEM,
        Scope::Tenant(user_id),
        &idem_key(user_id, account_id, idempotency_key),
    )?;
    match message_id {
        Some(id) => get(r, user_id, account_id, &id),
        None => Ok(None),
    }
}

pub fn find_by_provider_id(
    r: &impl TxRead,
    user_id: &str,
    account_id: &str,
    provider_id: &str,
) -> Result<Option<OutboxRecord>> {
    let message_id: Option<String> = r.get(
        OUTBOX_PROVIDER_IDX,
        Scope::Tenant(user_id),
        &provider_key(user_id, account_id, provider_id),
    )?;
    match message_id {
        Some(id) => get(r, user_id, account_id, &id),
        None => Ok(None),
    }
}

pub fn update(tx: &WriteTx<'_>, user_id: &str, record: &OutboxRecord) -> Result<()> {
    tx.put(
        OUTBOX_STATUS,
        Scope::Tenant(user_id),
        &record_key(user_id, &record.account_id, &record.message_id),
        record,
    )
}

/// Records the transport's message id and indexes it so receipts can be mapped back.
pub fn set_provider_id(tx: &WriteTx<'_>, user_id: &str, record: &mut OutboxRecord, provider_id: &str) -> Result<()> {
    record.provider_message_id = Some(provider_id.to_string());
    update(tx, user_id, record)?;
    let key = provider_key(user_id, &record.account_id, provider_id);
    tx.put(OUTBOX_PROVIDER_IDX, Scope::Tenant(user_id), &key, &record.message_id)?;
    let ekey = expiry_key(record.expires_at, user_id, &record.account_id, &record.message_id);
    let mut entry: ExpiryEntry = tx
        .get_plain(OUTBOX_EXPIRY, &ekey)?
        .and_then(|raw| serde_json::from_slice(&raw).ok())
        .unwrap_or_default();
    entry.provider_key = Some(key);
    write_expiry(tx, user_id, record, &entry)
}

fn write_expiry(tx: &WriteTx<'_>, user_id: &str, record: &OutboxRecord, entry: &ExpiryEntry) -> Result<()> {
    tx.put_plain(
        OUTBOX_EXPIRY,
        &expiry_key(record.expires_at, user_id, &record.account_id, &record.message_id),
        &serde_json::to_vec(entry)?,
    )
}

/// Purges every outbox record (and its indexes) whose `expires_at` is `<= now`.
pub fn purge_expired(tx: &WriteTx<'_>, now: i64) -> Result<usize> {
    let bound = format!("{:016x}", now.max(0) as u64);
    let mut removed = 0;
    for (key, raw) in tx.scan_plain(OUTBOX_EXPIRY, "")? {
        let Some((stamp, rest)) = key.split_once(':') else {
            tx.remove(OUTBOX_EXPIRY, &key)?;
            continue;
        };
        if stamp > bound.as_str() {
            break;
        }
        let entry: ExpiryEntry = serde_json::from_slice(&raw).unwrap_or_default();
        if tx.remove(OUTBOX_STATUS, rest)? {
            removed += 1;
        }
        if let Some(k) = entry.idem_key {
            tx.remove(OUTBOX_IDEM, &k)?;
        }
        if let Some(k) = entry.provider_key {
            tx.remove(OUTBOX_PROVIDER_IDX, &k)?;
        }
        tx.remove(OUTBOX_EXPIRY, &key)?;
    }
    Ok(removed)
}

#[cfg(test)]
mod tests {
    use super::MessageStatus::*;

    #[test]
    fn status_never_moves_backwards() {
        assert!(Queued.can_transition_to(Dispatched));
        assert!(Dispatched.can_transition_to(Read));
        assert!(!Read.can_transition_to(Delivered));
        assert!(!Failed.can_transition_to(Read));
        assert!(Dispatched.can_transition_to(Failed));
    }
}
