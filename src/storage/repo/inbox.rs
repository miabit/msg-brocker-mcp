use anyhow::Result;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::storage::tables::INBOX_EVENTS;
use crate::storage::{Scope, TxRead, WriteTx};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InboxEvent {
    /// UUIDv7; its embedded timestamp drives TTL purging.
    pub event_id: String,
    pub account_id: String,
    pub kind: String,
    pub sender: String,
    pub chat_id: String,
    pub text: Option<String>,
    pub timestamp: i64,
}

fn key(user_id: &str, account_id: &str, event_id: &str) -> String {
    format!("{user_id}:{account_id}:{event_id}")
}

pub fn insert(tx: &WriteTx<'_>, user_id: &str, event: &InboxEvent) -> Result<()> {
    tx.put(
        INBOX_EVENTS,
        Scope::Tenant(user_id),
        &key(user_id, &event.account_id, &event.event_id),
        event,
    )
}

/// Unacknowledged events in UUIDv7 (chronological) order.
pub fn list(r: &impl TxRead, user_id: &str, account_id: &str) -> Result<Vec<InboxEvent>> {
    Ok(r
        .scan(
            INBOX_EVENTS,
            Scope::Tenant(user_id),
            &format!("{user_id}:{account_id}:"),
        )?
        .into_iter()
        .map(|(_, event)| event)
        .collect())
}

pub fn count(r: &impl TxRead, user_id: &str, account_id: &str) -> Result<usize> {
    Ok(r.keys(INBOX_EVENTS, &format!("{user_id}:{account_id}:"))?.len())
}

pub fn ack(tx: &WriteTx<'_>, user_id: &str, account_id: &str, event_ids: &[String]) -> Result<usize> {
    let mut removed = 0;
    for event_id in event_ids {
        if Uuid::parse_str(event_id).is_err() {
            continue;
        }
        if tx.remove(INBOX_EVENTS, &key(user_id, account_id, event_id))? {
            removed += 1;
        }
    }
    Ok(removed)
}

/// Deletes events whose UUIDv7 timestamp is older than `cutoff_secs`, without decrypting them.
pub fn purge_older_than(
    tx: &WriteTx<'_>,
    user_id: &str,
    account_id: &str,
    cutoff_secs: i64,
) -> Result<usize> {
    let prefix = format!("{user_id}:{account_id}:");
    let mut removed = 0;
    for full_key in tx.keys(INBOX_EVENTS, &prefix)? {
        let created = full_key
            .strip_prefix(&prefix)
            .and_then(|id| Uuid::parse_str(id).ok())
            .and_then(|id| id.get_timestamp())
            .map(|ts| ts.to_unix().0 as i64);
        if created.is_none_or(|secs| secs < cutoff_secs) && tx.remove(INBOX_EVENTS, &full_key)? {
            removed += 1;
        }
    }
    Ok(removed)
}
