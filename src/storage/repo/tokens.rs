use std::collections::BTreeSet;

use anyhow::Result;
use serde::{Deserialize, Serialize};

use crate::auth::{AccountScope, Permission};
use crate::storage::tables::{TOKEN_IDS, TOKENS};
use crate::storage::{Scope, TxRead, WriteTx};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenKind {
    Admin,
    Agent,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TokenRecord {
    pub token_id: String,
    pub user_id: String,
    pub kind: TokenKind,
    pub name: String,
    /// Hex SHA3-384 of the raw token; also the `tokens` table key.
    pub token_hash: String,
    pub allowed_accounts: AccountScope,
    pub scopes: BTreeSet<Permission>,
    pub expires_at: Option<i64>,
    pub created_at: i64,
}

fn id_key(user_id: &str, token_id: &str) -> String {
    format!("{user_id}:{token_id}")
}

pub fn insert(tx: &WriteTx<'_>, record: &TokenRecord) -> Result<()> {
    tx.put(TOKENS, Scope::Server, &record.token_hash, record)?;
    tx.put(
        TOKEN_IDS,
        Scope::Server,
        &id_key(&record.user_id, &record.token_id),
        &record.token_hash,
    )
}

pub fn get_by_hash(r: &impl TxRead, token_hash: &str) -> Result<Option<TokenRecord>> {
    r.get(TOKENS, Scope::Server, token_hash)
}

pub fn list(r: &impl TxRead, user_id: &str) -> Result<Vec<TokenRecord>> {
    let mut out = Vec::new();
    for (_, hash) in r.scan::<String>(TOKEN_IDS, Scope::Server, &format!("{user_id}:"))? {
        if let Some(record) = get_by_hash(r, &hash)? {
            out.push(record);
        }
    }
    Ok(out)
}

pub fn revoke(tx: &WriteTx<'_>, user_id: &str, token_id: &str) -> Result<bool> {
    let key = id_key(user_id, token_id);
    let Some(hash) = tx.get::<String>(TOKEN_IDS, Scope::Server, &key)? else {
        return Ok(false);
    };
    tx.remove(TOKENS, &hash)?;
    tx.remove(TOKEN_IDS, &key)?;
    Ok(true)
}
