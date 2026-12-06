use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};

use crate::storage::db::KEY_EPOCH;
use crate::storage::tables::USERS;
use crate::storage::{Scope, TxRead, WriteTx, now_secs, validate_id};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserRecord {
    pub user_id: String,
    pub wrapped_udek: Vec<u8>,
    pub key_epoch: u32,
    pub created_at: i64,
}

pub fn create(tx: &WriteTx<'_>, user_id: &str) -> Result<UserRecord> {
    validate_id("user", user_id)?;
    if get(tx, user_id)?.is_some() {
        bail!("user {user_id} already exists");
    }
    let (udek, wrapped_udek) = tx.db().new_tenant_key(user_id)?;
    let record = UserRecord {
        user_id: user_id.to_string(),
        wrapped_udek,
        key_epoch: KEY_EPOCH,
        created_at: now_secs(),
    };
    tx.put(USERS, Scope::Server, user_id, &record)?;
    tx.db().cache_tenant_key(user_id, udek);
    Ok(record)
}

pub fn get(r: &impl TxRead, user_id: &str) -> Result<Option<UserRecord>> {
    r.get(USERS, Scope::Server, user_id)
}

pub fn list_ids(r: &impl TxRead) -> Result<Vec<String>> {
    r.keys(USERS, "")
}
