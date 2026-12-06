use std::collections::BTreeSet;

use anyhow::{Result, bail};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use rand::{Rng, rng};
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::auth::{AccountScope, AdminContext, AuthContext, AuthError, Permission};
use crate::crypto::sha3_384_hex;
use crate::storage::repo::tokens::{self, TokenKind, TokenRecord};
use crate::storage::repo::users;
use crate::storage::{Db, WriteTx, now_secs};

pub const AGENT_TOKEN_PREFIX: &str = "mcp_ag_";
pub const ADMIN_TOKEN_PREFIX: &str = "mcp_adm_";

/// A freshly minted token. The raw value is only ever shown once.
pub struct IssuedToken {
    pub token: Zeroizing<String>,
    pub record: TokenRecord,
}

pub fn generate(prefix: &str) -> Zeroizing<String> {
    let mut bytes = Zeroizing::new([0u8; 32]);
    rng().fill_bytes(&mut *bytes);
    Zeroizing::new(format!("{prefix}{}", URL_SAFE_NO_PAD.encode(bytes.as_slice())))
}

pub fn hash(raw: &str) -> String {
    sha3_384_hex(raw.as_bytes())
}

pub fn issue_admin(tx: &WriteTx<'_>, user_id: &str) -> Result<IssuedToken> {
    issue(
        tx,
        user_id,
        TokenKind::Admin,
        "admin",
        AccountScope::All,
        BTreeSet::new(),
        None,
    )
}

pub fn issue_agent(
    tx: &WriteTx<'_>,
    user_id: &str,
    name: &str,
    allowed_accounts: AccountScope,
    scopes: BTreeSet<Permission>,
    expires_in_secs: Option<u64>,
) -> Result<IssuedToken> {
    if scopes.is_empty() {
        bail!("at least one scope is required");
    }
    let expires_at = expires_in_secs.map(|secs| now_secs().saturating_add(secs as i64));
    issue(tx, user_id, TokenKind::Agent, name, allowed_accounts, scopes, expires_at)
}

fn issue(
    tx: &WriteTx<'_>,
    user_id: &str,
    kind: TokenKind,
    name: &str,
    allowed_accounts: AccountScope,
    scopes: BTreeSet<Permission>,
    expires_at: Option<i64>,
) -> Result<IssuedToken> {
    if users::get(tx, user_id)?.is_none() {
        bail!("unknown user: {user_id}");
    }
    let prefix = match kind {
        TokenKind::Admin => ADMIN_TOKEN_PREFIX,
        TokenKind::Agent => AGENT_TOKEN_PREFIX,
    };
    let token = generate(prefix);
    let record = TokenRecord {
        token_id: Uuid::now_v7().to_string(),
        user_id: user_id.to_string(),
        kind,
        name: name.to_string(),
        token_hash: hash(&token),
        allowed_accounts,
        scopes,
        expires_at,
        created_at: now_secs(),
    };
    tokens::insert(tx, &record)?;
    Ok(IssuedToken { token, record })
}

fn lookup(db: &Db, raw: &str, kind: TokenKind, prefix: &str) -> Result<TokenRecord, AuthError> {
    if !raw.starts_with(prefix) {
        return Err(AuthError::Unauthenticated);
    }
    let digest = hash(raw);
    let record = db
        .read(|r| tokens::get_by_hash(r, &digest))?
        .ok_or(AuthError::Unauthenticated)?;
    let hash_matches: bool = record.token_hash.as_bytes().ct_eq(digest.as_bytes()).into();
    if !hash_matches || record.kind != kind {
        return Err(AuthError::Unauthenticated);
    }
    if record.expires_at.is_some_and(|exp| now_secs() >= exp) {
        return Err(AuthError::Unauthenticated);
    }
    Ok(record)
}

pub fn verify_agent(db: &Db, raw: &str) -> Result<AuthContext, AuthError> {
    let record = lookup(db, raw, TokenKind::Agent, AGENT_TOKEN_PREFIX)?;
    Ok(AuthContext {
        user_id: record.user_id,
        token_id: record.token_id,
        allowed_accounts: record.allowed_accounts,
        scopes: record.scopes,
    })
}

pub fn verify_admin(db: &Db, raw: &str) -> Result<AdminContext, AuthError> {
    let record = lookup(db, raw, TokenKind::Admin, ADMIN_TOKEN_PREFIX)?;
    Ok(AdminContext {
        user_id: record.user_id,
        token_id: record.token_id,
    })
}

pub fn revoke(tx: &WriteTx<'_>, user_id: &str, token_id: &str) -> Result<bool> {
    tokens::revoke(tx, user_id, token_id)
}
