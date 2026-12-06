pub mod token;

use std::collections::BTreeSet;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Permission {
    ListAccounts,
    ReceiveEvents,
    SendMessage,
}

impl Permission {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ListAccounts => "list_accounts",
            Self::ReceiveEvents => "receive_events",
            Self::SendMessage => "send_message",
        }
    }
}

impl FromStr for Permission {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> anyhow::Result<Self> {
        match s.trim() {
            "list" | "list_accounts" => Ok(Self::ListAccounts),
            "read" | "receive" | "receive_events" => Ok(Self::ReceiveEvents),
            "send" | "send_message" => Ok(Self::SendMessage),
            other => anyhow::bail!("unknown scope {other:?} (expected list, read or send)"),
        }
    }
}

pub fn parse_scopes<S: AsRef<str>>(items: &[S]) -> anyhow::Result<BTreeSet<Permission>> {
    let scopes = items
        .iter()
        .map(|s| s.as_ref().parse())
        .collect::<anyhow::Result<BTreeSet<_>>>()?;
    if scopes.is_empty() {
        anyhow::bail!("at least one scope is required");
    }
    Ok(scopes)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "accounts", rename_all = "snake_case")]
pub enum AccountScope {
    All,
    AllowList(BTreeSet<String>),
}

impl AccountScope {
    /// `*` (or an empty list) grants every account of the tenant.
    pub fn from_list<S: AsRef<str>>(items: &[S]) -> anyhow::Result<Self> {
        let items: Vec<&str> = items
            .iter()
            .map(|s| s.as_ref().trim())
            .filter(|s| !s.is_empty())
            .collect();
        if items.is_empty() || items.contains(&"*") {
            return Ok(Self::All);
        }
        for item in &items {
            crate::storage::validate_id("account", item)?;
        }
        Ok(Self::AllowList(items.into_iter().map(str::to_string).collect()))
    }

    pub fn allows(&self, account_id: &str) -> bool {
        match self {
            Self::All => true,
            Self::AllowList(set) => set.contains(account_id),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    #[error("missing or invalid bearer token")]
    Unauthenticated,
    #[error("forbidden: {0}")]
    Forbidden(String),
    #[error("internal error: {0}")]
    Internal(String),
}

impl From<anyhow::Error> for AuthError {
    fn from(err: anyhow::Error) -> Self {
        Self::Internal(format!("{err:#}"))
    }
}

/// Immutable identity of an authenticated agent session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthContext {
    pub user_id: String,
    pub token_id: String,
    pub allowed_accounts: AccountScope,
    pub scopes: BTreeSet<Permission>,
}

impl AuthContext {
    pub fn has(&self, permission: Permission) -> bool {
        self.scopes.contains(&permission)
    }

    pub fn require(&self, permission: Permission) -> Result<(), AuthError> {
        if self.has(permission) {
            Ok(())
        } else {
            Err(AuthError::Forbidden(format!("token lacks the {} scope", permission.as_str())))
        }
    }

    pub fn require_any(&self, permissions: &[Permission]) -> Result<(), AuthError> {
        if permissions.iter().any(|p| self.has(*p)) {
            Ok(())
        } else {
            let names: Vec<_> = permissions.iter().map(|p| p.as_str()).collect();
            Err(AuthError::Forbidden(format!("token needs one of: {}", names.join(", "))))
        }
    }

    pub fn require_account(&self, account_id: &str) -> Result<(), AuthError> {
        if self.allowed_accounts.allows(account_id) {
            Ok(())
        } else {
            Err(AuthError::Forbidden(format!("account {account_id} is not allowed for this token")))
        }
    }
}

/// Identity of an operator authenticated with a tenant admin token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminContext {
    pub user_id: String,
    pub token_id: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_scope_aliases_and_account_lists() {
        let scopes = parse_scopes(&["list", "read", "send_message"]).unwrap();
        assert_eq!(scopes.len(), 3);
        assert!(parse_scopes(&["admin"]).is_err());
        assert!(parse_scopes::<&str>(&[]).is_err());

        assert_eq!(AccountScope::from_list(&["*"]).unwrap(), AccountScope::All);
        let list = AccountScope::from_list(&["a", "b"]).unwrap();
        assert!(list.allows("a") && !list.allows("c"));
        assert!(AccountScope::from_list(&["bad:id"]).is_err());
    }
}
