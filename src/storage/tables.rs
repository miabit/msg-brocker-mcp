use redb::TableDefinition;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyClass {
    /// Not encrypted (metadata and plaintext indexes only).
    Plain,
    /// Encrypted with a SKEK-derived table key.
    Server,
    /// Encrypted with a UDEK-derived table key; keys must start with `{user_id}:`.
    Tenant,
}

#[derive(Debug, Clone, Copy)]
pub struct Table {
    pub name: &'static str,
    pub class: KeyClass,
}

impl Table {
    pub const fn def(self) -> TableDefinition<'static, &'static str, &'static [u8]> {
        TableDefinition::new(self.name)
    }
}

const fn table(name: &'static str, class: KeyClass) -> Table {
    Table { name, class }
}

pub const META: Table = table("meta", KeyClass::Plain);
pub const CANARY: Table = table("canary", KeyClass::Server);
pub const USERS: Table = table("users", KeyClass::Server);
pub const TOKENS: Table = table("tokens", KeyClass::Server);
pub const TOKEN_IDS: Table = table("token_ids", KeyClass::Server);
pub const ACCOUNTS: Table = table("accounts", KeyClass::Tenant);
pub const TRANSPORT_KEYS: Table = table("transport_keys", KeyClass::Tenant);
pub const INBOX_EVENTS: Table = table("inbox_events", KeyClass::Tenant);
pub const OUTBOX_STATUS: Table = table("outbox_status", KeyClass::Tenant);
pub const OUTBOX_PROVIDER_IDX: Table = table("outbox_provider_idx", KeyClass::Tenant);
pub const OUTBOX_IDEM: Table = table("outbox_idem", KeyClass::Tenant);
pub const OUTBOX_EXPIRY: Table = table("outbox_expiry", KeyClass::Plain);

pub const ALL: [Table; 12] = [
    META,
    CANARY,
    USERS,
    TOKENS,
    TOKEN_IDS,
    ACCOUNTS,
    TRANSPORT_KEYS,
    INBOX_EVENTS,
    OUTBOX_STATUS,
    OUTBOX_PROVIDER_IDX,
    OUTBOX_IDEM,
    OUTBOX_EXPIRY,
];
