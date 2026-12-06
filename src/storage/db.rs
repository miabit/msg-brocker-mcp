use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result, anyhow, bail};
use redb::{Database, ReadTransaction, ReadableDatabase, ReadableTable, WriteTransaction};
use serde::{Serialize, de::DeserializeOwned};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::crypto::{
    aead,
    envelope::{CipherSuiteId, CryptoEnvelope, SecureKey},
    kdf, keys,
};
use crate::storage::repo::users::UserRecord;
use crate::storage::tables::{self, KeyClass, Table};

pub const SCHEMA_VERSION: u32 = 1;
pub const KEY_EPOCH: u32 = 1;
const ENVELOPE_VERSION: u8 = 1;
const CANARY_KEY: &str = "boot_check";
const CANARY_VALUE: &[u8] = b"msg-brocker-mcp:canary:v0.1";
pub const WRONG_SECRET_MESSAGE: &str = "wrong master secret: canary verification failed";

/// Which key family protects a record.
#[derive(Debug, Clone, Copy)]
pub enum Scope<'a> {
    Server,
    Tenant(&'a str),
}

/// Encrypted `redb` handle. Cheap to clone; one process owns the file lock.
#[derive(Clone)]
pub struct Db {
    inner: Arc<Inner>,
}

struct Inner {
    db: Database,
    skek: SecureKey,
    suite: CipherSuiteId,
    udeks: Mutex<HashMap<String, SecureKey>>,
}

impl Db {
    pub fn open(path: impl AsRef<Path>, master_secret: &[u8]) -> Result<Self> {
        Self::open_with_suite(path, master_secret, CipherSuiteId::XChaCha20Poly1305)
    }

    pub fn open_with_suite(
        path: impl AsRef<Path>,
        master_secret: &[u8],
        suite: CipherSuiteId,
    ) -> Result<Self> {
        let path = path.as_ref();
        let db = match Database::create(path) {
            Ok(db) => db,
            Err(redb::DatabaseError::DatabaseAlreadyOpen) => bail!(
                "database {} is locked by another process; stop `msg-brocker-mcp serve` or use the HTTP control API",
                path.display()
            ),
            Err(err) => {
                return Err(err).with_context(|| format!("failed to open database {}", path.display()));
            }
        };
        let salt = init_meta(&db)?;
        let skek = kdf::derive_skek(master_secret, &salt)?;
        let this = Self {
            inner: Arc::new(Inner {
                db,
                skek,
                suite,
                udeks: Mutex::default(),
            }),
        };
        this.verify_canary()?;
        Ok(this)
    }

    pub fn write<R>(&self, f: impl FnOnce(&WriteTx<'_>) -> Result<R>) -> Result<R> {
        let tx = WriteTx {
            db: self,
            txn: self.inner.db.begin_write()?,
        };
        let out = f(&tx)?;
        tx.txn.commit()?;
        Ok(out)
    }

    pub fn read<R>(&self, f: impl FnOnce(&ReadTx<'_>) -> Result<R>) -> Result<R> {
        let tx = ReadTx {
            db: self,
            txn: self.inner.db.begin_read()?,
        };
        f(&tx)
    }

    /// Drops every cached tenant key (zeroized on drop).
    pub fn zeroize_cached_keys(&self) {
        self.inner.udeks.lock().expect("key cache poisoned").clear();
    }

    pub(crate) fn new_tenant_key(&self, user_id: &str) -> Result<(SecureKey, Vec<u8>)> {
        let udek = keys::generate_udek();
        let wrapped = keys::wrap_udek(&self.inner.skek, user_id, &udek, KEY_EPOCH)?;
        Ok((udek, wrapped))
    }

    pub(crate) fn cache_tenant_key(&self, user_id: &str, udek: SecureKey) {
        self.inner
            .udeks
            .lock()
            .expect("key cache poisoned")
            .insert(user_id.to_string(), udek);
    }

    fn verify_canary(&self) -> Result<()> {
        self.write(|tx| match tx.get_bytes(tables::CANARY, Scope::Server, CANARY_KEY) {
            Ok(Some(value)) if bool::from(value.as_slice().ct_eq(CANARY_VALUE)) => Ok(()),
            Ok(None) => tx.put_bytes(tables::CANARY, Scope::Server, CANARY_KEY, CANARY_VALUE),
            Ok(Some(_)) | Err(_) => bail!(WRONG_SECRET_MESSAGE),
        })
    }

    fn udek(&self, user_id: &str) -> Result<SecureKey> {
        if let Some(key) = self.inner.udeks.lock().expect("key cache poisoned").get(user_id) {
            return Ok(key.clone());
        }
        let record: UserRecord = self
            .read(|tx| tx.get(tables::USERS, Scope::Server, user_id))?
            .ok_or_else(|| anyhow!("unknown user: {user_id}"))?;
        let udek = keys::unwrap_udek(&self.inner.skek, user_id, &record.wrapped_udek)?;
        self.cache_tenant_key(user_id, udek.clone());
        Ok(udek)
    }

    fn table_key(&self, table: Table, scope: Scope<'_>, epoch: u32) -> Result<SecureKey> {
        match (table.class, scope) {
            (KeyClass::Server, Scope::Server) => kdf::derive_subkey(
                &self.inner.skek[..],
                &format!("server:table:{}:epoch:{epoch}", table.name),
            ),
            (KeyClass::Tenant, Scope::Tenant(user_id)) => {
                let udek = self.udek(user_id)?;
                keys::derive_table_key(&udek, table.name, epoch)
            }
            _ => bail!("table {} does not accept scope {scope:?}", table.name),
        }
    }

    fn seal(&self, table: Table, scope: Scope<'_>, key: &str, plaintext: &[u8]) -> Result<Vec<u8>> {
        check_scope(scope, key)?;
        let suite = self.inner.suite;
        let table_key = self.table_key(table, scope, KEY_EPOCH)?;
        let aad = CryptoEnvelope::aad_for_record(ENVELOPE_VERSION, suite, KEY_EPOCH, table.name, key);
        aead::encrypt(suite, &table_key, KEY_EPOCH, plaintext, aad.as_bytes())
    }

    fn unseal(
        &self,
        table: Table,
        scope: Scope<'_>,
        key: &str,
        sealed: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        check_scope(scope, key)?;
        let envelope = CryptoEnvelope::deserialize(sealed)?;
        let table_key = self.table_key(table, scope, envelope.key_epoch)?;
        let aad = CryptoEnvelope::aad_for_record(
            envelope.version,
            envelope.suite_id,
            envelope.key_epoch,
            table.name,
            key,
        );
        aead::decrypt(&table_key, sealed, aad.as_bytes())
            .map(Zeroizing::new)
            .with_context(|| format!("failed to decrypt {}:{key}", table.name))
    }
}

fn check_scope(scope: Scope<'_>, key: &str) -> Result<()> {
    if let Scope::Tenant(user_id) = scope {
        let owned = key
            .strip_prefix(user_id)
            .is_some_and(|rest| rest.starts_with(':'));
        if !owned {
            bail!("record key is outside tenant {user_id}");
        }
    }
    Ok(())
}

fn init_meta(db: &Database) -> Result<Vec<u8>> {
    let txn = db.begin_write()?;
    let salt = {
        let mut meta = txn.open_table(tables::META.def())?;
        let salt = meta.get("boot_salt")?.map(|v| v.value().to_vec());
        let version = meta.get("schema_ver")?.map(|v| v.value().to_vec());
        match (salt, version) {
            (Some(salt), Some(version)) => {
                let version = u32::from_be_bytes(
                    version
                        .as_slice()
                        .try_into()
                        .map_err(|_| anyhow!("corrupt schema version"))?,
                );
                if version != SCHEMA_VERSION {
                    bail!("unsupported schema version {version} (expected {SCHEMA_VERSION})");
                }
                if salt.len() != 32 {
                    bail!("corrupt boot salt");
                }
                salt
            }
            (None, None) => {
                let salt = kdf::generate_boot_salt();
                meta.insert("boot_salt", &salt[..])?;
                meta.insert("schema_ver", &SCHEMA_VERSION.to_be_bytes()[..])?;
                salt.to_vec()
            }
            _ => bail!("database metadata is incomplete"),
        }
    };
    for table in tables::ALL {
        txn.open_table(table.def())?;
    }
    txn.commit()?;
    Ok(salt)
}

type RawTable = redb::TableDefinition<'static, &'static str, &'static [u8]>;

fn raw_get<T: ReadableTable<&'static str, &'static [u8]>>(t: &T, key: &str) -> Result<Option<Vec<u8>>> {
    Ok(t.get(key)?.map(|v| v.value().to_vec()))
}

fn raw_scan<T: ReadableTable<&'static str, &'static [u8]>>(
    t: &T,
    prefix: &str,
) -> Result<Vec<(String, Vec<u8>)>> {
    let mut out = Vec::new();
    for item in t.range(prefix..)? {
        let (k, v) = item?;
        let k = k.value();
        if !k.starts_with(prefix) {
            break;
        }
        out.push((k.to_string(), v.value().to_vec()));
    }
    Ok(out)
}

/// Read operations shared by read and write transactions.
pub trait TxRead {
    fn db(&self) -> &Db;
    fn raw_get(&self, table: Table, key: &str) -> Result<Option<Vec<u8>>>;
    fn raw_scan(&self, table: Table, prefix: &str) -> Result<Vec<(String, Vec<u8>)>>;

    fn get_bytes(&self, table: Table, scope: Scope<'_>, key: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
        self.raw_get(table, key)?
            .map(|sealed| self.db().unseal(table, scope, key, &sealed))
            .transpose()
    }

    fn get<T: DeserializeOwned>(&self, table: Table, scope: Scope<'_>, key: &str) -> Result<Option<T>> {
        self.get_bytes(table, scope, key)?
            .map(|bytes| serde_json::from_slice(&bytes).map_err(Into::into))
            .transpose()
    }

    fn scan<T: DeserializeOwned>(
        &self,
        table: Table,
        scope: Scope<'_>,
        prefix: &str,
    ) -> Result<Vec<(String, T)>> {
        if let Scope::Tenant(user_id) = scope
            && !prefix.starts_with(&format!("{user_id}:"))
        {
            bail!("scan prefix is outside tenant {user_id}");
        }
        self.raw_scan(table, prefix)?
            .into_iter()
            .map(|(key, sealed)| {
                let bytes = self.db().unseal(table, scope, &key, &sealed)?;
                Ok((key, serde_json::from_slice(&bytes)?))
            })
            .collect()
    }

    fn keys(&self, table: Table, prefix: &str) -> Result<Vec<String>> {
        Ok(self.raw_scan(table, prefix)?.into_iter().map(|(k, _)| k).collect())
    }

    fn get_plain(&self, table: Table, key: &str) -> Result<Option<Vec<u8>>> {
        if table.class != KeyClass::Plain {
            bail!("table {} is encrypted", table.name);
        }
        self.raw_get(table, key)
    }

    fn scan_plain(&self, table: Table, prefix: &str) -> Result<Vec<(String, Vec<u8>)>> {
        if table.class != KeyClass::Plain {
            bail!("table {} is encrypted", table.name);
        }
        self.raw_scan(table, prefix)
    }
}

pub struct ReadTx<'a> {
    db: &'a Db,
    txn: ReadTransaction,
}

impl TxRead for ReadTx<'_> {
    fn db(&self) -> &Db {
        self.db
    }

    fn raw_get(&self, table: Table, key: &str) -> Result<Option<Vec<u8>>> {
        raw_get(&self.txn.open_table(table.def())?, key)
    }

    fn raw_scan(&self, table: Table, prefix: &str) -> Result<Vec<(String, Vec<u8>)>> {
        raw_scan(&self.txn.open_table(table.def())?, prefix)
    }
}

pub struct WriteTx<'a> {
    db: &'a Db,
    txn: WriteTransaction,
}

impl TxRead for WriteTx<'_> {
    fn db(&self) -> &Db {
        self.db
    }

    fn raw_get(&self, table: Table, key: &str) -> Result<Option<Vec<u8>>> {
        raw_get(&self.txn.open_table(table.def())?, key)
    }

    fn raw_scan(&self, table: Table, prefix: &str) -> Result<Vec<(String, Vec<u8>)>> {
        raw_scan(&self.txn.open_table(table.def())?, prefix)
    }
}

impl WriteTx<'_> {
    fn open(&self, table: Table) -> Result<redb::Table<'_, &'static str, &'static [u8]>> {
        let def: RawTable = table.def();
        Ok(self.txn.open_table(def)?)
    }

    pub fn put<T: Serialize>(&self, table: Table, scope: Scope<'_>, key: &str, value: &T) -> Result<()> {
        let bytes = Zeroizing::new(serde_json::to_vec(value)?);
        self.put_bytes(table, scope, key, &bytes)
    }

    pub fn put_bytes(&self, table: Table, scope: Scope<'_>, key: &str, plaintext: &[u8]) -> Result<()> {
        let sealed = self.db.seal(table, scope, key, plaintext)?;
        self.open(table)?.insert(key, sealed.as_slice())?;
        Ok(())
    }

    pub fn put_plain(&self, table: Table, key: &str, value: &[u8]) -> Result<()> {
        if table.class != KeyClass::Plain {
            bail!("table {} must be encrypted", table.name);
        }
        self.open(table)?.insert(key, value)?;
        Ok(())
    }

    pub fn remove(&self, table: Table, key: &str) -> Result<bool> {
        Ok(self.open(table)?.remove(key)?.is_some())
    }

    pub fn remove_prefix(&self, table: Table, prefix: &str) -> Result<usize> {
        let keys = self.keys(table, prefix)?;
        let mut t = self.open(table)?;
        for key in &keys {
            t.remove(key.as_str())?;
        }
        Ok(keys.len())
    }
}
