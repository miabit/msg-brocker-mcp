## Key Q-Day & Cryptographic Hardening Upgrades in v0.1

1. **Crypto-Agility & Algorithm Versioning:** Every encrypted `redb` record and wrapped key carries an explicit `cipher_suite_id` header (`0x01` = XChaCha20-Poly1305 + BLAKE3-256, `0x02` = AES-256-GCM-SIV + SHA3-384), eliminating hardcoded primitives and enabling zero-downtime key rotation.
2. **256-Bit Symmetric & 384-Bit Hash Margins:** Uses 256-bit AEAD keys (retaining \(\ge 128\)-bit security against Grover's algorithm), 192-bit extended nonces (XChaCha20-Poly1305) to eliminate random nonce collisions, and SHA3-384 / BLAKE3 (with 256-bit key/output) for high collision/preimage resistance. [1](https://pqcc.org/international-pqc-requirements/), [2](https://dset.com.tr/en/blog/post-kuantum-kriptografi-gecis-rehberi-hndl-nist-pqc), [3](https://github.com/openssl/openssl/issues/5523)
3. **Hybrid Post-Quantum Transport & Key Wrapping:** Configures `rustls` with `aws-lc-rs` preferring hybrid `X25519MLKEM768` for TLS 1.3 transport (protecting MCP SSE/HTTP streams against Harvest Now, Decrypt Later attacks) and supports optional hybrid `X25519 + ML-KEM-1024` (NIST FIPS 203 Category 5 / CNSA 2.0) for sealing tenant vault keys or backups. [1](https://www.qcecuring.com/blog/nist-pqc-standards-fips-203-204-205-explained), [2](https://www.reddit.com/r/rust/comments/1y0928u/which_rust_crypto_crates_support_postquantum/), [3](https://www.fortinet.com/resources/articles/what-is-q-day), [4](https://www.intel.com/content/www/us/en/newsroom/opinion/post-quantum-cryptography-performance.html)
4. **Avoids Quantum-Vulnerable Transitive Dependencies:** Explicitly excludes `ring` (which lacks PQC support) in favor of `aws-lc-rs` and audited RustCrypto crates. [1](https://www.reddit.com/r/rust/comments/1y0928u/which_rust_crypto_crates_support_postquantum/)

---

# Technical Specification: `msg-brocker-mcp`
**Version:** 0.1.0  
**Language:** Rust (2024 Edition)  
**Primary Protocol:** Model Context Protocol (MCP) — Streamable HTTP & SSE  
**Security Posture:** Quantum-Resistant (CNSA 2.0 / NIST FIPS 203 Aligned) & Crypto-Agile  

---

## 1. System Overview & Core Guarantees

`msg-brocker-mcp` is a self-hosted, multi-tenant Model Context Protocol (MCP) gateway written in Rust. It bridges AI agents to popular messengers accounts with strict cryptographic tenant isolation, granular agent permissions, and reliable message delivery.

### Core Guarantees
* **Zero Long-Term Chat History:** No permanent message archive is maintained. Incoming events and outgoing delivery states live in an encrypted, TTL-bounded queue and are **cryptographically purged immediately upon acknowledgment or TTL expiration**.
* **At-Least-Once Incoming Delivery:** Incoming WhatsApp/Signal messages are persisted in an encrypted write-ahead inbox in `redb` before acknowledging receipt to upstream servers, replaying unacknowledged events to reconnecting MCP agents until `ack_event` is called.
* **Outgoing Delivery & Read Receipts:** Outgoing messages track real-time lifecycle states (`queued` -> `dispatched` -> `delivered` -> `read` | `failed`) queryable via MCP tools and pushed via SSE status notifications.
* **Q-Day Ready Cryptography:** Enforces $\ge 128$-bit post-quantum security margins across all symmetric, hashing, and TLS/key-wrapping layers, with built-in cryptographic agility (versioned envelopes + Cryptographic Bill of Materials).

---

## 2. Technology Stack & Crates

| Subsystem | Crates | Rationale & Q-Day Readiness |
| :--- | :--- | :--- |
| **MCP & HTTP** | `rmcp` (`server`, `transport-streamable-http-server`), `axum`, `tower-http` | Official Rust MCP SDK with Streamable HTTP + SSE push notifications |
| **TLS Transport** | `rustls` (v0.23.27+, `aws-lc-rs` provider, `prefer-post-quantum`) | Enables hybrid **`X25519MLKEM768`** TLS 1.3 key exchange by default against HNDL attacks |
| **WhatsApp Engine** | `whatsapp-rust` (`wacore`) | Pure-Rust WhatsApp Web multi-device client & pluggable key store |
| **Signal Engine** | `presage` (`libsignal`) | Pure-Rust Signal secondary-device client & Signal protocol store |
| **Embedded KV Store** | `redb` | Pure-Rust ACID embedded B-tree database (zero C/C++ memory-safety exposure) |
| **Symmetric & KDF** | `argon2`, `chacha20poly1305`, `aes-gcm-siv`, `sha3`, `blake3`, `hkdf` | Memory-hard KDF, 256-bit AEADs, domain-separated KDF, 384-bit PQ-safe hashing |
| **PQ Asymmetric** | `ml-kem` (FIPS 203 `ML-KEM-1024`), `x25519-dalek` | Hybrid PQ key encapsulation (CNSA 2.0 Level 5) for vault key wrapping/backups |
| **Memory Hygiene** | `secrecy`, `zeroize`, `subtle`, `rand` (`OsRng`) | Automatic memory zeroization on drop and constant-time MAC/token verification |
| **CLI & UX** | `clap`, `rpassword`, `tokio`, `serde`, `schemars`, `qrcode`, `uuid` (v7) | Secret ingestion, time-ordered UUIDv7 event IDs, schema generation, QR output |

---

## 3. Quantum-Resistant Cryptography & Agility Design

### 3.1 Cryptographic Primitive Suite (CNSA 2.0 / NIST Aligned)

| Layer | Primitive | Parameters | Post-Quantum Security |
| :--- | :--- | :--- | :--- |
| **Master KDF** | **Argon2id** | `m=65536 KiB`, `t=3`, `p=4`, `salt=32B`, `out=32B` | $\ge 128$-bit PQ (memory-hard + 256-bit output) |
| **Subkey Derivation** | **HKDF-SHA3-384** | Domain-separated info tags per tenant & table | $\ge 192$-bit PQ collision/preimage resistance |
| **Primary At-Rest AEAD** | **XChaCha20-Poly1305** | 256-bit key, 192-bit CSPRNG nonce, 128-bit tag | $\ge 128$-bit PQ; 192-bit nonce eliminates collision risk |
| **Secondary AEAD (Agility)** | **AES-256-GCM-SIV** | 256-bit key, 96-bit nonce (nonce-misuse resistant) | $\ge 128$-bit PQ; supported via `cipher_suite_id = 0x02` |
| **Token & Audit Digests** | **SHA3-384** | 384-bit digest (CNSA 2.0 compliant) | $\ge 192$-bit PQ preimage & collision resistance |
| **Transport Key Exchange** | **X25519MLKEM768** | Hybrid classical ECDH + NIST FIPS 203 ML-KEM-768 | Hybrid PQ TLS 1.3 (protects SSE streams on wire) |
| **Vault / Backup Wrapping** | **X25519 + ML-KEM-1024** | Hybrid combiner -> `HKDF-SHA3-384` -> `XChaCha20-Poly1305` | NIST Level 5 / CNSA 2.0 PQ key establishment |

### 3.2 Crypto-Agile Envelope Format
Every encrypted value stored in `redb` uses a self-describing binary envelope to support seamless future algorithm rotation without database wipes:
```text
┌────────────┬────────────┬─────────────────────┬──────────────────────┬────────────────┐
│ Version(1B)│ SuiteID(1B)│ KeyEpoch(u32 BE, 4B)│ Nonce (24B or 12B)   │ Ciphertext+Tag │
└────────────┴────────────┴─────────────────────┴──────────────────────┴────────────────┘
```
* **Associated Data (AAD):** `"{version}:{suite_id}:{key_epoch}:{table_name}:{record_key}"` is authenticated with every record to prevent cross-tenant or cross-table ciphertext swapping.
* **Built-in CBOM Endpoint:** `msg-brocker-mcp crypto-info` outputs a machine-readable Cryptographic Bill of Materials (CBOM) detailing active cipher suites, key epochs, and TLS groups.

### 3.3 Boot Secret Ingestion & Envelope Hierarchy
1. **Server Master Secret (`SMS`) Ingestion:**
   * `--secret-stdin` (reads one line from `stdin`)
   * `MESSENGER_MCP_SECRET` environment variable (immediately erased via `std::env::remove_var` after reading)
   * Interactive TTY prompt (`rpassword::prompt_password`)
   * Stored strictly inside `secrecy::SecretBox<[u8]>` and zeroized on drop.
2. **Key Hierarchy:**
   * `SMS` + `boot_salt` $\xrightarrow{\text{Argon2id}}$ `SKEK` (256-bit Server Key Encryption Key in `Zeroizing<[u8; 32]>`).
   * Per-tenant `UDEK` (256-bit CSPRNG User Data Encryption Key) is wrapped under `SKEK` (or optionally wrapped under a tenant's hybrid `X25519 + ML-KEM-1024` public key for strict zero-trust vault mode).
   * Per-table subkeys (`DEK_keys`, `DEK_inbox`, `DEK_outbox`) are derived via `HKDF-SHA3-384(UDEK, info="table:{name}:epoch:{n}")`.

---

## 4. Two-Tier Access Control & Tenant Isolation

### 4.1 Control Plane (Human User / Operator)
* Authenticated via per-user `USER_ADMIN_TOKEN` (256-bit CSPRNG token; stored as `SHA3-384` hash, verified via `subtle::ConstantTimeEq`).
* Manages user provisioning, device linking (`WhatsApp` / `Signal`), device unlinking, and agent token lifecycle.
* **Step-Up Device Linking Guard:**
  * Linking requires physical human interaction (scanning the QR code or entering the pairing code on the mobile device within a **120-second TTL**).
  * `--disable-mcp-linking` restricts device pairing strictly to local physical CLI access (`msg-brocker-mcp link ...`).

### 4.2 Data Plane (AI Agents over MCP)
* Authenticated via scoped **Agent Bearer Tokens** (`Authorization: Bearer mcp_ag_<256-bit-base64url>`).
* Resolves to an immutable session `AuthContext`:
  ```rust
  pub struct AuthContext {
      pub user_id: String,
      pub token_id: String,
      pub allowed_accounts: AccountScope, // All | AllowList(HashSet<String>)
      pub scopes: HashSet<Permission>,    // ListAccounts, ReceiveEvents, SendMessage
  }
  ```
* Every `redb` read/write, outbound send, SSE subscription, and event acknowledgment enforces `key.starts_with("{auth.user_id}:")` and `account_id ∈ auth.allowed_accounts`.

---

## 5. Embedded Storage Schema (`state.redb`)

All tables except `meta` store crypto-agile AEAD envelopes.

| Table Name | Wrapping Key | Key Format | Value Schema & Retention Policy |
| :--- | :--- | :--- | :--- |
| `meta` | Plaintext | `"boot_salt"`, `"schema_ver"` | 32-byte salt, schema version (`u32`) |
| `canary` | `SKEK` | `"boot_check"` | Known constant verified at boot to fail fast on wrong `SMS` |
| `users` | `SKEK` | `{user_id}` | `{ user_id, admin_token_sha3_384, wrapped_udek, key_epoch, created_at }` |
| `accounts` | `UDEK` | `{user_id}:{account_id}` | `{ account_id, platform, label, identifier, enabled, inbox_ttl_secs }` |
| `wa_keys` | `DEK_keys` | `{user_id}:{account_id}:{ns}:{key}` | `wacore` Signal session, identity, pre-key, and sender-key bytes |
| `sig_keys` | `DEK_keys` | `{user_id}:{account_id}:{ns}:{key}` | `presage` account registration & `libsignal` key bytes |
| `tokens` | `SKEK` | `sha3_384(raw_token)` | `{ token_id, user_id, name, allowed_accounts, scopes, expires_at }` |
| `inbox_events` | `DEK_inbox` | `{user_id}:{account_id}:{uuid_v7}` | Encrypted `IncomingEvent` awaiting `ack_event`; **deleted immediately on ACK or TTL expiry (default 24h)** |
| `outbox_status` | `DEK_outbox` | `{user_id}:{account_id}:{msg_id}` | `{ msg_id, recipient_hash, status, updated_at, error }`; **auto-purged after TTL (default 24h)** |

---

## 6. Runtime Architecture & Reliable Delivery Pipeline

WhatsApp WebSockets (whatsapp-rust) <-> Signal Servers (presage) are mentioned as example messages source.

```text
┌─────────────────────┐      ┌─────────────────────┐
│ WhatsApp WebSockets │      │   Signal Servers    │
│   (whatsapp-rust)   │      │      (presage)      │
└──────────┬──────────┘      └──────────┬──────────┘
           │                            │
     [Incoming Msg / Receipt]     [Incoming Msg / Receipt]
           │                            │
           ▼                            ▼
┌─────────────────────────────────────────────────────┐
│ 1. Persist Encrypted Event to `inbox_events` (redb) │
│    OR Update `outbox_status` Receipt                │
│ 2. Acknowledge Reception to WhatsApp/Signal Server  │
└──────────────────────────┬──────────────────────────┘
                           │
                           ▼
┌─────────────────────────────────────────────────────┐
│ Per-Account Broadcast Bus + Replay Cursor           │
│ • Replays un-ACKed inbox_events on SSE connect    │
│ • Streams live events & delivery status updates     │
│ • Purges inbox_events record upon ack_event()   │
└──────────────────────────┬──────────────────────────┘
│ (Filtered by AuthContext)
▼
┌─────────────────────────────────────────────────────┐
│ rmcp Streamable HTTP / SSE Server (/mcp)            │
│ (Hybrid X25519MLKEM768 TLS 1.3)                     │
└─────────────────────────────────────────────────────┘
```

### Reliability Mechanics

1. **Incoming At-Least-Once Guarantee:**
   - When messenger yields a message, `msg-brocker-mcp` writes the encrypted `IncomingEvent` (keyed by time-ordered UUIDv7) into `inbox_events` before confirming receipt upstream.
   - When an authorized agent connects via SSE (`GET /mcp`), the server automatically replays all unacknowledged events for `auth.allowed_accounts` in chronological order, followed by live events.
   - Once the agent processes an event, it calls `ack_event(event_ids)`, which atomically deletes those records from `redb` (overwriting key space on compaction).

2. **Outgoing Delivery Tracking:**
   - `send_message` writes an initial `queued` -> `dispatched` record in `outbox_status` and returns `message_id`.
   - As messenger emits server-ack, delivery, and read receipts, `outbox_status` updates to `delivered` or `read` and emits an optional `message.status` SSE notification.

3. **Background Sweeper Task:**
   - Runs every 60 seconds to purge any `inbox_events` or `outbox_status` entries exceeding `inbox_ttl_secs` (default: 86400s / 24h) so unconsumed messages never accumulate indefinitely.

---

## 7. MCP Data Plane Specification

**Endpoints:** `POST /mcp` (JSON-RPC) & `GET /mcp` (SSE Stream)  
**Authentication:** `Authorization: Bearer <agent_token>`

### 7.1 MCP Tools (`rmcp #[tool_router]`)

#### 1. `list_accounts`

- **Scope:** `ListAccounts`
- **Input:** `{}`
- **Output:**
  ```json
  { "accounts": [ { "account_id": "wa-work", "platform": "whatsapp", "label": "Work WhatsApp", "identifier": "+380501234567", "status": "connected", "unacked_events": 2, "granted_scopes": ["list_accounts", "receive_events", "send_message"] } ] }
  ```

#### 2. `send_message`

- **Scope:** `SendMessage` + `account_id ∈ allowed_accounts`
- **Input:**
  ```json
  { "account_id": "wa-work", "recipient": "+380509876543", "text": "Confirmed for 15:00.", "idempotency_key": "019a8b2c-7d10-7000-8000-123456789abc" }
  ```
- **Output:**
  ```json
  { "status": "dispatched", "account_id": "wa-work", "message_id": "3EB0C767D097B7C7C030", "timestamp": 1795351200 }
  ```

#### 3. `get_message_status`

- **Scope:** `SendMessage` or `ReceiveEvents` + `account_id ∈ allowed_accounts`
- **Input:**
  ```json
  { "account_id": "wa-work", "message_id": "3EB0C767D097B7C7C030" }
  ```
- **Output:**
  ```json
  { "account_id": "wa-work", "message_id": "3EB0C767D097B7C7C030", "status": "delivered", "updated_at": 1795351203 }
  ```

#### 4. `ack_event`

- **Scope:** `ReceiveEvents` + `account_id ∈ allowed_accounts`
- **Input:**
  ```json
  { "account_id": "sig-personal", "event_ids": ["019a8b2c-9f00-7111-9000-abcdef123456"] }
  ```
- **Output:**
  ```json
  { "acknowledged": 1, "purged_from_store": true }
  ```

### 7.2 Server-Sent Event Notifications (`notifications/message`)

- **Incoming Message** (`event_type: "message.received"`):
  ```json
  { "jsonrpc": "2.0", "method": "notifications/message", "params": { "level": "info", "logger": "msg-brocker-mcp", "data": { "event_id": "019a8b2c-9f00-7111-9000-abcdef123456", "event_type": "message.received", "replayed": false, "account_id": "sig-personal", "platform": "signal", "sender": "uuid:9b2c1a4e-3f12-4d8a-8c11-0a9b8c7d6e5f", "chat_id": "uuid:9b2c1a4e-3f12-4d8a-8c11-0a9b8c7d6e5f", "text": "Are we still on for today?", "timestamp": 1795351245 } } }
  ```
- **Outgoing Delivery Receipt** (`event_type: "message.status"`):
  ```json
  { "jsonrpc": "2.0", "method": "notifications/message", "params": { "level": "info", "logger": "msg-brocker-mcp", "data": { "event_type": "message.status", "account_id": "wa-work", "message_id": "3EB0C767D097B7C7C030", "status": "read", "timestamp": 1795351260 } } }
  ```

---

## 8. Control Plane CLI & HTTP Management API

### 8.1 CLI Commands

```bash
# Run MCP gateway with hybrid PQ TLS & stdin secret ingestion
msg-brocker-mcp serve \
  --db ./state.redb \
  --bind 0.0.0.0:8443 \
  --tls-cert ./cert.pem \
  --tls-key ./key.pem \
  --secret-stdin \
  --disable-mcp-linking

# Inspect active post-quantum & symmetric algorithms (CBOM)
msg-brocker-mcp crypto-info

# Rotate storage encryption epoch (re-wraps UDEKs & re-encrypts keys under new epoch)
msg-brocker-mcp crypto-rotate --db ./state.redb --secret-stdin

# Provision tenant user (outputs 256-bit USER_ADMIN_TOKEN once)
msg-brocker-mcp user create --id user1

# Link WhatsApp or Signal device interactively in terminal
msg-brocker-mcp link --user user1 --account wa-work --platform whatsapp
msg-brocker-mcp link --user user1 --account sig-personal --platform signal

# Mint scoped agent token (outputs 256-bit AGENT_TOKEN once)
msg-brocker-mcp token create \
  --user user1 \
  --name "work-agent" \
  --accounts wa-work,sig-personal \
  --scopes list,read,send
```

### 8.2 HTTP Control Endpoints (`Authorization: Bearer <USER_ADMIN_TOKEN>`)

- `POST /v1/accounts/link` — Initiates a 120-second pairing session; returns `{ link_session_id, qr_svg, qr_text, pairing_code, expires_in }`.
- `GET /v1/accounts/link/{link_session_id}` — Polls linking state (`pending` | `connected` | `expired`).
- `DELETE /v1/accounts/{account_id}` — Unlinks device and purges `wa_keys`/`sig_keys`, `inbox_events`, and `outbox_status` for that account.
- `POST /v1/tokens` & `DELETE /v1/tokens/{token_id}` — Issues or immediately revokes scoped agent tokens.

---

## 9. Operational & Security Safeguards

- **Outbound Anti-Spam Limiter:** Per-account token bucket (default: 1 msg/sec, burst 5) plus idempotency key deduplication (`outbox_status`) so retried LLM tool calls never double-send messages.
- **Connection Supervisor:** Per-account reconnect loop with exponential backoff + jitter (1s to 60s), isolating network/protocol errors per account.
- **Graceful Shutdown (SIGTERM/SIGINT):** Drains active SSE streams, flushes `redb` write transactions, closes WhatsApp/Signal WebSockets cleanly, and zeroes all `SKEK`, `UDEK`, and `DEK` buffers in RAM.

---

## Next Steps

Based on current post-quantum cryptography (PQC) standards (NIST FIPS 203/204, CNSA 2.0, and modern Rust TLS/AEAD practices), pulling at-least-once incoming delivery and outgoing status tracking directly is a great call—it makes the MCP gateway. Genuinely reliable for autonomous agents without storing long-term chat history (using strict TTL-bounded, auto-purged delivery queues).
