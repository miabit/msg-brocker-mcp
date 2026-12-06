# msg-brocker-mcp experiment

A self-hosted, multi-tenant Model Context Protocol (MCP) gateway for secure messaging with quantum-resistant cryptography.

## Features

- **MCP Gateway**: Bridges AI agents to messengers via the Model Context Protocol
- **Quantum-Resistant Cryptography**: CNSA 2.0 / NIST FIPS 203 aligned with post-quantum security
- **Multi-Tenant Isolation**: Strict cryptographic tenant isolation with granular agent permissions
- **Reliable Delivery**: At-least-once incoming delivery and outgoing status tracking
- **Zero Long-Term History**: TTL-bounded, auto-purged delivery queues

## Technology Stack

- **Language**: Rust (2024 Edition)
- **MCP SDK**: `rmcp` with Streamable HTTP + SSE
- **TLS**: `rustls` with `aws-lc-rs` (hybrid X25519MLKEM768)
- **Storage**: `redb` (embedded ACID database)
- **Crypto**: Argon2id, XChaCha20-Poly1305, AES-256-GCM-SIV, ML-KEM-1024

## Quick Start

```bash
# Build
cargo build --release

# Run server
./target/release/msg-brocker-mcp serve --db ./state.redb --bind 0.0.0.0:8443

# View crypto info
./target/release/msg-brocker-mcp crypto-info

# Create a user
./target/release/msg-brocker-mcp user create --id user1

# Link WhatsApp
./target/release/msg-brocker-mcp link --user user1 --account wa-work --platform whatsapp

# Create agent token
./target/release/msg-brocker-mcp token create --user user1 --name "agent" --accounts wa-work --scopes list,read,send
```

## Architecture

See [Technical Specification](./msg-brocker-spec.md) for full details.

## License

MIT
