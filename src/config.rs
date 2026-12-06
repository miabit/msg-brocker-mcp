use anyhow::{Context, Result, bail};
use std::path::PathBuf;

use crate::cli::ServeArgs;

#[derive(Debug, Clone)]
pub struct ServeConfig {
    pub db_path: PathBuf,
    pub bind: std::net::SocketAddr,
    pub tls_cert: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
    pub disable_mcp_linking: bool,
    pub inbox_ttl_secs: u64,
    pub rate_limit_per_second: f64,
    pub rate_limit_burst: u32,
}

impl TryFrom<ServeArgs> for ServeConfig {
    type Error = anyhow::Error;

    fn try_from(args: ServeArgs) -> Result<Self> {
        if args.tls_cert.is_some() != args.tls_key.is_some() {
            bail!("--tls-cert and --tls-key must be provided together");
        }
        if let Some(path) = &args.tls_cert
            && !path.is_file()
        {
            bail!("TLS certificate file does not exist: {}", path.display());
        }
        if let Some(path) = &args.tls_key
            && !path.is_file()
        {
            bail!("TLS private key file does not exist: {}", path.display());
        }
        let db_path = args
            .db
            .canonicalize()
            .or_else(|_| Ok::<_, std::io::Error>(args.db.clone()))
            .context("unable to resolve database path")?;

        Ok(Self {
            db_path,
            bind: args.bind,
            tls_cert: args.tls_cert,
            tls_key: args.tls_key,
            disable_mcp_linking: args.disable_mcp_linking,
            inbox_ttl_secs: 24 * 60 * 60,
            rate_limit_per_second: 1.0,
            rate_limit_burst: 5,
        })
    }
}