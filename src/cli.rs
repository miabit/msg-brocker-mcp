use anyhow::{Result, bail};
use clap::{Args, Parser, Subcommand};
use secrecy::{ExposeSecret, SecretBox};
use std::net::SocketAddr;
use std::path::PathBuf;

use crate::auth::{AccountScope, parse_scopes, token};
use crate::storage::Db;
use crate::storage::repo::users;

#[derive(Debug, Parser)]
#[command(name = "msg-brocker-mcp", version, about = "Multi-tenant MCP messaging gateway")]
pub struct Cli {
    #[arg(long, global = true, help = "Read the master secret from stdin")]
    pub secret_stdin: bool,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Run the gateway server
    Serve(ServeArgs),
    /// Manage tenant users
    User {
        #[command(subcommand)]
        command: UserCommand,
    },
    /// Link a transport account while the server is stopped
    Link(LinkArgs),
    /// Manage agent tokens
    Token {
        #[command(subcommand)]
        command: TokenCommand,
    },
}

#[derive(Debug, Args)]
pub struct ServeArgs {
    #[arg(long, default_value = "./state.redb")]
    pub db: PathBuf,
    #[arg(long, default_value = "127.0.0.1:8080")]
    pub bind: SocketAddr,
    #[arg(long)]
    pub tls_cert: Option<PathBuf>,
    #[arg(long)]
    pub tls_key: Option<PathBuf>,
    #[arg(long)]
    pub disable_mcp_linking: bool,
}

#[derive(Debug, Subcommand)]
pub enum UserCommand {
    /// Create a tenant user and print its admin token once
    Create {
        #[arg(long)]
        id: String,
        #[arg(long, default_value = "./state.redb")]
        db: PathBuf,
    },
    ListIds {
        #[arg(long, default_value = "./state.redb")]
        db: PathBuf,
    },
}

#[derive(Debug, Args)]
pub struct LinkArgs {
    #[arg(long)]
    pub user: String,
    #[arg(long)]
    pub account: String,
    #[arg(long, alias = "platform")]
    pub kind: String,
    #[arg(long, default_value = "./state.redb")]
    pub db: PathBuf,
}

#[derive(Debug, Subcommand)]
pub enum TokenCommand {
    /// Create a scoped agent token and print it once
    Create {
        #[arg(long)]
        user: String,
        #[arg(long)]
        name: String,
        #[arg(long, value_delimiter = ',')]
        accounts: Vec<String>,
        #[arg(long, value_delimiter = ',')]
        scopes: Vec<String>,
        #[arg(long)]
        expires_in_secs: Option<u64>,
        #[arg(long, default_value = "./state.redb")]
        db: PathBuf,
    },
}

pub async fn execute(command: Command, master_secret: SecretBox<[u8]>) -> Result<()> {
    match command {
        Command::Serve(args) => {
            let _config = crate::config::ServeConfig::try_from(args)?;
            bail!("the server is not available until the application wiring is implemented")
        }
        Command::User { command } => match command {
            UserCommand::Create { id, db } => {
                let db = Db::open(&db, master_secret.expose_secret())?;
                let token = db.write(|tx| {
                    users::create(tx, &id)?;
                    token::issue_admin(tx, &id)
                })?;
                println!("user {id} created");
                println!("admin token (shown once): {}", *token.token);
                Ok(())
            },
            UserCommand::ListIds { db } => {
                let db = Db::open(&db, master_secret.expose_secret())?;
                let ids = db.read(|tx| users::list_ids(tx))?;
                for id in ids {
                    println!("user: {}", id);
                }
                Ok(())
            },
        },
        Command::Token { command } => match command {
            TokenCommand::Create {
                user,
                name,
                accounts,
                scopes,
                expires_in_secs,
                db,
            } => {
                let db = Db::open(&db, master_secret.expose_secret())?;
                let allowed = AccountScope::from_list(&accounts)?;
                let scopes = parse_scopes(&scopes)?;
                let issued = db.write(|tx| {
                    token::issue_agent(tx, &user, &name, allowed, scopes, expires_in_secs)
                })?;
                println!("agent token id {}", issued.record.token_id);
                println!("agent token (shown once): {}", *issued.token);
                Ok(())
            }
        },
        Command::Link(_) => {
            bail!("the link command is not available until the mock transport is wired")
        }
    }
}