//! `keeld` serves one `Keel` on a Unix socket or over stdio MCP.

use std::path::PathBuf;
use std::sync::Arc;

use clap::{Parser, Subcommand};
use ed25519_dalek::{SigningKey, VerifyingKey};
use keel::{
    Keel, Policy, PolicyDraft, ScriptedDecider, SqliteStore, Store, Thresholds, audit_chain,
    compile_policy, serve_stdio, serve_unix,
};

#[derive(Parser)]
#[command(name = "keeld")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Serve `Verifier` on a Unix socket with mode 0600.
    Serve {
        /// Socket path.
        #[arg(long)]
        socket: PathBuf,
        /// SQLite file. This process is the only writer.
        #[arg(long)]
        db: PathBuf,
        /// Approved policy JSON.
        #[arg(long)]
        policy: PathBuf,
    },
    /// Serve the same methods on stdio.
    Mcp {
        /// SQLite file.
        #[arg(long)]
        db: PathBuf,
        /// Approved policy JSON.
        #[arg(long)]
        policy: PathBuf,
    },
    /// Compile a policy draft. The output is unsigned.
    Compile {
        /// Draft JSON.
        #[arg(long)]
        input: PathBuf,
        /// Policy JSON.
        #[arg(long)]
        output: PathBuf,
    },
    /// Sign a compiled policy with `KEEL_SIGNING_KEY`.
    Approve {
        /// Unsigned policy JSON.
        #[arg(long)]
        input: PathBuf,
        /// Signed policy JSON.
        #[arg(long)]
        output: PathBuf,
    },
    /// Check the ledger hash chain.
    Audit {
        /// SQLite file.
        #[arg(long)]
        db: PathBuf,
    },
}

#[tokio::main]
async fn main() {
    if let Err(err) = run().await {
        eprintln!("{err}");
        std::process::exit(1);
    }
}

async fn run() -> Result<(), String> {
    match Cli::parse().command {
        Command::Serve { socket, db, policy } => {
            let keel = Arc::new(open_keel(&db, &policy)?);
            serve_unix(&socket, keel)
                .await
                .map_err(|err| err.to_string())
        }
        Command::Mcp { db, policy } => {
            let keel = Arc::new(open_keel(&db, &policy)?);
            serve_stdio(keel).await.map_err(|err| err.to_string())
        }
        Command::Compile { input, output } => {
            let bytes = std::fs::read(&input).map_err(|err| err.to_string())?;
            let draft: PolicyDraft =
                serde_json::from_slice(&bytes).map_err(|_| "policy draft".to_string())?;
            let policy = compile_policy(&draft).map_err(|(_, id)| format!("vague clause {id}"))?;
            let body = serde_json::to_vec_pretty(&policy).map_err(|err| err.to_string())?;
            std::fs::write(&output, body).map_err(|err| err.to_string())
        }
        Command::Approve { input, output } => {
            let bytes = std::fs::read(&input).map_err(|err| err.to_string())?;
            let mut policy: Policy =
                serde_json::from_slice(&bytes).map_err(|_| "policy".to_string())?;
            policy
                .sign(&signing_key()?)
                .map_err(|_| "policy signature is invalid".to_string())?;
            let body = serde_json::to_vec_pretty(&policy).map_err(|err| err.to_string())?;
            std::fs::write(&output, body).map_err(|err| err.to_string())
        }
        Command::Audit { db } => {
            let store = SqliteStore::open(&db).map_err(|err| err.to_string())?;
            let rows = store.ledger().await.map_err(|err| err.to_string())?;
            audit_chain(&rows)
        }
    }
}

fn open_keel(db: &std::path::Path, policy_path: &std::path::Path) -> Result<Keel, String> {
    let model = std::env::var("KEEL_MODEL").unwrap_or_else(|_| "scripted".to_string());
    if model != "scripted" {
        return Err("unknown model id".to_string());
    }
    let bytes = std::fs::read(policy_path).map_err(|err| err.to_string())?;
    let policy: Policy = serde_json::from_slice(&bytes).map_err(|_| "policy".to_string())?;
    let store = SqliteStore::open(db).map_err(|err| err.to_string())?;
    Keel::builder()
        .store(Arc::new(store))
        .decider(Arc::new(ScriptedDecider::permissive()))
        .policy(policy, verifying_key()?)
        .thresholds(Thresholds::scripted())
        .build()
        .map_err(|err| err.to_string())
}

fn verifying_key() -> Result<VerifyingKey, String> {
    let raw = std::env::var("KEEL_VERIFYING_KEY")
        .map_err(|_| "KEEL_VERIFYING_KEY is required".to_string())?;
    let bytes = key_bytes(&raw)?;
    VerifyingKey::from_bytes(&bytes).map_err(|_| "KEEL_VERIFYING_KEY is invalid".to_string())
}

fn signing_key() -> Result<SigningKey, String> {
    let raw = std::env::var("KEEL_SIGNING_KEY")
        .map_err(|_| "KEEL_SIGNING_KEY is required".to_string())?;
    Ok(SigningKey::from_bytes(&key_bytes(&raw)?))
}

fn key_bytes(raw: &str) -> Result<[u8; 32], String> {
    let decoded = hex::decode(raw.trim()).map_err(|_| "key is invalid".to_string())?;
    if decoded.len() != 32 {
        return Err("key is invalid".to_string());
    }
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&decoded);
    Ok(bytes)
}
