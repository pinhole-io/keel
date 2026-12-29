//! Single-file SQLite store. One process is the writer.

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use rusqlite::{Connection, OptionalExtension, params};

use super::{AttemptKey, Store, genesis};
use crate::error::StoreError;
use crate::hashutil::sha256_hex;
use crate::record::{IdemRecord, StoredCase, StoredLedger, StoredSource};

mod counter;
mod sqlite_store;

/// SQLite-backed store.
#[derive(Clone)]
pub struct SqliteStore {
    conn: Arc<Mutex<Connection>>,
}

impl SqliteStore {
    /// Open or create the database and its tables.
    pub fn open(path: &std::path::Path) -> Result<Self, StoreError> {
        let conn = Connection::open(path).map_err(|err| StoreError::Backend(err.to_string()))?;
        conn.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS sources (id TEXT PRIMARY KEY, body TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS cases (verification_id TEXT PRIMARY KEY, draft_id TEXT UNIQUE, body TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS ledger (seq INTEGER PRIMARY KEY, prev_hash TEXT, hash TEXT, kind TEXT, body TEXT);
            CREATE TABLE IF NOT EXISTS leases (key TEXT PRIMARY KEY, owner TEXT, expires_ms INTEGER);
            CREATE TABLE IF NOT EXISTS idem (key TEXT PRIMARY KEY, body TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS attempts (agent TEXT, session TEXT, intent TEXT, claim TEXT, count INTEGER, PRIMARY KEY (agent, session, intent, claim));
            CREATE TABLE IF NOT EXISTS counters (kind TEXT, id TEXT, accepts INTEGER, rejects INTEGER, PRIMARY KEY (kind, id));
            CREATE TABLE IF NOT EXISTS pauses (kind TEXT, id TEXT, PRIMARY KEY (kind, id));
            ",
        )
        .map_err(|err| StoreError::Backend(err.to_string()))?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    async fn with<T: Send + 'static>(
        &self,
        work: impl FnOnce(&Connection) -> Result<T, StoreError> + Send + 'static,
    ) -> Result<T, StoreError> {
        let conn = Arc::clone(&self.conn);
        tokio::task::spawn_blocking(move || {
            let guard = conn
                .lock()
                .map_err(|_| StoreError::Backend("lock".to_string()))?;
            work(&guard)
        })
        .await
        .map_err(|err| StoreError::Backend(err.to_string()))?
    }
}

fn source_from(body: String) -> Result<StoredSource, StoreError> {
    serde_json::from_str(&body).map_err(|err| StoreError::Backend(err.to_string()))
}
