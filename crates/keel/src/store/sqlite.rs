//! Single-file SQLite store. One process is the writer.

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use rusqlite::{Connection, OptionalExtension, params};

use super::{AttemptKey, Store, genesis};
use crate::error::StoreError;
use crate::hashutil::sha256_hex;
use crate::record::{IdemRecord, StoredCase, StoredLedger, StoredSource};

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

#[async_trait]
impl Store for SqliteStore {
    async fn get_source(&self, id: &str) -> Result<Option<StoredSource>, StoreError> {
        let id = id.to_string();
        self.with(move |conn| {
            let body: Option<String> = conn
                .query_row("SELECT body FROM sources WHERE id = ?1", [&id], |row| {
                    row.get(0)
                })
                .optional()
                .map_err(|err| StoreError::Backend(err.to_string()))?;
            body.map(source_from).transpose()
        })
        .await
    }

    async fn put_source(&self, source: StoredSource) -> Result<(), StoreError> {
        self.with(move |conn| {
            let body = serde_json::to_string(&source).map_err(|err| StoreError::Backend(err.to_string()))?;
            conn.execute(
                "INSERT INTO sources (id, body) VALUES (?1, ?2) ON CONFLICT(id) DO UPDATE SET body = excluded.body",
                params![source.source_id, body],
            )
            .map_err(|err| StoreError::Backend(err.to_string()))?;
            Ok(())
        })
        .await
    }

    async fn list_sources(&self) -> Result<Vec<StoredSource>, StoreError> {
        self.with(|conn| {
            let mut stmt = conn
                .prepare("SELECT body FROM sources")
                .map_err(|err| StoreError::Backend(err.to_string()))?;
            let rows = stmt
                .query_map([], |row| row.get::<_, String>(0))
                .map_err(|err| StoreError::Backend(err.to_string()))?;
            let mut out = Vec::new();
            for row in rows {
                out.push(source_from(
                    row.map_err(|err| StoreError::Backend(err.to_string()))?,
                )?);
            }
            Ok(out)
        })
        .await
    }

    async fn get_draft_hash(&self, draft_id: &str) -> Result<Option<String>, StoreError> {
        let draft_id = draft_id.to_string();
        self.with(move |conn| {
            let body: Option<String> = conn
                .query_row(
                    "SELECT body FROM cases WHERE draft_id = ?1",
                    [&draft_id],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|err| StoreError::Backend(err.to_string()))?;
            let Some(body) = body else {
                return Ok(None);
            };
            let case: StoredCase =
                serde_json::from_str(&body).map_err(|err| StoreError::Backend(err.to_string()))?;
            Ok(Some(case.body_hash))
        })
        .await
    }

    async fn put_case(&self, case: StoredCase) -> Result<(), StoreError> {
        self.with(move |conn| {
            let body = serde_json::to_string(&case).map_err(|err| StoreError::Backend(err.to_string()))?;
            conn.execute(
                "INSERT INTO cases (verification_id, draft_id, body) VALUES (?1, ?2, ?3)
                 ON CONFLICT(draft_id) DO UPDATE SET verification_id = excluded.verification_id, body = excluded.body",
                params![case.verification_id, case.draft_id, body],
            )
            .map_err(|err| StoreError::Backend(err.to_string()))?;
            Ok(())
        })
        .await
    }

    async fn get_case(&self, verification_id: &str) -> Result<Option<StoredCase>, StoreError> {
        let verification_id = verification_id.to_string();
        self.with(move |conn| load_case(conn, "verification_id", &verification_id))
            .await
    }

    async fn get_case_by_draft(&self, draft_id: &str) -> Result<Option<StoredCase>, StoreError> {
        let draft_id = draft_id.to_string();
        self.with(move |conn| load_case(conn, "draft_id", &draft_id))
            .await
    }

    async fn find_rendered(
        &self,
        session_id: &str,
        rendered: &str,
    ) -> Result<Option<StoredCase>, StoreError> {
        let session_id = session_id.to_string();
        let rendered = rendered.to_string();
        self.with(move |conn| {
            let cases = load_all(conn)?;
            Ok(cases.into_iter().find(|case| {
                case.session_id == session_id
                    && case.status == "verified"
                    && case.rendered_text.as_deref() == Some(rendered.as_str())
            }))
        })
        .await
    }

    async fn list_cases(&self) -> Result<Vec<StoredCase>, StoreError> {
        self.with(load_all).await
    }

    async fn append_ledger(&self, kind: &str, body: &str) -> Result<String, StoreError> {
        let kind = kind.to_string();
        let body = body.to_string();
        self.with(move |conn| {
            let tx = conn
                .unchecked_transaction()
                .map_err(|err| StoreError::Backend(err.to_string()))?;
            let prev: String = tx
                .query_row(
                    "SELECT hash FROM ledger ORDER BY seq DESC LIMIT 1",
                    [],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|err| StoreError::Backend(err.to_string()))?
                .unwrap_or_else(genesis);
            let hash = sha256_hex(format!("{prev}\n{body}").as_bytes());
            let seq: i64 = tx
                .query_row("SELECT COALESCE(MAX(seq), 0) + 1 FROM ledger", [], |row| {
                    row.get(0)
                })
                .map_err(|err| StoreError::Backend(err.to_string()))?;
            tx.execute(
                "INSERT INTO ledger (seq, prev_hash, hash, kind, body) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![seq, prev, hash, kind, body],
            )
            .map_err(|err| StoreError::Backend(err.to_string()))?;
            tx.commit()
                .map_err(|err| StoreError::Backend(err.to_string()))?;
            Ok(hash)
        })
        .await
    }

    async fn ledger(&self) -> Result<Vec<StoredLedger>, StoreError> {
        self.with(|conn| {
            let mut stmt = conn
                .prepare("SELECT seq, prev_hash, hash, kind, body FROM ledger ORDER BY seq")
                .map_err(|err| StoreError::Backend(err.to_string()))?;
            let rows = stmt
                .query_map([], |row| {
                    Ok(StoredLedger {
                        seq: row.get(0)?,
                        prev_hash: row.get(1)?,
                        hash: row.get(2)?,
                        kind: row.get(3)?,
                        body: row.get(4)?,
                    })
                })
                .map_err(|err| StoreError::Backend(err.to_string()))?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row.map_err(|err| StoreError::Backend(err.to_string()))?);
            }
            Ok(out)
        })
        .await
    }

    async fn mark_stale_from(&self, source_id: &str) -> Result<Vec<String>, StoreError> {
        let source_id = source_id.to_string();
        self.with(move |conn| {
            let mut cases = load_all(conn)?;
            let mut marked = Vec::new();
            for _ in 0..10_000 {
                let mut progressed = false;
                for case in &mut cases {
                    if case.stale {
                        continue;
                    }
                    let hit = case
                        .receipt
                        .provenance
                        .depends_on
                        .iter()
                        .any(|id| id.as_str() == source_id)
                        || marked.iter().any(|id: &String| {
                            case.receipt
                                .provenance
                                .depends_on
                                .iter()
                                .any(|dep| dep.as_str() == id)
                        });
                    if hit {
                        case.stale = true;
                        marked.push(case.verification_id.clone());
                        let body = serde_json::to_string(case)
                            .map_err(|err| StoreError::Backend(err.to_string()))?;
                        conn.execute(
                            "UPDATE cases SET body = ?1 WHERE verification_id = ?2",
                            params![body, case.verification_id],
                        )
                        .map_err(|err| StoreError::Backend(err.to_string()))?;
                        progressed = true;
                    }
                }
                if !progressed {
                    break;
                }
            }
            Ok(marked)
        })
        .await
    }

    async fn acquire_leases(
        &self,
        keys: &[String],
        owner: &str,
        expires_ms: i64,
        now_ms: i64,
    ) -> Result<(), StoreError> {
        let keys = keys.to_vec();
        let owner = owner.to_string();
        self.with(move |conn| {
            let tx = conn.unchecked_transaction().map_err(|err| StoreError::Backend(err.to_string()))?;
            for key in &keys {
                let held: Option<(String, i64)> = tx
                    .query_row("SELECT owner, expires_ms FROM leases WHERE key = ?1", [key], |row| {
                        Ok((row.get(0)?, row.get(1)?))
                    })
                    .optional()
                    .map_err(|err| StoreError::Backend(err.to_string()))?;
                if let Some((held_owner, expires)) = held
                    && held_owner != owner && expires > now_ms {
                        return Err(StoreError::LockHeld);
                    }
            }
            for key in &keys {
                tx.execute(
                    "INSERT INTO leases (key, owner, expires_ms) VALUES (?1, ?2, ?3)
                     ON CONFLICT(key) DO UPDATE SET owner = excluded.owner, expires_ms = excluded.expires_ms",
                    params![key, owner, expires_ms],
                )
                .map_err(|err| StoreError::Backend(err.to_string()))?;
            }
            tx.commit().map_err(|err| StoreError::Backend(err.to_string()))?;
            Ok(())
        })
        .await
    }

    async fn release_leases(&self, owner: &str) -> Result<(), StoreError> {
        let owner = owner.to_string();
        self.with(move |conn| {
            conn.execute("DELETE FROM leases WHERE owner = ?1", [&owner])
                .map_err(|err| StoreError::Backend(err.to_string()))?;
            Ok(())
        })
        .await
    }

    async fn idempotency_get(&self, key: &str) -> Result<Option<IdemRecord>, StoreError> {
        let key = key.to_string();
        self.with(move |conn| {
            let body: Option<String> = conn
                .query_row("SELECT body FROM idem WHERE key = ?1", [&key], |row| {
                    row.get(0)
                })
                .optional()
                .map_err(|err| StoreError::Backend(err.to_string()))?;
            body.map(|body| {
                serde_json::from_str(&body).map_err(|err| StoreError::Backend(err.to_string()))
            })
            .transpose()
        })
        .await
    }

    async fn idempotency_put(&self, record: IdemRecord) -> Result<(), StoreError> {
        self.with(move |conn| {
            let body = serde_json::to_string(&record).map_err(|err| StoreError::Backend(err.to_string()))?;
            conn.execute(
                "INSERT INTO idem (key, body) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET body = excluded.body",
                params![record.key, body],
            )
            .map_err(|err| StoreError::Backend(err.to_string()))?;
            Ok(())
        })
        .await
    }

    async fn attempt_bump(&self, key: &AttemptKey) -> Result<u32, StoreError> {
        let agent = key.agent_id.clone();
        let session = key.session_id.clone();
        let intent = key.intent.clone();
        let claim = key.claim_text.clone();
        self.with(move |conn| {
            conn.execute(
                "INSERT INTO attempts (agent, session, intent, claim, count) VALUES (?1, ?2, ?3, ?4, 1)
                 ON CONFLICT(agent, session, intent, claim) DO UPDATE SET count = count + 1",
                params![agent, session, intent, claim],
            )
            .map_err(|err| StoreError::Backend(err.to_string()))?;
            let count: i64 = conn
                .query_row(
                    "SELECT count FROM attempts WHERE agent = ?1 AND session = ?2 AND intent = ?3 AND claim = ?4",
                    params![agent, session, intent, claim],
                    |row| row.get(0),
                )
                .map_err(|err| StoreError::Backend(err.to_string()))?;
            u32::try_from(count).map_err(|_| StoreError::Backend("attempt count".to_string()))
        })
        .await
    }

    async fn counter_add(
        &self,
        kind: &str,
        id: &str,
        rejected: bool,
    ) -> Result<(u64, u64), StoreError> {
        let kind = kind.to_string();
        let id = id.to_string();
        self.with(move |conn| {
            conn.execute(
                "INSERT INTO counters (kind, id, accepts, rejects) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(kind, id) DO UPDATE SET accepts = accepts + ?3, rejects = rejects + ?4",
                params![kind, id, i64::from(!rejected), i64::from(rejected)],
            )
            .map_err(|err| StoreError::Backend(err.to_string()))?;
            read_counter(conn, &kind, &id)
        })
        .await
    }

    async fn counter_get(&self, kind: &str, id: &str) -> Result<(u64, u64), StoreError> {
        let kind = kind.to_string();
        let id = id.to_string();
        self.with(move |conn| read_counter(conn, &kind, &id)).await
    }

    async fn pause_set(&self, kind: &str, id: &str) -> Result<(), StoreError> {
        let kind = kind.to_string();
        let id = id.to_string();
        self.with(move |conn| {
            conn.execute(
                "INSERT INTO pauses (kind, id) VALUES (?1, ?2) ON CONFLICT DO NOTHING",
                params![kind, id],
            )
            .map_err(|err| StoreError::Backend(err.to_string()))?;
            Ok(())
        })
        .await
    }

    async fn pause_get(&self, kind: &str, id: &str) -> Result<bool, StoreError> {
        let kind = kind.to_string();
        let id = id.to_string();
        self.with(move |conn| {
            let found: Option<i64> = conn
                .query_row(
                    "SELECT 1 FROM pauses WHERE kind = ?1 AND id = ?2",
                    params![kind, id],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|err| StoreError::Backend(err.to_string()))?;
            Ok(found.is_some())
        })
        .await
    }

    async fn pause_clear(&self, kind: &str, id: &str) -> Result<(), StoreError> {
        let kind = kind.to_string();
        let id = id.to_string();
        self.with(move |conn| {
            conn.execute(
                "DELETE FROM pauses WHERE kind = ?1 AND id = ?2",
                params![kind, id],
            )
            .map_err(|err| StoreError::Backend(err.to_string()))?;
            Ok(())
        })
        .await
    }
}

fn load_case(
    conn: &Connection,
    column: &str,
    value: &str,
) -> Result<Option<StoredCase>, StoreError> {
    let sql = format!("SELECT body FROM cases WHERE {column} = ?1");
    let body: Option<String> = conn
        .query_row(&sql, [value], |row| row.get(0))
        .optional()
        .map_err(|err| StoreError::Backend(err.to_string()))?;
    body.map(|body| serde_json::from_str(&body).map_err(|err| StoreError::Backend(err.to_string())))
        .transpose()
}

fn load_all(conn: &Connection) -> Result<Vec<StoredCase>, StoreError> {
    let mut stmt = conn
        .prepare("SELECT body FROM cases")
        .map_err(|err| StoreError::Backend(err.to_string()))?;
    let rows = stmt
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(|err| StoreError::Backend(err.to_string()))?;
    let mut out = Vec::new();
    for row in rows {
        let body = row.map_err(|err| StoreError::Backend(err.to_string()))?;
        out.push(serde_json::from_str(&body).map_err(|err| StoreError::Backend(err.to_string()))?);
    }
    Ok(out)
}

fn read_counter(conn: &Connection, kind: &str, id: &str) -> Result<(u64, u64), StoreError> {
    let row: Option<(i64, i64)> = conn
        .query_row(
            "SELECT accepts, rejects FROM counters WHERE kind = ?1 AND id = ?2",
            params![kind, id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(|err| StoreError::Backend(err.to_string()))?;
    let Some((accepts, rejects)) = row else {
        return Ok((0, 0));
    };
    Ok((
        u64::try_from(accepts).unwrap_or(0),
        u64::try_from(rejects).unwrap_or(0),
    ))
}
