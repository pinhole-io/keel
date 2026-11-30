//! In-memory store for tests and single-process pilots.

use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use tokio::sync::Mutex;

use super::{AttemptKey, Store, genesis};
use crate::error::StoreError;
use crate::hashutil::sha256_hex;
use crate::record::{IdemRecord, StoredCase, StoredLedger, StoredSource};

#[derive(Default)]
struct State {
    sources: BTreeMap<String, StoredSource>,
    cases: Vec<StoredCase>,
    ledger: Vec<StoredLedger>,
    leases: BTreeMap<String, (String, i64)>,
    idem: BTreeMap<String, IdemRecord>,
    attempts: BTreeMap<(String, String, String, String), u32>,
    counters: BTreeMap<(String, String), (u64, u64)>,
    pauses: BTreeMap<(String, String), bool>,
}

/// Process-local store.
#[derive(Clone, Default)]
pub struct MemoryStore {
    state: Arc<Mutex<State>>,
}

#[async_trait]
impl Store for MemoryStore {
    async fn get_source(&self, id: &str) -> Result<Option<StoredSource>, StoreError> {
        Ok(self.state.lock().await.sources.get(id).cloned())
    }

    async fn put_source(&self, source: StoredSource) -> Result<(), StoreError> {
        self.state
            .lock()
            .await
            .sources
            .insert(source.source_id.clone(), source);
        Ok(())
    }

    async fn list_sources(&self) -> Result<Vec<StoredSource>, StoreError> {
        Ok(self.state.lock().await.sources.values().cloned().collect())
    }

    async fn get_draft_hash(&self, draft_id: &str) -> Result<Option<String>, StoreError> {
        Ok(self
            .state
            .lock()
            .await
            .cases
            .iter()
            .find(|case| case.draft_id == draft_id)
            .map(|case| case.body_hash.clone()))
    }

    async fn put_case(&self, case: StoredCase) -> Result<(), StoreError> {
        let mut state = self.state.lock().await;
        if let Some(existing) = state
            .cases
            .iter_mut()
            .find(|item| item.draft_id == case.draft_id)
        {
            *existing = case;
        } else {
            state.cases.push(case);
        }
        Ok(())
    }

    async fn get_case(&self, verification_id: &str) -> Result<Option<StoredCase>, StoreError> {
        Ok(self
            .state
            .lock()
            .await
            .cases
            .iter()
            .find(|case| case.verification_id == verification_id)
            .cloned())
    }

    async fn get_case_by_draft(&self, draft_id: &str) -> Result<Option<StoredCase>, StoreError> {
        Ok(self
            .state
            .lock()
            .await
            .cases
            .iter()
            .find(|case| case.draft_id == draft_id)
            .cloned())
    }

    async fn find_rendered(
        &self,
        session_id: &str,
        rendered: &str,
    ) -> Result<Option<StoredCase>, StoreError> {
        Ok(self
            .state
            .lock()
            .await
            .cases
            .iter()
            .find(|case| {
                case.session_id == session_id
                    && case.status == "verified"
                    && case.rendered_text.as_deref() == Some(rendered)
            })
            .cloned())
    }

    async fn list_cases(&self) -> Result<Vec<StoredCase>, StoreError> {
        Ok(self.state.lock().await.cases.clone())
    }

    async fn append_ledger(&self, kind: &str, body: &str) -> Result<String, StoreError> {
        let mut state = self.state.lock().await;
        let prev = state
            .ledger
            .last()
            .map(|row| row.hash.clone())
            .unwrap_or_else(genesis);
        let hash = sha256_hex(format!("{prev}\n{body}").as_bytes());
        let seq = state.ledger.last().map(|row| row.seq + 1).unwrap_or(1);
        state.ledger.push(StoredLedger {
            seq,
            prev_hash: prev,
            hash: hash.clone(),
            kind: kind.to_string(),
            body: body.to_string(),
        });
        Ok(hash)
    }

    async fn ledger(&self) -> Result<Vec<StoredLedger>, StoreError> {
        Ok(self.state.lock().await.ledger.clone())
    }

    async fn mark_stale_from(&self, source_id: &str) -> Result<Vec<String>, StoreError> {
        let mut state = self.state.lock().await;
        let mut marked = Vec::new();
        let mut guard = 0;
        loop {
            guard += 1;
            if guard > 10_000 {
                break;
            }
            let mut progressed = false;
            for case in &mut state.cases {
                if case.stale {
                    continue;
                }
                let depends = case
                    .receipt
                    .provenance
                    .depends_on
                    .iter()
                    .any(|id| id.as_str() == source_id)
                    || marked.iter().any(|id| {
                        case.receipt
                            .provenance
                            .depends_on
                            .iter()
                            .any(|dep| dep.as_str() == id)
                    });
                if depends {
                    case.stale = true;
                    marked.push(case.verification_id.clone());
                    progressed = true;
                }
            }
            if !progressed {
                break;
            }
        }
        Ok(marked)
    }

    async fn acquire_leases(
        &self,
        keys: &[String],
        owner: &str,
        expires_ms: i64,
        now_ms: i64,
    ) -> Result<(), StoreError> {
        let mut state = self.state.lock().await;
        for key in keys {
            if let Some((held, expires)) = state.leases.get(key)
                && held != owner
                && *expires > now_ms
            {
                return Err(StoreError::LockHeld);
            }
        }
        for key in keys {
            state
                .leases
                .insert(key.clone(), (owner.to_string(), expires_ms));
        }
        Ok(())
    }

    async fn release_leases(&self, owner: &str) -> Result<(), StoreError> {
        self.state
            .lock()
            .await
            .leases
            .retain(|_, (held, _)| held != owner);
        Ok(())
    }

    async fn idempotency_get(&self, key: &str) -> Result<Option<IdemRecord>, StoreError> {
        Ok(self.state.lock().await.idem.get(key).cloned())
    }

    async fn idempotency_put(&self, record: IdemRecord) -> Result<(), StoreError> {
        self.state
            .lock()
            .await
            .idem
            .insert(record.key.clone(), record);
        Ok(())
    }

    async fn attempt_bump(&self, key: &AttemptKey) -> Result<u32, StoreError> {
        let mut state = self.state.lock().await;
        let slot = state
            .attempts
            .entry((
                key.agent_id.clone(),
                key.session_id.clone(),
                key.intent.clone(),
                key.claim_text.clone(),
            ))
            .or_insert(0);
        *slot += 1;
        Ok(*slot)
    }

    async fn counter_add(
        &self,
        kind: &str,
        id: &str,
        rejected: bool,
    ) -> Result<(u64, u64), StoreError> {
        let mut state = self.state.lock().await;
        let slot = state
            .counters
            .entry((kind.to_string(), id.to_string()))
            .or_insert((0, 0));
        if rejected {
            slot.1 += 1;
        } else {
            slot.0 += 1;
        }
        Ok(*slot)
    }

    async fn counter_get(&self, kind: &str, id: &str) -> Result<(u64, u64), StoreError> {
        Ok(self
            .state
            .lock()
            .await
            .counters
            .get(&(kind.to_string(), id.to_string()))
            .copied()
            .unwrap_or((0, 0)))
    }

    async fn pause_set(&self, kind: &str, id: &str) -> Result<(), StoreError> {
        self.state
            .lock()
            .await
            .pauses
            .insert((kind.to_string(), id.to_string()), true);
        Ok(())
    }

    async fn pause_get(&self, kind: &str, id: &str) -> Result<bool, StoreError> {
        Ok(self
            .state
            .lock()
            .await
            .pauses
            .get(&(kind.to_string(), id.to_string()))
            .copied()
            .unwrap_or(false))
    }

    async fn pause_clear(&self, kind: &str, id: &str) -> Result<(), StoreError> {
        self.state
            .lock()
            .await
            .pauses
            .remove(&(kind.to_string(), id.to_string()));
        Ok(())
    }
}
