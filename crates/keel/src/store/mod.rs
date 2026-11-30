//! Persistence. The memory store backs tests. SQLite backs a deployment.

mod memory;
mod sqlite;

use async_trait::async_trait;

pub use memory::MemoryStore;
pub use sqlite::SqliteStore;

use crate::error::StoreError;
use crate::record::{IdemRecord, StoredCase, StoredLedger, StoredSource};

/// Key for a retry count.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AttemptKey {
    /// Agent id.
    pub agent_id: String,
    /// Session id.
    pub session_id: String,
    /// Intent id.
    pub intent: String,
    /// Normalized claim text.
    pub claim_text: String,
}

/// What the engine stores. Implementations must make ledger appends atomic.
#[async_trait]
pub trait Store: Send + Sync {
    /// Fetch one source.
    async fn get_source(&self, id: &str) -> Result<Option<StoredSource>, StoreError>;
    /// Insert or replace a source.
    async fn put_source(&self, source: StoredSource) -> Result<(), StoreError>;
    /// Every source.
    async fn list_sources(&self) -> Result<Vec<StoredSource>, StoreError>;
    /// Body hash stored for a draft id.
    async fn get_draft_hash(&self, draft_id: &str) -> Result<Option<String>, StoreError>;
    /// Store a case.
    async fn put_case(&self, case: StoredCase) -> Result<(), StoreError>;
    /// Fetch a case by receipt id.
    async fn get_case(&self, verification_id: &str) -> Result<Option<StoredCase>, StoreError>;
    /// Fetch the case for a draft id.
    async fn get_case_by_draft(&self, draft_id: &str) -> Result<Option<StoredCase>, StoreError>;
    /// Find a verified render for a session.
    async fn find_rendered(
        &self,
        session_id: &str,
        rendered: &str,
    ) -> Result<Option<StoredCase>, StoreError>;
    /// Every case.
    async fn list_cases(&self) -> Result<Vec<StoredCase>, StoreError>;
    /// Append one ledger event and return its hash.
    async fn append_ledger(&self, kind: &str, body: &str) -> Result<String, StoreError>;
    /// The ledger in order.
    async fn ledger(&self) -> Result<Vec<StoredLedger>, StoreError>;
    /// Mark dependents stale. Returns the receipt ids marked.
    async fn mark_stale_from(&self, source_id: &str) -> Result<Vec<String>, StoreError>;
    /// Take every key or leave them all free.
    async fn acquire_leases(
        &self,
        keys: &[String],
        owner: &str,
        expires_ms: i64,
        now_ms: i64,
    ) -> Result<(), StoreError>;
    /// Drop leases owned by `owner`.
    async fn release_leases(&self, owner: &str) -> Result<(), StoreError>;
    /// Read an idempotency row.
    async fn idempotency_get(&self, key: &str) -> Result<Option<IdemRecord>, StoreError>;
    /// Write an idempotency row.
    async fn idempotency_put(&self, record: IdemRecord) -> Result<(), StoreError>;
    /// Increment and return the attempt count.
    async fn attempt_bump(&self, key: &AttemptKey) -> Result<u32, StoreError>;
    /// Add one outcome and return `(accepts, rejects)`.
    async fn counter_add(
        &self,
        kind: &str,
        id: &str,
        rejected: bool,
    ) -> Result<(u64, u64), StoreError>;
    /// Read counters.
    async fn counter_get(&self, kind: &str, id: &str) -> Result<(u64, u64), StoreError>;
    /// Pause a part.
    async fn pause_set(&self, kind: &str, id: &str) -> Result<(), StoreError>;
    /// Whether a part is paused.
    async fn pause_get(&self, kind: &str, id: &str) -> Result<bool, StoreError>;
    /// Clear a pause.
    async fn pause_clear(&self, kind: &str, id: &str) -> Result<(), StoreError>;
}

pub(crate) fn genesis() -> String {
    "0".repeat(64)
}
