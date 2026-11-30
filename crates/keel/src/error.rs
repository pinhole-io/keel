//! Errors that are safe to log. They carry ids and hashes, not source text.

use keel_protocol::ReasonCode;

/// Failure of a host call that did not produce a receipt.
#[derive(Debug, thiserror::Error)]
pub enum KeelError {
    /// The draft id already names a different body.
    #[error("draft conflict for {draft_id}")]
    DraftConflict {
        /// The reused draft id.
        draft_id: String,
    },
    /// The policy signature does not match the compiled document.
    #[error("policy signature is invalid")]
    Signature,
    /// The store failed. The message does not include source text.
    #[error("store failed: {0}")]
    Store(String),
    /// A hook or call cannot proceed.
    #[error("{code:?}: {detail}")]
    Blocked {
        /// Stable reason.
        code: ReasonCode,
        /// Ids and hashes only.
        detail: String,
    },
}

/// Store failure that does not echo row bodies.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// SQLite or the memory lock failed.
    #[error("store failed: {0}")]
    Backend(String),
    /// Another owner holds an unexpired lease.
    #[error("lock held")]
    LockHeld,
    /// The idempotency row is `started`.
    #[error("idempotency in flight")]
    InFlight,
}
