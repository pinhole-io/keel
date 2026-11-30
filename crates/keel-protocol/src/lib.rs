//! Wire types for Keel. The SDK and the MCP host both use this crate.
//!
//! The crate has no I/O. Hashes, lanes, and storage live in `keel`.

mod bounds;
mod draft;
mod id;
mod receipt;
mod render;
mod verdict;

pub use bounds::Bounds;
pub use draft::{ActionRequest, Claim, ClaimKind, Draft, Expression};
pub use id::{
    AgentId, ClaimId, DraftId, EscalationId, FieldId, FunctionId, IntentId, InvariantId, PolicyRef,
    SessionId, SourceId, TokenId, VerificationId, token_marker,
};
pub use receipt::{
    ActionAuthorization, ActionDecision, ExecutionState, Provenance, Receipt, Status, StoredAction,
};
pub use render::{RenderDocument, RenderRun};
pub use verdict::{
    Alternative, CheckRecord, ClaimVerdict, Evidence, Feedback, ReasonCode, Span, TrustTier,
    Verdict,
};

/// An identifier failed validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum IdError {
    /// The string was empty, too long, or contained whitespace.
    #[error("invalid identifier")]
    Invalid,
}
