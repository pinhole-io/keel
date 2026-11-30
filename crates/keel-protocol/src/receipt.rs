//! Verification envelope. The same shape comes back for every domain.

use serde::{Deserialize, Serialize};

use crate::{
    ActionRequest, ClaimVerdict, DraftId, Feedback, RenderDocument, SourceId, VerificationId,
};

/// Draft-level status.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// Every claim passed and the render is public.
    Verified,
    /// The draft failed. No action ran.
    Rejected,
    /// A person must review the case.
    NeedsReview,
}

/// What happened to an authorized action.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionState {
    /// Authorization did not reach execution.
    NotRun,
    /// The ledger row exists and the executor has not finished.
    Started,
    /// The executor finished.
    Executed,
    /// The executor returned an error.
    Failed,
}

/// Whether the engine will run the action.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionAuthorization {
    /// Preconditions passed and policy allows the action.
    Authorized,
    /// The action must not run.
    Blocked,
}

/// One action result inside a receipt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionDecision {
    /// Action type.
    #[serde(rename = "type")]
    pub type_name: String,
    /// Authorization decision.
    pub decision: ActionAuthorization,
    /// Execution progress.
    pub execution: ExecutionState,
    /// Evidence hashes the decision used.
    pub evidence_hashes: Vec<String>,
    /// Idempotency key from the request.
    pub idempotency_key: String,
}

/// Edges from this receipt back to sources and earlier receipts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Provenance {
    /// Inputs the draft declared, after resolution.
    pub depends_on: Vec<SourceId>,
}

/// The verification envelope.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Receipt {
    /// Receipt id.
    pub verification_id: VerificationId,
    /// Draft that was judged.
    pub draft_id: DraftId,
    /// Envelope status.
    pub status: Status,
    /// Plain text. Present only when `status` is `Verified`.
    pub rendered_text: Option<String>,
    /// Structured runs. Present only when `status` is `Verified`.
    pub render: Option<RenderDocument>,
    /// One verdict per claim.
    pub claims: Vec<ClaimVerdict>,
    /// One decision per requested action.
    pub actions: Vec<ActionDecision>,
    /// Failed claims and missing evidence.
    pub feedback: Vec<Feedback>,
    /// Provenance edges.
    pub provenance: Provenance,
}

/// Request the engine stores with the receipt so a preview can replay it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredAction {
    /// Original request.
    pub request: ActionRequest,
    /// Decision recorded for that request.
    pub decision: ActionDecision,
}
