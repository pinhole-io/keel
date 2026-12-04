//! Verification envelope. The same shape comes back for every domain.

use serde::{Deserialize, Serialize};

use crate::{
    ActionRequest, ApprovalChallenge, ClaimVerdict, DraftId, Feedback, PROTOCOL_VERSION,
    RenderDocument, SourceId, VerificationId,
};

fn default_protocol_version() -> String {
    PROTOCOL_VERSION.to_string()
}

/// Draft-level status.
#[non_exhaustive]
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
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionState {
    /// Authorization did not reach execution.
    NotRun,
    /// The ledger row exists and the executor has not finished.
    Started,
    /// The executor finished.
    Executed,
    /// The executor returned an error before side effect.
    Failed,
    /// Downstream execution timed out or disconnected; side-effect outcome is unknown.
    Unknown,
    /// Downstream execution completed only partially and requires reconciliation.
    Partial,
}

/// Whether the engine will run the action.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionAuthorization {
    /// Preconditions passed and policy allows the action.
    Authorized,
    /// Preconditions passed, but policy requires signed human approval.
    RequiresApproval,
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
    /// Bound approval challenge when `decision` is [`ActionAuthorization::RequiresApproval`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval: Option<ApprovalChallenge>,
    /// Downstream provider request identifier recorded during execution or reconciliation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub downstream_request_id: Option<String>,
    /// Timestamp when uncertain execution was reconciled, in Unix milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reconciled_at_ms: Option<i64>,
}

/// External execution outcome report used to reconcile `Unknown` or `Partial` actions.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionReport {
    /// Receipt id containing the action.
    pub verification_id: VerificationId,
    /// Idempotency key of the action being reconciled.
    pub idempotency_key: String,
    /// Reconciled execution state.
    pub state: ExecutionState,
    /// Optional downstream provider identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub downstream_request_id: Option<String>,
    /// Timestamp of reconciliation in Unix milliseconds.
    pub reconciled_at_ms: i64,
    /// Safe diagnostic note (ids/hashes only).
    #[serde(default)]
    pub note: String,
}

/// Edges from this receipt back to sources and earlier receipts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Provenance {
    /// Inputs the draft declared, after resolution.
    pub depends_on: Vec<SourceId>,
    /// Canonical SHA-256 hashes of parent receipts referenced by this receipt.
    #[serde(default)]
    pub parent_receipt_hashes: Vec<String>,
}

/// The verification envelope.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Receipt {
    /// Protocol version (`"keel/1"`).
    #[serde(default = "default_protocol_version")]
    pub protocol_version: String,
    /// Receipt id.
    pub verification_id: VerificationId,
    /// Draft that was judged.
    pub draft_id: DraftId,
    /// Approved policy identifier.
    #[serde(default)]
    pub policy_id: String,
    /// Canonical SHA-256 hash of the unsigned approved policy.
    #[serde(default)]
    pub policy_hash: String,
    /// Canonical SHA-256 hash of the submitted draft.
    #[serde(default)]
    pub draft_hash: String,
    /// Normalizer version used during verification.
    #[serde(default)]
    pub normalizer_version: String,
    /// Receipt issuance timestamp in Unix milliseconds.
    #[serde(default)]
    pub issued_at_ms: i64,
    /// Optional receipt expiration timestamp in Unix milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<i64>,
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
