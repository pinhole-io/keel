//! Human approval challenge and signed attestation types.

use serde::{Deserialize, Serialize};

use crate::{EscalationId, VerificationId};

/// Challenge emitted on a receipt when an action requires human approval.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalChallenge {
    /// Deterministic escalation identifier for this action.
    pub escalation_id: EscalationId,
    /// SHA-256 hex of the canonical resolved action (including host-pinned params).
    pub action_hash: String,
    /// SHA-256 hex of the canonical draft.
    pub draft_hash: String,
    /// SHA-256 hex of the canonical approved policy.
    pub policy_hash: String,
    /// Roles permitted to approve or deny this challenge.
    pub required_roles: Vec<String>,
    /// Expiration timestamp in Unix milliseconds.
    pub expires_at_ms: i64,
}

/// Human decision on an approval challenge.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalDecision {
    /// Release the exact bound action for execution.
    Approve,
    /// Permanently reject the bound action.
    Deny,
}

/// Signed attestation emitted by an external approval system or human reviewer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalAttestation {
    /// Escalation id matching [`ApprovalChallenge::escalation_id`].
    pub escalation_id: EscalationId,
    /// Receipt id being approved.
    pub verification_id: VerificationId,
    /// Canonical draft hash bound to the challenge.
    pub draft_hash: String,
    /// Canonical resolved action hash bound to the challenge.
    pub action_hash: String,
    /// Canonical policy hash bound to the challenge.
    pub policy_hash: String,
    /// Identifier of the human or service principal that decided.
    pub approver_id: String,
    /// Role claimed by the approver (must match `ApprovalChallenge::required_roles`).
    pub approver_role: String,
    /// Approve or deny decision.
    pub decision: ApprovalDecision,
    /// Timestamp when the attestation was signed, in Unix milliseconds.
    pub issued_at_ms: i64,
    /// Expiration timestamp of this attestation, in Unix milliseconds.
    pub expires_at_ms: i64,
}
