//! Structured draft an agent submits.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::{AgentId, ClaimId, DraftId, FieldId, IntentId, PolicyRef, SessionId, SourceId};

/// What kind of claim this is. The kind selects the lane.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClaimKind {
    /// A statement grounded in a source span.
    Fact,
    /// A sourced number token.
    Number,
    /// An identifier grounded by verbatim match.
    Identifier,
    /// A date grounded by verbatim match.
    Date,
    /// An ordinal grounded by verbatim match.
    Ordinal,
    /// A version or model name grounded by verbatim match.
    Version,
    /// A computed token.
    Computed,
    /// A conclusion that cites premises and a policy clause.
    Inference,
}

/// One claim. The text is a unique substring of the draft text.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Claim {
    /// Claim id, unique inside the draft.
    pub claim_id: ClaimId,
    /// Lane selector.
    pub kind: ClaimKind,
    /// Exact substring of `Draft::text`.
    pub text: String,
    /// Premise claims for an inference.
    #[serde(default)]
    pub premises: Vec<ClaimId>,
    /// Policy clause for an inference or a computed claim.
    #[serde(default)]
    pub policy_ref: Option<PolicyRef>,
}

/// A computed expression. The key in `Draft::expressions` is the `x:` token id.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Expression {
    /// Formula text. Calls, tokens, and literals only.
    pub formula: String,
    /// Clause that authorizes this formula.
    pub policy_ref: PolicyRef,
    /// Field rule that supplies rounding and units.
    pub field: FieldId,
}

/// An action requested inside a draft.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionRequest {
    /// Action type. Policy keys gates by this name.
    #[serde(rename = "type")]
    pub type_name: String,
    /// Parameter values. Quantities are tokens, not digits.
    pub params: BTreeMap<String, String>,
    /// Key that stops a second execution.
    pub idempotency_key: String,
    /// Claims that must be grounded before the action runs.
    #[serde(default)]
    pub preconditions: Vec<ClaimId>,
}

/// What an agent wants to say or do.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Draft {
    /// Caller-supplied id.
    pub draft_id: DraftId,
    /// Submitting agent.
    pub agent_id: AgentId,
    /// Session for retries and provenance.
    pub session_id: SessionId,
    /// Parent agent when the submitter is a subagent.
    #[serde(default)]
    pub parent_agent_id: Option<AgentId>,
    /// Required policy intent.
    pub intent: IntentId,
    /// User-facing text. Number tokens replace raw digits.
    pub text: String,
    /// Claims that cover every sentence.
    pub claims: Vec<Claim>,
    /// Computed tokens referenced from the text.
    #[serde(default)]
    pub expressions: BTreeMap<String, Expression>,
    /// Actions. A failed claim blocks every action.
    #[serde(default)]
    pub actions: Vec<ActionRequest>,
    /// Sources and earlier receipts this draft may cite.
    pub inputs: Vec<SourceId>,
    /// Quarantined sources the agent names on purpose.
    #[serde(default)]
    pub allow_quarantined: Vec<SourceId>,
}
