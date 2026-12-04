//! Structured draft an agent submits.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::{
    AgentId, ClaimId, DraftId, FieldId, IntentId, PolicyRef, SessionId, SourceId, TokenId,
};

/// What kind of claim this is. The kind selects the lane.
#[non_exhaustive]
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

/// Typed action parameter value authored inside an agent draft.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
pub enum ActionParam {
    /// Reference to a sourced (`n:…`) or computed (`x:…`) quantity token.
    Token(TokenId),
    /// Non-quantity string literal.
    Literal(String),
}

impl ActionParam {
    /// Borrow the underlying token id or literal string.
    pub fn as_str(&self) -> &str {
        match self {
            Self::Token(token) => token.as_str(),
            Self::Literal(value) => value.as_str(),
        }
    }

    /// Borrow the token id when this parameter is a [`ActionParam::Token`].
    pub fn as_token(&self) -> Option<&TokenId> {
        match self {
            Self::Token(token) => Some(token),
            Self::Literal(_) => None,
        }
    }
}

/// Host-supplied action parameters pinned outside the model's draft.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinnedContext {
    /// Per-action pinned parameter values keyed by `idempotency_key`.
    #[serde(default)]
    pub by_action: BTreeMap<String, BTreeMap<String, String>>,
    /// Shared pinned parameter values applied to every action in the submission.
    #[serde(default)]
    pub shared: BTreeMap<String, String>,
}

impl PinnedContext {
    /// Collect all host-pinned parameters applicable to `idempotency_key`.
    pub fn params_for(&self, idempotency_key: &str) -> BTreeMap<String, String> {
        let mut merged = self.shared.clone();
        if let Some(specific) = self.by_action.get(idempotency_key) {
            for (key, value) in specific {
                merged.insert(key.clone(), value.clone());
            }
        }
        merged
    }
}

/// An action requested inside a draft.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionRequest {
    /// Action type. Policy keys gates by this name.
    #[serde(rename = "type")]
    pub type_name: String,
    /// Typed parameter values. Quantities must use [`ActionParam::Token`].
    pub params: BTreeMap<String, ActionParam>,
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
