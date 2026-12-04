//! Unified host hook wire types shared between `keel`, `keeld`, and external adapters.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    AgentId, Draft, Feedback, HandoffEnvelope, PinnedContext, Receipt, SessionId, SignedEnvelope,
    SourceId, VerificationId,
};

/// A tool result to register.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ToolResult {
    /// Tool name.
    pub tool: String,
    /// Whether the tool succeeded.
    pub ok: bool,
    /// Result body.
    pub body: Value,
    /// Session.
    pub session_id: SessionId,
    /// Agent.
    pub agent_id: AgentId,
}

/// A proposed tool call.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ProposedCall {
    /// Tool name.
    pub tool: String,
    /// Arguments.
    pub arguments: Value,
    /// Session.
    pub session_id: SessionId,
    /// Agent.
    pub agent_id: AgentId,
    /// Draft for a per-call gated tool.
    pub draft: Option<Draft>,
    /// Host-pinned action parameters supplied outside the model.
    #[serde(default)]
    pub pinned: PinnedContext,
}

/// Before-tool result.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CallDecision {
    /// Whether the tool may run.
    pub allowed: bool,
    /// Reason when blocked.
    pub reason: Option<Feedback>,
    /// Receipt when the call was verified on its own.
    pub receipt: Option<Receipt>,
}

/// A turn that wants to finish.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TurnClose {
    /// Session.
    pub session_id: SessionId,
    /// Agent.
    pub agent_id: AgentId,
    /// User-facing text.
    pub assistant_text: String,
    /// Tool sources registered for this conversation.
    #[serde(default)]
    pub inputs: Vec<SourceId>,
}

/// Finish decision.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FinishDecision {
    /// Whether the turn may commit.
    pub allowed: bool,
    /// First failure, when the reply is not verified.
    #[serde(default)]
    pub reason: Option<Feedback>,
    /// Verified plain text. Present only when `allowed` is true.
    #[serde(default)]
    pub rendered_text: Option<String>,
    /// One note per failed sentence.
    #[serde(default)]
    pub feedback: Vec<Feedback>,
    /// Receipt id when the reply is verified.
    #[serde(default)]
    pub verification_id: Option<VerificationId>,
}

/// A subagent handing work back.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ChildReturn {
    /// Session.
    pub session_id: SessionId,
    /// Parent.
    pub parent_agent_id: AgentId,
    /// Child.
    pub child_agent_id: AgentId,
    /// Verified receipt, when the child has one in the same store.
    pub receipt_id: Option<VerificationId>,
    /// Portable signed handoff envelope for cross-store verification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handoff: Option<SignedEnvelope<HandoffEnvelope>>,
    /// Provisional notes. They are not citable.
    pub notes: Option<String>,
}

/// Subagent return decision.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReturnDecision {
    /// Whether the parent may see the result.
    pub allowed: bool,
    /// Reason when blocked.
    pub reason: Option<Feedback>,
    /// Source id of registered notes.
    pub notes_source: Option<SourceId>,
    /// Citable receipt source when the child reply is verified.
    #[serde(default)]
    pub receipt_source: Option<SourceId>,
}

/// Evidence lookup hit.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceHit {
    /// Source.
    pub source_id: SourceId,
    /// Span start.
    pub start: usize,
    /// Span end.
    pub end: usize,
    /// Quote.
    pub quote: String,
    /// Overlap score.
    pub score: u32,
}

/// Query for evidence search.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceQuery {
    /// Topic text.
    pub text: String,
    /// Maximum hits.
    pub limit: usize,
}
