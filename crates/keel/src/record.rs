//! Stored records. SQLite and the memory store share these shapes.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use keel_protocol::{Draft, PinnedContext, Receipt, SignedEnvelope};

/// One extracted number kept on a source.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct StoredNumber {
    /// Registry token id `n:…`.
    pub token_id: String,
    /// Reduced numerator.
    pub numer: String,
    /// Reduced denominator.
    pub denom: String,
    /// Unit code.
    pub unit: String,
    /// Span start.
    pub start: usize,
    /// Span end.
    pub end: usize,
    /// Label from the field or path.
    pub label: String,
    /// Field id when the path matches the registry.
    pub field: Option<String>,
}

/// A registered source.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct StoredSource {
    /// Source id.
    pub source_id: String,
    /// Hash of the normalizer version and canonical text.
    pub source_hash: String,
    /// Normalizer version.
    pub normalizer_version: String,
    /// `authoritative`, `verified`, or `provisional`.
    pub trust_tier: String,
    /// Weakest original tier.
    pub floor_tier: String,
    /// Notes and other non-evidence use false.
    pub citable: bool,
    /// Health quarantine.
    pub quarantined: bool,
    /// A human marked the source invalid.
    pub invalid: bool,
    /// Consecutive failures.
    pub failure_count: u32,
    /// Canonical text.
    pub text: String,
    /// Hash of the raw payload.
    pub raw_hash: String,
    /// Adapter name.
    pub adapter_id: String,
    /// Adapter version.
    pub adapter_version: String,
    /// Retrieval time in milliseconds, when known.
    pub retrieved_at_ms: Option<i64>,
    /// Locale declared by the adapter.
    pub locale: Option<String>,
    /// Extracted numbers.
    pub numbers: Vec<StoredNumber>,
    /// Origin source ids when this source is a receipt.
    pub origins: Vec<String>,
}

/// Resolved action parameters and canonical hash captured when a draft is judged.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedActionSnapshot {
    /// Action type name.
    pub type_name: String,
    /// Merged draft and host-pinned parameter map passed to the executor.
    pub params: BTreeMap<String, String>,
    /// Canonical SHA-256 hash of the action bound to any approval challenge.
    pub action_hash: String,
    /// Idempotency key for this action.
    pub idempotency_key: String,
}

/// A stored draft, receipt, and decider transcript.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct StoredCase {
    /// Receipt id.
    pub verification_id: String,
    /// Draft id.
    pub draft_id: String,
    /// Hash of the canonical draft.
    pub body_hash: String,
    /// Session id.
    pub session_id: String,
    /// Agent id.
    pub agent_id: String,
    /// Receipt status name.
    pub status: String,
    /// Rendered text, when verified.
    pub rendered_text: Option<String>,
    /// The draft.
    pub draft: Draft,
    /// The receipt.
    pub receipt: Receipt,
    /// Signed receipt envelope when a receipt signing key is configured.
    #[serde(default)]
    pub signed_receipt: Option<SignedEnvelope<Receipt>>,
    /// Host-pinned parameters supplied alongside the draft.
    #[serde(default)]
    pub pinned: PinnedContext,
    /// Resolved action snapshots keyed by `idempotency_key`.
    #[serde(default)]
    pub resolved_actions: BTreeMap<String, ResolvedActionSnapshot>,
    /// Policy id used.
    pub policy_id: String,
    /// Marked for reevaluation.
    pub stale: bool,
    /// Decider transcripts keyed by template and data hash.
    pub transcripts: Vec<crate::decide::ChoiceAnswer>,
    /// Transcript keys parallel to `transcripts`.
    pub transcript_keys: Vec<String>,
}

/// One hash-chained ledger row.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredLedger {
    /// Monotonic sequence.
    pub seq: i64,
    /// Previous row hash, or the genesis hash.
    pub prev_hash: String,
    /// This row's hash.
    pub hash: String,
    /// Event kind.
    pub kind: String,
    /// Canonical event bytes.
    pub body: String,
}

/// Idempotency row.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdemRecord {
    /// Key.
    pub key: String,
    /// `started`, `executed`, `failed`, `unknown`, or `partial`.
    pub state: String,
    /// Receipt id when one exists.
    pub verification_id: String,
    /// Safe result note.
    pub note: String,
    /// Downstream provider request id when reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub downstream_request_id: Option<String>,
    /// Reconciliation timestamp in Unix milliseconds when reconciled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reconciled_at_ms: Option<i64>,
}
