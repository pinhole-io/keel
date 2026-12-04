//! Per-claim verdicts and the checks that produced them.

use serde::{Deserialize, Serialize};

use crate::{ClaimId, ClaimKind, PolicyRef, SourceId};

/// Trust assigned to a source. Preconditions use the minimum original tier.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustTier {
    /// Agent-added or tool-inherited low trust.
    #[default]
    Provisional,
    /// An earlier engine receipt.
    Verified,
    /// A human-registered system of record.
    Authoritative,
}

impl TrustTier {
    /// The weaker of two tiers.
    pub fn min(self, other: Self) -> Self {
        if self <= other { self } else { other }
    }
}

/// Outcome of one claim.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// The claim traces to registered evidence.
    Grounded,
    /// Declared inputs disagree, or they disagree with the claim.
    Contradicted,
    /// No sufficient evidence.
    Ungrounded,
    /// An input is missing, invalid, stale, or empty.
    SourceInvalid,
    /// A person must decide.
    NeedsReview,
}

/// Byte span into normalized source text or draft text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Span {
    /// Inclusive start byte.
    pub start: usize,
    /// Exclusive end byte.
    pub end: usize,
}

/// One piece of evidence behind a claim.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Evidence {
    /// Source that holds the span.
    pub source_id: SourceId,
    /// Content hash of that source.
    pub source_hash: String,
    /// Tier stored on the source.
    pub trust_tier: TrustTier,
    /// Weakest original tier after walking receipts.
    pub floor_tier: TrustTier,
    /// Span in the normalized text.
    pub span: Span,
    /// Exact quote. This is the span, not the whole source.
    pub quote: String,
}

/// A competing value when sources disagree.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Alternative {
    /// Source that holds this value.
    pub source_id: SourceId,
    /// Display value.
    pub value: String,
    /// Share of the three preference votes, from 0 to 1.
    pub preference: f64,
    /// Which deterministic questions this value won.
    pub reasons: Vec<String>,
}

/// One recorded check, including a decider transcript when a model ran.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CheckRecord {
    /// Check name, such as `exact_match` or `token_label`.
    #[serde(rename = "type")]
    pub check_type: String,
    /// Pass, fail, supported, contradicted, or insufficient.
    pub result: String,
    /// Model confidence when a decider ran.
    #[serde(default)]
    pub confidence: Option<f64>,
    /// Pinned model id when a decider ran.
    #[serde(default)]
    pub model: Option<String>,
    /// Hash of the fixed template and the data block.
    #[serde(default)]
    pub prompt_hash: Option<String>,
    /// Option ids in the order sent to the decider.
    #[serde(default)]
    pub option_order: Vec<String>,
    /// Option the decider returned.
    #[serde(default)]
    pub choice: Option<String>,
}

/// Verdict for one claim.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ClaimVerdict {
    /// Claim id from the draft.
    pub claim_id: ClaimId,
    /// Lane that ran.
    pub kind: ClaimKind,
    /// Claim text.
    pub text: String,
    /// Outcome.
    pub verdict: Verdict,
    /// Supporting spans.
    pub evidence: Vec<Evidence>,
    /// Checks in run order.
    pub checks: Vec<CheckRecord>,
    /// Formula text for a computed claim.
    pub expression: Option<String>,
    /// Premise claim ids.
    pub premises: Vec<ClaimId>,
    /// Edges for cascade. Premise claims and source ids.
    pub depends_on: Vec<String>,
    /// Competing values.
    pub alternatives: Vec<Alternative>,
    /// Session retry count for this normalized claim text.
    pub attempts: u32,
    /// Policy clauses cited by the claim.
    pub policy_refs: Vec<PolicyRef>,
}

/// Why a draft or claim failed. Agents can branch on the code.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReasonCode {
    /// The draft exceeded a bound.
    Bounds,
    /// The intent is not in the approved policy.
    UnknownIntent,
    /// A sentence has no covering claim.
    CoverageGap,
    /// A raw quantity digit appears outside a token.
    RawQuantity,
    /// A token id is not in the registry.
    UnknownToken,
    /// A numeral parse has more than one exact reading.
    AmbiguousNumber,
    /// The claim has no sufficient support.
    Ungrounded,
    /// Sources or the claim disagree.
    Contradicted,
    /// An input cannot be used.
    SourceInvalid,
    /// Confidence is below the locked threshold.
    BelowThreshold,
    /// A formula literal is not bound by the clause.
    PolicyLiteral,
    /// The formula does not match the clause.
    WrongFormula,
    /// Rounding does not match the field rule.
    Rounding,
    /// A precondition rests only on provisional sources.
    ProvisionalOnly,
    /// An action uses a quarantined source.
    QuarantinedAction,
    /// Another draft holds the lock.
    LockHeld,
    /// The same idempotency key is in flight.
    IdempotentInFlight,
    /// A circuit breaker paused this part.
    Paused,
    /// Retry limit N is exhausted.
    AttemptLimit,
    /// A volatile field changed before execution.
    VolatileChanged,
    /// The method is not available on this build.
    Unsupported,
    /// The draft id was reused with a different body.
    DraftConflict,
    /// Policy rejected the clause as vague.
    VagueClause,
    /// The quoted text failed a structural check.
    InvalidDraft,
    /// Action execution requires a signed human approval attestation.
    ApprovalRequired,
    /// Submitted approval attestation failed signature, role, or binding verification.
    ApprovalInvalid,
    /// Submitted approval attestation or challenge has expired.
    ApprovalExpired,
    /// Draft supplied or omitted a host-pinned or token-required action parameter.
    PinnedParamViolation,
    /// Prior execution ended in an unknown or partial state and must be reconciled before retry.
    ExecutionUnknown,
}

/// One repair note. `detail` carries ids and hashes, not source bodies.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Feedback {
    /// Claim that failed, when the failure is per claim.
    pub claim_id: Option<ClaimId>,
    /// Stable reason.
    pub reason_code: ReasonCode,
    /// Short safe explanation.
    pub detail: String,
    /// Sources that would be required and were missing or unusable.
    pub missing: Vec<SourceId>,
}
