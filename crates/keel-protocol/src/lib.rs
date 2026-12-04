//! Wire types for Keel. The SDK and external pillar libraries share this crate.
//!
//! With default features disabled, this crate has no I/O and no cryptography.
//! Enable `crypto` for offline canonical hashing and envelope verification.

mod approval;
mod bounds;
pub mod canonical;
mod draft;
mod envelope;
mod handoff;
mod hooks;
mod id;
mod receipt;
mod render;
pub mod schema;
mod verdict;

/// Current wire protocol version string.
pub const PROTOCOL_VERSION: &str = "keel/1";

pub use approval::{ApprovalAttestation, ApprovalChallenge, ApprovalDecision};
pub use bounds::Bounds;
#[cfg(feature = "crypto")]
pub use canonical::canonical_sha256_hex;
pub use canonical::{canonical_json_bytes, canonical_json_value};
pub use draft::{ActionParam, ActionRequest, Claim, ClaimKind, Draft, Expression, PinnedContext};
pub use envelope::{
    APPROVAL_DOMAIN, HANDOFF_DOMAIN, RECEIPT_DOMAIN, SignatureAlgorithm, SignedEnvelope,
};
#[cfg(feature = "crypto")]
pub use envelope::{
    ED25519_PUBKEY_LEN, ED25519_SIG_LEN, EnvelopeSigningKey, EnvelopeVerifyingKey,
    HYBRID_PUBKEY_LEN, HYBRID_PUBKEY_MAGIC, HYBRID_SIG_LEN, HYBRID_SIG_MAGIC, HybridSigningKey,
    HybridVerifyingKey, MLDSA65_PUBKEY_LEN, MLDSA65_SIG_LEN, verify_envelope,
};
#[cfg(feature = "crypto")]
pub use handoff::verify_handoff;
pub use handoff::{HandoffEnvelope, TrustPolicy};
pub use hooks::{
    CallDecision, ChildReturn, EvidenceHit, EvidenceQuery, FinishDecision, ProposedCall,
    ReturnDecision, ToolResult, TurnClose,
};
pub use id::{
    AgentId, ClaimId, DraftId, EscalationId, FieldId, FunctionId, IntentId, InvariantId, PolicyRef,
    SessionId, SourceId, TokenId, VerificationId, token_marker,
};
pub use receipt::{
    ActionAuthorization, ActionDecision, ExecutionReport, ExecutionState, Provenance, Receipt,
    Status, StoredAction,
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

/// Offline protocol, canonicalization, or envelope verification error.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ProtocolError {
    /// JSON value could not be canonicalized under RFC 8785.
    #[error("canonical encoding failed: {0}")]
    Canonical(String),
    /// Envelope signature, public key, or payload hash did not verify.
    #[error("envelope signature is invalid")]
    Signature,
    /// Protocol version does not match [`PROTOCOL_VERSION`].
    #[error("unsupported protocol version")]
    UnsupportedVersion,
    /// Envelope domain tag did not match the expected artifact type.
    #[error("envelope domain mismatch")]
    DomainMismatch,
    /// Signer key is not listed in the consumer trust policy.
    #[error("untrusted signer")]
    UntrustedSigner,
    /// Receipt status is not `Verified`.
    #[error("receipt is not verified")]
    UnverifiedReceipt,
    /// Receipt trust floor is weaker than required by the trust policy.
    #[error("insufficient trust tier")]
    InsufficientTrustTier,
    /// Receipt policy hash is not accepted by the trust policy.
    #[error("policy hash is not accepted")]
    PolicyMismatch,
    /// Provenance parent digests do not match the receipt provenance.
    #[error("provenance parent mismatch")]
    ProvenanceMismatch,
    /// Receipt or envelope has expired or is issued in the future.
    #[error("envelope has expired")]
    Expired,
}
