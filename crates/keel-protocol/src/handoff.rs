//! Portable cross-agent handoff envelopes and offline trust policy verification.

use serde::{Deserialize, Serialize};

use crate::{Receipt, TrustTier};

fn default_true() -> bool {
    true
}

/// Portable verification proof carried across agent or process boundaries.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct HandoffEnvelope {
    /// Protocol version (`"keel/1"`).
    pub protocol_version: String,
    /// Verified receipt produced by the upstream verifier.
    pub receipt: Receipt,
    /// SHA-256 hashes of supporting evidence spans referenced by the receipt.
    pub evidence_hashes: Vec<String>,
    /// Weakest trust tier across all underlying inputs (`floor_tier`).
    pub floor_tier: TrustTier,
    /// Parent receipt hashes in the upstream provenance chain.
    #[serde(default)]
    pub parent_digests: Vec<String>,
    /// Optional issuer key identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer_key_id: Option<String>,
}

/// Local consumer policy governing which handoff envelopes may be admitted.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustPolicy {
    /// Hex-encoded Ed25519 or `KHPK1` hybrid public keys trusted to sign handoffs.
    #[serde(default)]
    pub accepted_signers: Vec<String>,
    /// Optional allowlist of accepted policy hashes (empty permits any policy hash).
    #[serde(default)]
    pub accepted_policy_hashes: Vec<String>,
    /// Maximum receipt age in milliseconds relative to consumer clock.
    #[serde(default)]
    pub max_receipt_age_ms: Option<u64>,
    /// Minimum acceptable `floor_tier` for admission.
    pub min_floor_tier: TrustTier,
    /// Require `receipt.status == Status::Verified` (defaults to `true`).
    #[serde(default = "default_true")]
    pub require_verified: bool,
}

#[cfg(feature = "crypto")]
mod verify_impl {
    use super::{HandoffEnvelope, TrustPolicy};
    use crate::envelope::{EnvelopeVerifyingKey, HANDOFF_DOMAIN, SignedEnvelope, verify_envelope};
    use crate::{PROTOCOL_VERSION, ProtocolError, Status, TrustTier};

    /// Verify a signed handoff envelope offline against a consumer [`TrustPolicy`].
    pub fn verify_handoff(
        envelope: &SignedEnvelope<HandoffEnvelope>,
        trust: &TrustPolicy,
        now_ms: i64,
    ) -> Result<(), ProtocolError> {
        if !trust
            .accepted_signers
            .iter()
            .any(|accepted| accepted == &envelope.signer)
        {
            return Err(ProtocolError::UntrustedSigner);
        }
        let key = EnvelopeVerifyingKey::from_hex(&envelope.signer)?;
        verify_envelope(envelope, HANDOFF_DOMAIN, &key)?;

        let payload = &envelope.payload;
        if payload.protocol_version != PROTOCOL_VERSION
            || payload.receipt.protocol_version != PROTOCOL_VERSION
        {
            return Err(ProtocolError::UnsupportedVersion);
        }
        if trust.require_verified && payload.receipt.status != Status::Verified {
            return Err(ProtocolError::UnverifiedReceipt);
        }
        if payload.floor_tier < trust.min_floor_tier {
            return Err(ProtocolError::InsufficientTrustTier);
        }
        // Prevent floor_tier inflation above the weakest underlying evidence or Verified cap.
        let evidence_min = payload
            .receipt
            .claims
            .iter()
            .flat_map(|claim| claim.evidence.iter().map(|ev| ev.floor_tier))
            .reduce(TrustTier::min);
        let max_allowed_floor = match evidence_min {
            Some(tier) => tier.min(TrustTier::Verified),
            None => TrustTier::Verified,
        };
        if payload.floor_tier > max_allowed_floor {
            return Err(ProtocolError::InsufficientTrustTier);
        }

        if !trust.accepted_policy_hashes.is_empty()
            && !trust
                .accepted_policy_hashes
                .iter()
                .any(|hash| hash == &payload.receipt.policy_hash)
        {
            return Err(ProtocolError::PolicyMismatch);
        }

        // Ensure every parent receipt hash declared in provenance is preserved in parent_digests.
        for parent_hash in &payload.receipt.provenance.parent_receipt_hashes {
            if !payload
                .parent_digests
                .iter()
                .any(|digest| digest == parent_hash)
            {
                return Err(ProtocolError::ProvenanceMismatch);
            }
        }

        if payload.receipt.issued_at_ms > now_ms {
            return Err(ProtocolError::Expired);
        }
        if let Some(expires_at_ms) = payload.receipt.expires_at_ms
            && now_ms > expires_at_ms
        {
            return Err(ProtocolError::Expired);
        }
        if let Some(max_age) = trust.max_receipt_age_ms {
            let age = now_ms.saturating_sub(payload.receipt.issued_at_ms);
            if age > i64::try_from(max_age).unwrap_or(i64::MAX) {
                return Err(ProtocolError::Expired);
            }
        }
        Ok(())
    }
}

#[cfg(feature = "crypto")]
pub use verify_impl::verify_handoff;
