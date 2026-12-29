use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use keel_protocol::schema::v1_schemas;
use keel_protocol::{
    ActionAuthorization, ActionDecision, ActionParam, ActionRequest, AgentId, Claim, ClaimId,
    ClaimKind, ClaimVerdict, Draft, DraftId, Evidence, ExecutionState, IntentId, PROTOCOL_VERSION,
    PinnedContext, ProtocolError, Provenance, Receipt, SessionId, SourceId, Span, Status, TokenId,
    TrustTier, Verdict, VerificationId, canonical_json_bytes, canonical_json_value,
};
use serde_json::{Value, json};

#[cfg(feature = "crypto")]
use ed25519_dalek::SigningKey;
#[cfg(feature = "crypto")]
use keel_protocol::{
    APPROVAL_DOMAIN, ApprovalAttestation, ApprovalDecision, EnvelopeSigningKey,
    EnvelopeVerifyingKey, EscalationId, HANDOFF_DOMAIN, HandoffEnvelope, HybridSigningKey,
    RECEIPT_DOMAIN, SignatureAlgorithm, SignedEnvelope, TrustPolicy, canonical_sha256_hex,
    verify_envelope, verify_handoff,
};

mod semantic_tests;

fn must<T>(res: Result<T, impl std::fmt::Debug>) -> T {
    match res {
        Ok(val) => val,
        Err(err) => panic!("{err:?}"),
    }
}

fn schemas_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("schemas")
        .join("v1")
}

#[cfg(feature = "crypto")]
mod crypto_vectors {
    use super::*;

    fn sample_receipt(
        parent_hashes: Vec<String>,
        status: Status,
        floor_tier: TrustTier,
    ) -> Receipt {
        Receipt {
            protocol_version: PROTOCOL_VERSION.to_string(),
            verification_id: must(VerificationId::new("v_golden_1")),
            draft_id: must(DraftId::new("d_golden_1")),
            policy_id: "refund-v1".to_string(),
            policy_hash: "1".repeat(64),
            draft_hash: "2".repeat(64),
            normalizer_version: "norm/1".to_string(),
            issued_at_ms: 1_700_000_000_000,
            expires_at_ms: Some(1_700_000_060_000),
            status,
            rendered_text: Some("Refund $50.00 approved.".to_string()),
            render: None,
            claims: vec![ClaimVerdict {
                claim_id: must(ClaimId::new("c_1")),
                kind: ClaimKind::Number,
                text: "Refund {{n:1}} approved.".to_string(),
                verdict: Verdict::Grounded,
                evidence: vec![Evidence {
                    source_id: must(SourceId::new("src_1")),
                    source_hash: "3".repeat(64),
                    trust_tier: TrustTier::Authoritative,
                    floor_tier,
                    span: Span { start: 0, end: 13 },
                    quote: "total: 50.00".to_string(),
                }],
                checks: Vec::new(),
                expression: None,
                premises: Vec::new(),
                depends_on: vec!["src_1".to_string()],
                alternatives: Vec::new(),
                attempts: 0,
                policy_refs: Vec::new(),
            }],
            actions: vec![ActionDecision {
                type_name: "refund".to_string(),
                decision: ActionAuthorization::Authorized,
                execution: ExecutionState::Executed,
                evidence_hashes: vec!["3".repeat(64)],
                idempotency_key: "idem_golden_1".to_string(),
                approval: None,
                downstream_request_id: Some("psp_99".to_string()),
                reconciled_at_ms: Some(1_700_000_000_000),
            }],
            feedback: Vec::new(),
            provenance: Provenance {
                depends_on: vec![must(SourceId::new("src_1"))],
                parent_receipt_hashes: parent_hashes,
            },
        }
    }

    fn sample_approval() -> ApprovalAttestation {
        ApprovalAttestation {
            escalation_id: must(EscalationId::new("esc_golden_1")),
            verification_id: must(VerificationId::new("v_golden_1")),
            draft_hash: "2".repeat(64),
            action_hash: "4".repeat(64),
            policy_hash: "1".repeat(64),
            approver_id: "alice".to_string(),
            approver_role: "finance_director".to_string(),
            decision: ApprovalDecision::Approve,
            issued_at_ms: 1_700_000_001_000,
            expires_at_ms: 1_700_000_060_000,
        }
    }

    fn sample_handoff(receipt: Receipt, floor_tier: TrustTier) -> HandoffEnvelope {
        let parent_digests = receipt.provenance.parent_receipt_hashes.clone();
        HandoffEnvelope {
            protocol_version: PROTOCOL_VERSION.to_string(),
            receipt,
            evidence_hashes: vec!["3".repeat(64)],
            floor_tier,
            parent_digests,
            issuer_key_id: Some("issuer-ed25519-1".to_string()),
        }
    }

    #[test]
    fn canonical_sha256_golden_digest() {
        let val = json!({"b": 1, "a": [true, null, "ok"]});
        assert_eq!(
            must(canonical_json_value(&val)),
            br#"{"a":[true,null,"ok"],"b":1}"#
        );
        let digest = must(canonical_sha256_hex(&val));
        assert_eq!(
            digest,
            "78542c1ebb6e85a5dfc5f6867ef6bfb04c36e63dcb17643129468ba15a18d47d"
        );
    }

    #[test]
    fn golden_ed25519_signed_envelopes_verify_offline() {
        let receipt_key = SigningKey::from_bytes(&[1u8; 32]);
        let receipt_vk = EnvelopeVerifyingKey::Ed25519(receipt_key.verifying_key());
        let parent_hash = "9".repeat(64);
        let receipt = sample_receipt(
            vec![parent_hash.clone()],
            Status::Verified,
            TrustTier::Authoritative,
        );
        let signed_receipt = must(SignedEnvelope::sign(
            RECEIPT_DOMAIN,
            receipt.clone(),
            &EnvelopeSigningKey::Ed25519(receipt_key.clone()),
            Some("receipt-ed25519-1".to_string()),
        ));
        assert_eq!(signed_receipt.algorithm, SignatureAlgorithm::Ed25519);
        assert_eq!(
            signed_receipt.signer,
            "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c"
        );
        assert_eq!(
            signed_receipt.payload_hash,
            must(canonical_sha256_hex(&receipt))
        );
        must(verify_envelope(
            &signed_receipt,
            RECEIPT_DOMAIN,
            &receipt_vk,
        ));

        // Canonical JSON roundtrip preserves identical verification.
        let canonical = must(canonical_json_bytes(&signed_receipt));
        let parsed: SignedEnvelope<Receipt> = must(serde_json::from_slice(&canonical));
        must(verify_envelope(&parsed, RECEIPT_DOMAIN, &receipt_vk));

        // ApprovalAttestation golden Ed25519 vector.
        let approver_key = SigningKey::from_bytes(&[2u8; 32]);
        let approver_vk = EnvelopeVerifyingKey::Ed25519(approver_key.verifying_key());
        let signed_approval = must(SignedEnvelope::sign(
            APPROVAL_DOMAIN,
            sample_approval(),
            &EnvelopeSigningKey::Ed25519(approver_key),
            Some("approver-1".to_string()),
        ));
        must(verify_envelope(
            &signed_approval,
            APPROVAL_DOMAIN,
            &approver_vk,
        ));

        // HandoffEnvelope golden Ed25519 vector.
        let handoff = sample_handoff(receipt, TrustTier::Verified);
        let signed_handoff = must(SignedEnvelope::sign(
            HANDOFF_DOMAIN,
            handoff,
            &EnvelopeSigningKey::Ed25519(receipt_key),
            Some("issuer-ed25519-1".to_string()),
        ));
        let trust = TrustPolicy {
            accepted_signers: vec![signed_handoff.signer.clone()],
            accepted_policy_hashes: vec!["1".repeat(64)],
            max_receipt_age_ms: Some(30_000),
            min_floor_tier: TrustTier::Verified,
            require_verified: true,
        };
        must(verify_handoff(&signed_handoff, &trust, 1_700_000_010_000));
    }

    #[test]
    fn hybrid_ed25519_ml_dsa_65_envelopes_verify_offline() {
        let hybrid_sk = must(HybridSigningKey::generate());
        let hybrid_vk = EnvelopeVerifyingKey::Hybrid(Box::new(must(hybrid_sk.verifying_key())));
        let signer = EnvelopeSigningKey::Hybrid(hybrid_sk);

        assert!(hybrid_vk.to_hex().starts_with("4b48504b31")); // "KHPK1" in hex

        let receipt = sample_receipt(
            vec!["a".repeat(64)],
            Status::Verified,
            TrustTier::Authoritative,
        );
        let signed_receipt = must(SignedEnvelope::sign(
            RECEIPT_DOMAIN,
            receipt.clone(),
            &signer,
            Some("hybrid-1".to_string()),
        ));
        assert_eq!(signed_receipt.algorithm, SignatureAlgorithm::Ed25519MlDsa65);
        assert!(signed_receipt.signature.starts_with("4b48534731")); // "KHSG1" in hex
        must(verify_envelope(&signed_receipt, RECEIPT_DOMAIN, &hybrid_vk));

        let signed_approval = must(SignedEnvelope::sign(
            APPROVAL_DOMAIN,
            sample_approval(),
            &signer,
            Some("hybrid-1".to_string()),
        ));
        must(verify_envelope(
            &signed_approval,
            APPROVAL_DOMAIN,
            &hybrid_vk,
        ));

        let signed_handoff = must(SignedEnvelope::sign(
            HANDOFF_DOMAIN,
            sample_handoff(receipt, TrustTier::Verified),
            &signer,
            Some("hybrid-1".to_string()),
        ));
        let trust = TrustPolicy {
            accepted_signers: vec![signed_handoff.signer.clone()],
            accepted_policy_hashes: vec!["1".repeat(64)],
            max_receipt_age_ms: Some(60_000),
            min_floor_tier: TrustTier::Verified,
            require_verified: true,
        };
        must(verify_handoff(&signed_handoff, &trust, 1_700_000_005_000));

        // Algorithm downgrade or signature tampering fails closed.
        let mut downgraded = signed_receipt.clone();
        downgraded.algorithm = SignatureAlgorithm::Ed25519;
        assert_eq!(
            verify_envelope(&downgraded, RECEIPT_DOMAIN, &hybrid_vk),
            Err(ProtocolError::Signature)
        );

        let mut sig_bytes = must(hex::decode(&signed_receipt.signature));
        let last = sig_bytes.len() - 1;
        sig_bytes[last] ^= 0x01;
        let mut tampered_sig = signed_receipt;
        tampered_sig.signature = hex::encode(sig_bytes);
        assert_eq!(
            verify_envelope(&tampered_sig, RECEIPT_DOMAIN, &hybrid_vk),
            Err(ProtocolError::Signature)
        );
    }

    #[test]
    fn negative_conformance_vectors_fail_closed() {
        let key = SigningKey::from_bytes(&[9u8; 32]);
        let vk = EnvelopeVerifyingKey::Ed25519(key.verifying_key());
        let parent_hash = "b".repeat(64);
        let receipt = sample_receipt(
            vec![parent_hash],
            Status::Verified,
            TrustTier::Authoritative,
        );
        let signed_receipt = must(SignedEnvelope::sign(
            RECEIPT_DOMAIN,
            receipt.clone(),
            &EnvelopeSigningKey::Ed25519(key.clone()),
            None,
        ));

        // 1. Single-byte tamper in payload.
        let mut tampered_payload = signed_receipt.clone();
        tampered_payload.payload.issued_at_ms += 1;
        assert_eq!(
            verify_envelope(&tampered_payload, RECEIPT_DOMAIN, &vk),
            Err(ProtocolError::Signature)
        );

        // 2. Single-byte tamper in signature.
        let mut tampered_sig = signed_receipt.clone();
        let mut bytes = must(hex::decode(&tampered_sig.signature));
        bytes[0] ^= 0x80;
        tampered_sig.signature = hex::encode(bytes);
        assert_eq!(
            verify_envelope(&tampered_sig, RECEIPT_DOMAIN, &vk),
            Err(ProtocolError::Signature)
        );

        // 3. Domain mismatch.
        assert_eq!(
            verify_envelope(&signed_receipt, APPROVAL_DOMAIN, &vk),
            Err(ProtocolError::DomainMismatch)
        );

        // 4. Unknown protocol version on SignedEnvelope.
        let mut bad_ver = signed_receipt.clone();
        bad_ver.protocol_version = "keel/2".to_string();
        assert_eq!(
            verify_envelope(&bad_ver, RECEIPT_DOMAIN, &vk),
            Err(ProtocolError::UnsupportedVersion)
        );

        // 5. Handoff negative cases.
        let handoff = sample_handoff(receipt.clone(), TrustTier::Verified);
        let signed_handoff = must(SignedEnvelope::sign(
            HANDOFF_DOMAIN,
            handoff,
            &EnvelopeSigningKey::Ed25519(key.clone()),
            None,
        ));
        let trust = TrustPolicy {
            accepted_signers: vec![signed_handoff.signer.clone()],
            accepted_policy_hashes: vec!["1".repeat(64)],
            max_receipt_age_ms: Some(30_000),
            min_floor_tier: TrustTier::Verified,
            require_verified: true,
        };

        // 5a. Untrusted signer.
        let untrusted_policy = TrustPolicy {
            accepted_signers: vec!["0".repeat(64)],
            ..trust.clone()
        };
        assert_eq!(
            verify_handoff(&signed_handoff, &untrusted_policy, 1_700_000_010_000),
            Err(ProtocolError::UntrustedSigner)
        );

        // 5b. Expired receipt / max age exceeded / future issued_at_ms.
        assert_eq!(
            verify_handoff(&signed_handoff, &trust, 1_700_000_040_000),
            Err(ProtocolError::Expired)
        );
        assert_eq!(
            verify_handoff(&signed_handoff, &trust, 1_700_000_070_000),
            Err(ProtocolError::Expired)
        );
        assert_eq!(
            verify_handoff(&signed_handoff, &trust, 1_699_999_999_000),
            Err(ProtocolError::Expired)
        );

        // 5c. Mismatched policy_hash.
        let bad_policy_trust = TrustPolicy {
            accepted_policy_hashes: vec!["f".repeat(64)],
            ..trust.clone()
        };
        assert_eq!(
            verify_handoff(&signed_handoff, &bad_policy_trust, 1_700_000_010_000),
            Err(ProtocolError::PolicyMismatch)
        );

        // 5d. Stale / stripped parent_digests.
        let mut stripped_parent = sample_handoff(receipt.clone(), TrustTier::Verified);
        stripped_parent.parent_digests.clear();
        let signed_stripped = must(SignedEnvelope::sign(
            HANDOFF_DOMAIN,
            stripped_parent,
            &EnvelopeSigningKey::Ed25519(key.clone()),
            None,
        ));
        assert_eq!(
            verify_handoff(&signed_stripped, &trust, 1_700_000_010_000),
            Err(ProtocolError::ProvenanceMismatch)
        );

        // 5e. Floor-tier inflation (claiming Authoritative when max handoff ceiling is Verified).
        let inflated = sample_handoff(receipt.clone(), TrustTier::Authoritative);
        let signed_inflated = must(SignedEnvelope::sign(
            HANDOFF_DOMAIN,
            inflated,
            &EnvelopeSigningKey::Ed25519(key.clone()),
            None,
        ));
        assert_eq!(
            verify_handoff(&signed_inflated, &trust, 1_700_000_010_000),
            Err(ProtocolError::InsufficientTrustTier)
        );

        // 5f. Floor-tier below TrustPolicy::min_floor_tier.
        let prov_receipt = sample_receipt(Vec::new(), Status::Verified, TrustTier::Provisional);
        let signed_prov = must(SignedEnvelope::sign(
            HANDOFF_DOMAIN,
            sample_handoff(prov_receipt, TrustTier::Provisional),
            &EnvelopeSigningKey::Ed25519(key.clone()),
            None,
        ));
        assert_eq!(
            verify_handoff(&signed_prov, &trust, 1_700_000_010_000),
            Err(ProtocolError::InsufficientTrustTier)
        );

        // 5g. Unverified receipt rejected when require_verified is true.
        let review_receipt =
            sample_receipt(Vec::new(), Status::NeedsReview, TrustTier::Authoritative);
        let signed_review = must(SignedEnvelope::sign(
            HANDOFF_DOMAIN,
            sample_handoff(review_receipt, TrustTier::Verified),
            &EnvelopeSigningKey::Ed25519(key.clone()),
            None,
        ));
        assert_eq!(
            verify_handoff(&signed_review, &trust, 1_700_000_010_000),
            Err(ProtocolError::UnverifiedReceipt)
        );

        // 5h. Unknown protocol version inside HandoffEnvelope payload.
        let mut bad_inner_ver = sample_handoff(receipt, TrustTier::Verified);
        bad_inner_ver.protocol_version = "keel/2".to_string();
        let signed_bad_inner = must(SignedEnvelope::sign(
            HANDOFF_DOMAIN,
            bad_inner_ver,
            &EnvelopeSigningKey::Ed25519(key),
            None,
        ));
        assert_eq!(
            verify_handoff(&signed_bad_inner, &trust, 1_700_000_010_000),
            Err(ProtocolError::UnsupportedVersion)
        );
    }
}
