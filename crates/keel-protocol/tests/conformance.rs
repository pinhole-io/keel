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

#[test]
fn v1_schemas_match_checked_in_files() {
    let dir = schemas_dir();
    let expected = v1_schemas();
    let entries = must(fs::read_dir(&dir));
    let mut on_disk = BTreeMap::new();
    for entry in entries {
        let entry = must(entry);
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("json") {
            continue;
        }
        let stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or_default()
            .to_string();
        let raw = must(fs::read_to_string(&path));
        on_disk.insert(stem, raw);
    }

    assert_eq!(
        on_disk.len(),
        expected.len(),
        "schemas/v1 file count differs from v1_schemas()"
    );
    for (stem, schema) in &expected {
        let raw = on_disk
            .get(*stem)
            .unwrap_or_else(|| panic!("missing schema file schemas/v1/{stem}.json"));
        let parsed: Value = must(serde_json::from_str(raw));
        assert_eq!(&parsed, schema, "schema mismatch in schemas/v1/{stem}.json");
        let expected_pretty = format!("{}\n", must(serde_json::to_string_pretty(schema)));
        assert_eq!(
            raw, &expected_pretty,
            "formatting drift in schemas/v1/{stem}.json"
        );
    }
}

#[test]
fn canonical_jcs_golden_vectors() {
    // 1. Key sorting + whitespace removal.
    let val = json!({
        "z": [true, false, null, "ok"],
        "a": { "d": 4, "b": "hi\n\t\"\\" }
    });
    assert_eq!(
        must(canonical_json_value(&val)),
        br#"{"a":{"b":"hi\n\t\"\\","d":4},"z":[true,false,null,"ok"]}"#
    );

    // 2. UTF-16 code unit ordering: U+10000 (surrogate 0xD800) precedes U+E000.
    let mut obj = serde_json::Map::new();
    obj.insert("\u{e000}".to_string(), json!(1));
    obj.insert("\u{10000}".to_string(), json!(2));
    assert_eq!(
        must(canonical_json_value(&Value::Object(obj))),
        "{\"\u{10000}\":2,\"\u{e000}\":1}".as_bytes()
    );

    // 3. ES6 / ECMA-262 number formatting.
    assert_eq!(must(canonical_json_value(&json!(-0.0))), b"0");
    assert_eq!(
        must(canonical_json_value(&json!(1e20))),
        b"100000000000000000000"
    );
    assert_eq!(must(canonical_json_value(&json!(1e21))), b"1e+21");
    assert_eq!(must(canonical_json_value(&json!(1e-7))), b"1e-7");
    assert_eq!(must(canonical_json_value(&json!(0.000001))), b"0.000001");
    assert_eq!(must(canonical_json_value(&json!(1.5))), b"1.5");

    // 4. Non-JSON-serializable values fail closed with ProtocolError::Canonical.
    let mut bad_map = BTreeMap::new();
    bad_map.insert([1u8, 2u8], 1u8);
    assert!(matches!(
        canonical_json_bytes(&bad_map),
        Err(ProtocolError::Canonical(_))
    ));
}

#[test]
fn wire_types_preserve_v1_shapes_and_pinning_semantics() {
    assert_eq!(PROTOCOL_VERSION, "keel/1");

    let token_json = must(serde_json::to_value(ActionParam::Token(must(
        TokenId::new("n:1"),
    ))));
    assert_eq!(token_json, json!({ "type": "token", "value": "n:1" }));

    let literal_json = must(serde_json::to_value(ActionParam::Literal(
        "usd".to_string(),
    )));
    assert_eq!(literal_json, json!({ "type": "literal", "value": "usd" }));

    assert_eq!(
        must(serde_json::to_value(ExecutionState::Unknown)),
        json!("unknown")
    );
    assert_eq!(
        must(serde_json::to_value(ExecutionState::Partial)),
        json!("partial")
    );
    assert_eq!(
        must(serde_json::to_value(ActionAuthorization::RequiresApproval)),
        json!("requires_approval")
    );

    // PinnedContext::params_for merges shared and action-specific values with per-action override.
    let mut by_action = BTreeMap::new();
    by_action.insert(
        "idem_1".to_string(),
        BTreeMap::from([("order_id".to_string(), "ord_specific".to_string())]),
    );
    let pinned = PinnedContext {
        by_action,
        shared: BTreeMap::from([
            ("order_id".to_string(), "ord_shared".to_string()),
            ("customer_id".to_string(), "cust_1".to_string()),
        ]),
    };
    let merged = pinned.params_for("idem_1");
    assert_eq!(
        merged.get("order_id").map(String::as_str),
        Some("ord_specific")
    );
    assert_eq!(
        merged.get("customer_id").map(String::as_str),
        Some("cust_1")
    );

    // Draft with a pinned key present is detectable at the wire boundary before engine execution.
    let injected: Draft = must(serde_json::from_value(json!({
        "draft_id": "d_1",
        "agent_id": "a_1",
        "session_id": "s_1",
        "intent": "refund",
        "text": "Refunding {{n:1}}.",
        "claims": [{
            "claim_id": "c_1",
            "kind": "number",
            "text": "Refunding {{n:1}}."
        }],
        "actions": [{
            "type": "refund",
            "params": {
                "amount": { "type": "token", "value": "n:1" },
                "order_id": { "type": "literal", "value": "evil_override" }
            },
            "idempotency_key": "idem_1"
        }],
        "inputs": ["src_1"]
    })));
    assert!(injected.actions[0].params.contains_key("order_id"));
    assert_eq!(injected.draft_id, must(DraftId::new("d_1")));
    assert_eq!(injected.agent_id, must(AgentId::new("a_1")));
    assert_eq!(injected.session_id, must(SessionId::new("s_1")));
    assert_eq!(injected.intent, must(IntentId::new("refund")));
    assert_eq!(injected.claims[0].claim_id, must(ClaimId::new("c_1")));
    assert_eq!(injected.claims[0].kind, ClaimKind::Number);
    assert_eq!(injected.inputs[0], must(SourceId::new("src_1")));
    let _req = ActionRequest {
        type_name: "refund".to_string(),
        params: BTreeMap::new(),
        idempotency_key: "idem_2".to_string(),
        preconditions: Vec::new(),
    };
    let _claim = Claim {
        claim_id: must(ClaimId::new("c_2")),
        kind: ClaimKind::Fact,
        text: "ok".to_string(),
        premises: Vec::new(),
        policy_ref: None,
    };
    let _verdict = ClaimVerdict {
        claim_id: must(ClaimId::new("c_2")),
        kind: ClaimKind::Fact,
        text: "ok".to_string(),
        verdict: Verdict::Grounded,
        evidence: vec![Evidence {
            source_id: must(SourceId::new("src_1")),
            source_hash: "a".repeat(64),
            trust_tier: TrustTier::Authoritative,
            floor_tier: TrustTier::Authoritative,
            span: Span { start: 0, end: 2 },
            quote: "ok".to_string(),
        }],
        checks: Vec::new(),
        expression: None,
        premises: Vec::new(),
        depends_on: Vec::new(),
        alternatives: Vec::new(),
        attempts: 0,
        policy_refs: Vec::new(),
    };
    let _dec = ActionDecision {
        type_name: "refund".to_string(),
        decision: ActionAuthorization::Authorized,
        execution: ExecutionState::NotRun,
        evidence_hashes: Vec::new(),
        idempotency_key: "idem_2".to_string(),
        approval: None,
        downstream_request_id: None,
        reconciled_at_ms: None,
    };
    let _prov = Provenance {
        depends_on: Vec::new(),
        parent_receipt_hashes: Vec::new(),
    };
    let _rec: Receipt = must(serde_json::from_value(json!({
        "verification_id": "v_1",
        "draft_id": "d_1",
        "status": "verified",
        "rendered_text": "ok",
        "render": null,
        "claims": [],
        "actions": [],
        "feedback": [],
        "provenance": { "depends_on": [] }
    })));
    assert_eq!(_rec.protocol_version, PROTOCOL_VERSION);
    assert_eq!(_rec.verification_id, must(VerificationId::new("v_1")));
    assert_eq!(_rec.status, Status::Verified);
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
