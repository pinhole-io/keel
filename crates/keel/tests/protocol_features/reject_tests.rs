use super::*;

#[tokio::test]
async fn tiered_approval_attestation_executes_and_rejects_bad_bindings() {
    let policy_key = SigningKey::from_bytes(&[2u8; 32]);
    let receipt_key = SigningKey::from_bytes(&[3u8; 32]);
    let approver_key = SigningKey::from_bytes(&[4u8; 32]);
    let clock = Arc::new(ManualClock {
        now_ms: AtomicU64::new(100_000),
    });
    let exec = Arc::new(RecordingExec::new(ExecMode::Ok));

    let keel = must(
        Keel::builder()
            .store(Arc::new(MemoryStore::default()))
            .decider(Arc::new(ScriptedDecider::permissive()))
            .policy(
                refund_policy(&policy_key, false),
                policy_key.verifying_key(),
            )
            .executor("refund", Arc::clone(&exec) as Arc<dyn Executor>)
            .clock(Arc::clone(&clock) as Arc<dyn keel::Clock>)
            .receipt_ed25519_key(receipt_key, None)
            .approval_ed25519_key(approver_key.verifying_key())
            .build(),
    );

    // 1. Over hard limit (1500 > 1000) -> Blocked / Rejected.
    let tok_hard = register_total(&keel, "src_hard", "1500.00").await;
    let r_hard = must(
        keel.submit_draft_with_context(
            refund_draft("d_hard", "src_hard", &tok_hard, "idem_hard"),
            default_pinned(),
        )
        .await,
    );
    assert_eq!(r_hard.status, Status::Rejected);
    assert_eq!(r_hard.feedback[0].reason_code, ReasonCode::Bounds);
    assert_eq!(exec.count(), 0);

    // 2. Over approval_limit (750 > 500) -> requires finance_director.
    let tok_esc = register_total(&keel, "src_esc", "750.00").await;
    let r_esc = must(
        keel.submit_draft_with_context(
            refund_draft("d_esc", "src_esc", &tok_esc, "idem_esc"),
            default_pinned(),
        )
        .await,
    );
    assert_eq!(r_esc.status, Status::NeedsReview);
    assert_eq!(
        r_esc.actions[0].decision,
        ActionAuthorization::RequiresApproval
    );
    let challenge = must_some(r_esc.actions[0].approval.clone(), "challenge");
    assert_eq!(challenge.required_roles, vec!["finance_director"]);
    assert_eq!(exec.count(), 0);

    // Wrong role (finance_manager instead of finance_director) fails closed.
    let bad_role_att = must(SignedEnvelope::sign(
        APPROVAL_DOMAIN,
        ApprovalAttestation {
            escalation_id: challenge.escalation_id.clone(),
            verification_id: r_esc.verification_id.clone(),
            draft_hash: challenge.draft_hash.clone(),
            action_hash: challenge.action_hash.clone(),
            policy_hash: challenge.policy_hash.clone(),
            approver_id: "alice".to_string(),
            approver_role: "finance_manager".to_string(),
            decision: ApprovalDecision::Approve,
            issued_at_ms: 100_000,
            expires_at_ms: 150_000,
        },
        &EnvelopeSigningKey::Ed25519(approver_key.clone()),
        None,
    ));
    assert!(matches!(
        keel.submit_approval(bad_role_att).await,
        Err(KeelError::Blocked {
            code: ReasonCode::ApprovalInvalid,
            ..
        })
    ));

    // Wrong action_hash fails closed.
    let bad_hash_att = must(SignedEnvelope::sign(
        APPROVAL_DOMAIN,
        ApprovalAttestation {
            escalation_id: challenge.escalation_id.clone(),
            verification_id: r_esc.verification_id.clone(),
            draft_hash: challenge.draft_hash.clone(),
            action_hash: "0".repeat(64),
            policy_hash: challenge.policy_hash.clone(),
            approver_id: "bob".to_string(),
            approver_role: "finance_director".to_string(),
            decision: ApprovalDecision::Approve,
            issued_at_ms: 100_000,
            expires_at_ms: 150_000,
        },
        &EnvelopeSigningKey::Ed25519(approver_key.clone()),
        None,
    ));
    assert!(matches!(
        keel.submit_approval(bad_hash_att).await,
        Err(KeelError::Blocked {
            code: ReasonCode::ApprovalInvalid,
            ..
        })
    ));

    // Valid attestation executes and promotes receipt to Verified.
    let valid_att = must(SignedEnvelope::sign(
        APPROVAL_DOMAIN,
        ApprovalAttestation {
            escalation_id: challenge.escalation_id.clone(),
            verification_id: r_esc.verification_id.clone(),
            draft_hash: challenge.draft_hash.clone(),
            action_hash: challenge.action_hash.clone(),
            policy_hash: challenge.policy_hash.clone(),
            approver_id: "director_bob".to_string(),
            approver_role: "finance_director".to_string(),
            decision: ApprovalDecision::Approve,
            issued_at_ms: 100_000,
            expires_at_ms: 150_000,
        },
        &EnvelopeSigningKey::Ed25519(approver_key.clone()),
        None,
    ));
    let approved_receipt = must(keel.submit_approval(valid_att).await);
    assert_eq!(approved_receipt.status, Status::Verified);
    assert_eq!(
        approved_receipt.actions[0].decision,
        ActionAuthorization::Authorized
    );
    assert_eq!(
        approved_receipt.actions[0].execution,
        ExecutionState::Executed
    );
    assert_eq!(
        approved_receipt.actions[0].downstream_request_id.as_deref(),
        Some("psp_tx_1")
    );
    assert_eq!(exec.count(), 1);

    // 3. Expired approval attestation fails with ApprovalExpired.
    let tok_exp = register_total(&keel, "src_exp", "250.00").await;
    let r_exp = must(
        keel.submit_draft_with_context(
            refund_draft("d_exp", "src_exp", &tok_exp, "idem_exp"),
            default_pinned(),
        )
        .await,
    );
    let ch_exp = must_some(r_exp.actions[0].approval.clone(), "challenge");
    clock.now_ms.store(200_000, Ordering::Relaxed);
    let late_att = must(SignedEnvelope::sign(
        APPROVAL_DOMAIN,
        ApprovalAttestation {
            escalation_id: ch_exp.escalation_id,
            verification_id: r_exp.verification_id,
            draft_hash: ch_exp.draft_hash,
            action_hash: ch_exp.action_hash,
            policy_hash: ch_exp.policy_hash,
            approver_id: "mgr".to_string(),
            approver_role: "finance_manager".to_string(),
            decision: ApprovalDecision::Approve,
            issued_at_ms: 199_000,
            expires_at_ms: 210_000,
        },
        &EnvelopeSigningKey::Ed25519(approver_key),
        None,
    ));
    assert!(matches!(
        keel.submit_approval(late_att).await,
        Err(KeelError::Blocked {
            code: ReasonCode::ApprovalExpired,
            ..
        })
    ));
}

#[tokio::test]
async fn portable_handoff_admits_across_stores_and_rejects_forgery() {
    let policy_key = SigningKey::from_bytes(&[8u8; 32]);
    let upstream_key = SigningKey::from_bytes(&[9u8; 32]);
    let upstream_vk_hex = hex::encode(upstream_key.verifying_key().to_bytes());
    let clock_a = Arc::new(ManualClock {
        now_ms: AtomicU64::new(10_000),
    });
    let clock_b = Arc::new(ManualClock {
        now_ms: AtomicU64::new(12_000),
    });

    let mut intents = BTreeMap::new();
    intents.insert(
        "reply".to_string(),
        IntentRule {
            required_fields: Vec::new(),
            required_clauses: Vec::new(),
            allow_empty_evidence: false,
            ban_quantities: false,
            ban_actions: true,
        },
    );
    let mut reply_pol = Policy {
        policy_id: "reply-handoff".to_string(),
        intents,
        formulas: Vec::new(),
        inferences: Vec::new(),
        actions: Vec::new(),
        fields: BTreeMap::new(),
        tools: BTreeMap::new(),
        limits: limits(),
        approval: None,
    };
    must(reply_pol.sign(&policy_key));

    let upstream = must(
        Keel::builder()
            .store(Arc::new(MemoryStore::default()))
            .decider(Arc::new(ScriptedDecider::permissive()))
            .policy(reply_pol.clone(), policy_key.verifying_key())
            .clock(clock_a)
            .receipt_ed25519_key(upstream_key, Some("upstream-1".to_string()))
            .build(),
    );

    let downstream = must(
        Keel::builder()
            .store(Arc::new(MemoryStore::default()))
            .decider(Arc::new(ScriptedDecider::permissive()))
            .policy(reply_pol, policy_key.verifying_key())
            .clock(clock_b)
            .trust_policy(TrustPolicy {
                accepted_signers: vec![upstream_vk_hex],
                accepted_policy_hashes: Vec::new(),
                max_receipt_age_ms: Some(10_000),
                min_floor_tier: TrustTier::Verified,
                require_verified: true,
            })
            .build(),
    );

    let src = must(
        upstream
            .register_source(RawSource {
                source_id: Some("src_up".to_string()),
                adapter_id: "db".to_string(),
                adapter_version: "1".to_string(),
                trust_tier: TrustTier::Authoritative,
                floor_tier: Some(TrustTier::Authoritative),
                citable: true,
                retrieved_at_ms: Some(9_000),
                origins: Vec::new(),
                body: RawBody::Text {
                    text: "The cluster port is 4097.".to_string(),
                    locale: None,
                },
            })
            .await,
    );

    let finish = must(
        upstream
            .before_finish(keel::TurnClose {
                session_id: must(keel::SessionId::new("s1")),
                agent_id: must(keel::AgentId::new("child")),
                assistant_text: "The cluster port is 4097.".to_string(),
                inputs: vec![must(keel::SourceId::new(src.source_id))],
            })
            .await,
    );
    assert!(finish.allowed);
    let vid = must_some(finish.verification_id, "vid");

    let handoff = must(upstream.export_handoff(&vid).await);
    must(verify_handoff(
        &handoff,
        &TrustPolicy {
            accepted_signers: vec![handoff.signer.clone()],
            accepted_policy_hashes: Vec::new(),
            max_receipt_age_ms: Some(10_000),
            min_floor_tier: TrustTier::Verified,
            require_verified: true,
        },
        12_000,
    ));

    // Reject tier inflation (trying to pass Authoritative when handoff ceiling is Verified).
    let mut inflated = handoff.clone();
    inflated.payload.floor_tier = TrustTier::Authoritative;
    assert!(
        verify_envelope(
            &inflated,
            HANDOFF_DOMAIN,
            &must(EnvelopeVerifyingKey::from_hex(&handoff.signer))
        )
        .is_err()
    );

    // Downstream admits via before_subagent_return with zero shared SQLite/MemoryStore.
    let returned = must(
        downstream
            .before_subagent_return(keel::ChildReturn {
                session_id: must(keel::SessionId::new("s2")),
                parent_agent_id: must(keel::AgentId::new("lead")),
                child_agent_id: must(keel::AgentId::new("child")),
                receipt_id: None,
                handoff: Some(handoff),
                notes: None,
            })
            .await,
    );
    assert!(returned.allowed);
    let admitted_source = must_some(returned.receipt_source, "admitted source");

    let lead_finish = must(
        downstream
            .before_finish(keel::TurnClose {
                session_id: must(keel::SessionId::new("s2")),
                agent_id: must(keel::AgentId::new("lead")),
                assistant_text: "The cluster port is 4097.".to_string(),
                inputs: vec![admitted_source],
            })
            .await,
    );
    assert!(lead_finish.allowed);
}
