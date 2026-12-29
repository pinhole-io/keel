use super::*;

#[tokio::test]
async fn approval_rechecks_volatile_field_before_execution() {
    let policy_key = SigningKey::from_bytes(&[5u8; 32]);
    let approver_key = SigningKey::from_bytes(&[6u8; 32]);
    let refresh = Arc::new(SwitchableRefresh {
        value: Mutex::new("250.00".to_string()),
    });
    let exec = Arc::new(RecordingExec::new(ExecMode::Ok));
    let clock = Arc::new(ManualClock {
        now_ms: AtomicU64::new(50_000),
    });

    let keel = must(
        Keel::builder()
            .store(Arc::new(MemoryStore::default()))
            .decider(Arc::new(ScriptedDecider::permissive()))
            .policy(refund_policy(&policy_key, true), policy_key.verifying_key())
            .executor("refund", Arc::clone(&exec) as Arc<dyn Executor>)
            .refresh(Arc::clone(&refresh) as Arc<dyn VolatileRead>)
            .clock(Arc::clone(&clock) as Arc<dyn keel::Clock>)
            .approval_ed25519_key(approver_key.verifying_key())
            .build(),
    );

    let tok = register_total(&keel, "src_vol", "250.00").await;
    let r = must(
        keel.submit_draft_with_context(
            refund_draft("d_vol", "src_vol", &tok, "idem_vol"),
            default_pinned(),
        )
        .await,
    );
    assert_eq!(r.status, Status::NeedsReview);
    let ch = must_some(r.actions[0].approval.clone(), "challenge");

    // Mutate underlying source before human approval arrives.
    if let Ok(mut guard) = refresh.value.lock() {
        *guard = "10.00".to_string();
    }
    clock.now_ms.store(50_500, Ordering::Relaxed);

    let att = must(SignedEnvelope::sign(
        APPROVAL_DOMAIN,
        ApprovalAttestation {
            escalation_id: ch.escalation_id,
            verification_id: r.verification_id,
            draft_hash: ch.draft_hash,
            action_hash: ch.action_hash,
            policy_hash: ch.policy_hash,
            approver_id: "mgr".to_string(),
            approver_role: "finance_manager".to_string(),
            decision: ApprovalDecision::Approve,
            issued_at_ms: 50_500,
            expires_at_ms: 90_000,
        },
        &EnvelopeSigningKey::Ed25519(approver_key),
        None,
    ));
    let after = must(keel.submit_approval(att).await);
    assert_eq!(after.status, Status::NeedsReview);
    assert_eq!(after.actions[0].decision, ActionAuthorization::Blocked);
    assert_eq!(exec.count(), 0);
}

#[tokio::test]
async fn pinned_params_and_unknown_execution_reconcile() {
    let policy_key = SigningKey::from_bytes(&[7u8; 32]);
    let exec = Arc::new(RecordingExec::new(ExecMode::Unknown));
    let keel = must(
        Keel::builder()
            .store(Arc::new(MemoryStore::default()))
            .decider(Arc::new(ScriptedDecider::permissive()))
            .policy(
                refund_policy(&policy_key, false),
                policy_key.verifying_key(),
            )
            .executor("refund", Arc::clone(&exec) as Arc<dyn Executor>)
            .build(),
    );

    let tok = register_total(&keel, "src_pin", "50.00").await;

    // 1. Draft trying to inject a pinned parameter fails with PinnedParamViolation.
    let mut bad_draft = refund_draft("d_inject", "src_pin", &tok, "idem_inject");
    bad_draft.actions[0].params.insert(
        "order_id".to_string(),
        ActionParam::Literal("evil_order".to_string()),
    );
    let r_inject = must(
        keel.submit_draft_with_context(bad_draft, default_pinned())
            .await,
    );
    assert_eq!(r_inject.status, Status::Rejected);
    assert_eq!(
        r_inject.feedback[0].reason_code,
        ReasonCode::PinnedParamViolation
    );

    // 2. Draft passing a Literal for a token_param fails with PinnedParamViolation.
    let mut lit_draft = refund_draft("d_lit", "src_pin", &tok, "idem_lit");
    lit_draft.actions[0].params.insert(
        "amount".to_string(),
        ActionParam::Literal("50.00".to_string()),
    );
    let r_lit = must(
        keel.submit_draft_with_context(lit_draft, default_pinned())
            .await,
    );
    assert_eq!(r_lit.status, Status::Rejected);
    assert_eq!(
        r_lit.feedback[0].reason_code,
        ReasonCode::PinnedParamViolation
    );

    // 3. Missing PinnedContext fails with PinnedParamViolation.
    let r_missing_pin = must(
        keel.submit_draft(refund_draft("d_nopin", "src_pin", &tok, "idem_nopin"))
            .await,
    );
    assert_eq!(r_missing_pin.status, Status::Rejected);
    assert_eq!(
        r_missing_pin.feedback[0].reason_code,
        ReasonCode::PinnedParamViolation
    );

    // 4. Timeout -> ExecutionState::Unknown blocks blind retries until reconciled.
    let r_unk = must(
        keel.submit_draft_with_context(
            refund_draft("d_unk_1", "src_pin", &tok, "idem_unk"),
            default_pinned(),
        )
        .await,
    );
    assert_eq!(r_unk.status, Status::NeedsReview);
    assert_eq!(r_unk.actions[0].execution, ExecutionState::Unknown);
    assert_eq!(exec.count(), 1);

    let r_retry = must(
        keel.submit_draft_with_context(
            refund_draft("d_unk_2", "src_pin", &tok, "idem_unk"),
            default_pinned(),
        )
        .await,
    );
    assert_eq!(r_retry.status, Status::NeedsReview);
    assert_eq!(
        r_retry.feedback[0].reason_code,
        ReasonCode::ExecutionUnknown
    );
    assert_eq!(exec.count(), 1);

    // Reconcile as Executed.
    let reconciled = must(
        keel.reconcile_action(ExecutionReport {
            verification_id: r_unk.verification_id.clone(),
            idempotency_key: "idem_unk".to_string(),
            state: ExecutionState::Executed,
            downstream_request_id: Some("psp_recovered_9".to_string()),
            reconciled_at_ms: 2_000,
            note: "confirmed via PSP webhook".to_string(),
        })
        .await,
    );
    assert_eq!(reconciled.status, Status::Verified);
    assert_eq!(reconciled.actions[0].execution, ExecutionState::Executed);
    assert_eq!(
        reconciled.actions[0].downstream_request_id.as_deref(),
        Some("psp_recovered_9")
    );
    assert_eq!(reconciled.actions[0].reconciled_at_ms, Some(2_000));

    // 5. Partial execution also blocks blind retries until reconciled.
    if let Ok(mut mode) = exec.next_mode.lock() {
        *mode = ExecMode::Partial;
    }
    let r_part = must(
        keel.submit_draft_with_context(
            refund_draft("d_part_1", "src_pin", &tok, "idem_part"),
            default_pinned(),
        )
        .await,
    );
    assert_eq!(r_part.status, Status::NeedsReview);
    assert_eq!(r_part.actions[0].execution, ExecutionState::Partial);
}
