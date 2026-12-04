//! Integration tests for Keel v1 protocol features: signed receipts, bound approvals,
//! host-pinned parameters, execution reconciliation, and cross-store handoff envelopes.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;
use ed25519_dalek::SigningKey;
use keel::{
    APPROVAL_DOMAIN, ActionAuthorization, ActionMode, ActionParam, ActionRequest, ActionRule,
    ApprovalAttestation, ApprovalDecision, Claim, ClaimKind, Draft, DraftId, EnvelopeSigningKey,
    EnvelopeVerifyingKey, ExecutionFailure, ExecutionOutcome, ExecutionReport, ExecutionState,
    Executor, FieldRule, HANDOFF_DOMAIN, HybridSigningKey, IntentRule, Keel, KeelError, Limits,
    ManualClock, MemoryStore, PROTOCOL_VERSION, PinnedContext, Policy, RECEIPT_DOMAIN, RawBody,
    RawSource, ReasonCode, RemoteVerifier, ScriptedDecider, SignedEnvelope, Status, ToolRule,
    TrustPolicy, TrustTier, Verifier, VolatileRead, json_refresh, serve_unix, verify_envelope,
    verify_handoff,
};
use serde_json::json;

struct RecordingExec {
    calls: AtomicU64,
    last_params: Mutex<Option<BTreeMap<String, String>>>,
    next_mode: Mutex<ExecMode>,
}

#[derive(Clone, Copy)]
enum ExecMode {
    Ok,
    Unknown,
    Partial,
}

impl RecordingExec {
    fn new(mode: ExecMode) -> Self {
        Self {
            calls: AtomicU64::new(0),
            last_params: Mutex::new(None),
            next_mode: Mutex::new(mode),
        }
    }

    fn count(&self) -> u64 {
        self.calls.load(Ordering::Relaxed)
    }

    fn take_last_params(&self) -> Option<BTreeMap<String, String>> {
        self.last_params.lock().ok().and_then(|g| g.clone())
    }
}

#[async_trait]
impl Executor for RecordingExec {
    async fn execute(
        &self,
        _action: &str,
        params: &BTreeMap<String, String>,
    ) -> Result<String, String> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut guard) = self.last_params.lock() {
            *guard = Some(params.clone());
        }
        Ok("ok".to_string())
    }

    async fn execute_checked(
        &self,
        _action: &str,
        params: &BTreeMap<String, String>,
    ) -> Result<ExecutionOutcome, ExecutionFailure> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut guard) = self.last_params.lock() {
            *guard = Some(params.clone());
        }
        let mode = self.next_mode.lock().map(|g| *g).unwrap_or(ExecMode::Ok);
        match mode {
            ExecMode::Ok => Ok(ExecutionOutcome {
                note: "settled".to_string(),
                downstream_request_id: Some("psp_tx_1".to_string()),
            }),
            ExecMode::Unknown => Err(ExecutionFailure::Unknown("gateway timeout".to_string())),
            ExecMode::Partial => Err(ExecutionFailure::Partial("partial capture".to_string())),
        }
    }
}

struct SwitchableRefresh {
    value: Mutex<String>,
}

#[async_trait]
impl VolatileRead for SwitchableRefresh {
    async fn refresh(&self, source_id: &str, field: &str) -> Result<Option<RawSource>, String> {
        let current = self
            .value
            .lock()
            .map(|g| g.clone())
            .unwrap_or_else(|_| "0".to_string());
        Ok(Some(json_refresh(source_id, field, json!(current))))
    }
}

fn limits() -> Limits {
    Limits {
        retry_n: 3,
        quarantine_k: 10,
        circuit_window: 100,
        circuit_reject_rate: 0.9,
        lock_timeout_ms: 5_000,
        agent_fail_rate: 0.9,
        stricter_retry_n: 1,
    }
}

fn refund_policy(key: &SigningKey, volatile_total: bool) -> Policy {
    let mut intents = BTreeMap::new();
    intents.insert(
        "refund".to_string(),
        IntentRule {
            required_fields: vec!["total".to_string()],
            required_clauses: Vec::new(),
            allow_empty_evidence: false,
            ban_quantities: false,
            ban_actions: false,
        },
    );
    let mut fields = BTreeMap::new();
    fields.insert(
        "total".to_string(),
        FieldRule {
            precision: 2,
            unit: "USD".to_string(),
            volatile: volatile_total,
            shelf_life_ms: None,
            locale: Some("us".to_string()),
            scale_log10: None,
            accounting: false,
        },
    );
    let mut tools = BTreeMap::new();
    tools.insert(
        "refund".to_string(),
        ToolRule {
            tier: "authoritative".to_string(),
            gated: true,
            mode: ActionMode::DraftOnly,
        },
    );
    let mut policy = Policy {
        policy_id: "refund-tiered".to_string(),
        intents,
        formulas: Vec::new(),
        inferences: Vec::new(),
        actions: vec![ActionRule {
            tool: "refund".to_string(),
            mode: ActionMode::DraftOnly,
            lock_scope: vec!["order_id".to_string()],
            min_tier: "authoritative".to_string(),
            required_clauses: Vec::new(),
            amount_param: Some("amount".to_string()),
            auto_limit: Some("100".to_string()),
            approval_limit: Some("500".to_string()),
            hard_limit: Some("1000".to_string()),
            approver_role: Some("finance_manager".to_string()),
            escalation_role: Some("finance_director".to_string()),
            never_autonomous: false,
            approval_ttl_ms: Some(60_000),
            pinned_params: vec!["order_id".to_string(), "customer_id".to_string()],
            token_params: vec!["amount".to_string()],
        }],
        fields,
        tools,
        limits: limits(),
        approval: None,
    };
    must(policy.sign(key));
    policy
}

fn must<T>(res: Result<T, impl std::fmt::Debug>) -> T {
    match res {
        Ok(val) => val,
        Err(err) => panic!("{err:?}"),
    }
}

fn must_some<T>(opt: Option<T>, label: &str) -> T {
    match opt {
        Some(val) => val,
        None => panic!("expected {label}"),
    }
}

async fn register_total(keel: &Keel, id: &str, amount: &str) -> String {
    let stored = must(
        keel.register_source(RawSource {
            source_id: Some(id.to_string()),
            adapter_id: "billing".to_string(),
            adapter_version: "1".to_string(),
            trust_tier: TrustTier::Authoritative,
            floor_tier: Some(TrustTier::Authoritative),
            citable: true,
            retrieved_at_ms: Some(1_000),
            origins: Vec::new(),
            body: RawBody::Json(json!({ "total": amount })),
        })
        .await,
    );
    stored.numbers[0].token_id.clone()
}

fn refund_draft(draft_id: &str, source_id: &str, token: &str, idem: &str) -> Draft {
    let text = format!("The order total is {{{{{token}}}}}.");
    Draft {
        draft_id: must(DraftId::new(draft_id)),
        agent_id: must(keel::AgentId::new("agent_1")),
        session_id: must(keel::SessionId::new("sess_1")),
        parent_agent_id: None,
        intent: must(keel::IntentId::new("refund")),
        text: text.clone(),
        claims: vec![Claim {
            claim_id: must(keel::ClaimId::new("c_total")),
            kind: ClaimKind::Number,
            text,
            premises: Vec::new(),
            policy_ref: None,
        }],
        expressions: BTreeMap::new(),
        actions: vec![ActionRequest {
            type_name: "refund".to_string(),
            params: BTreeMap::from([(
                "amount".to_string(),
                ActionParam::Token(must(keel::TokenId::new(token))),
            )]),
            idempotency_key: idem.to_string(),
            preconditions: vec![must(keel::ClaimId::new("c_total"))],
        }],
        inputs: vec![must(keel::SourceId::new(source_id))],
        allow_quarantined: Vec::new(),
    }
}

fn default_pinned() -> PinnedContext {
    PinnedContext {
        by_action: BTreeMap::new(),
        shared: BTreeMap::from([
            ("order_id".to_string(), "ord_99".to_string()),
            ("customer_id".to_string(), "cust_42".to_string()),
        ]),
    }
}

#[tokio::test]
async fn hybrid_signed_receipt_and_parent_hashes_verify_offline() {
    let policy_key = SigningKey::from_bytes(&[1u8; 32]);
    let receipt_key = must(HybridSigningKey::generate());
    let receipt_vk = must(receipt_key.verifying_key());
    let clock = Arc::new(ManualClock {
        now_ms: AtomicU64::new(10_000),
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
            .clock(clock)
            .receipt_hybrid_key(receipt_key, Some("kid-hyb-1".to_string()))
            .receipt_ttl_ms(Some(5_000))
            .build(),
    );

    let tok = register_total(&keel, "src_1", "50.00").await;
    let draft = refund_draft("d_auto", "src_1", &tok, "idem_auto");
    let receipt = must(
        keel.submit_draft_with_context(draft, default_pinned())
            .await,
    );
    assert_eq!(receipt.status, Status::Verified);
    assert_eq!(receipt.protocol_version, PROTOCOL_VERSION);
    assert_eq!(receipt.issued_at_ms, 10_000);
    assert_eq!(receipt.expires_at_ms, Some(15_000));
    assert_eq!(exec.count(), 1);
    let sent_params = must_some(exec.take_last_params(), "params");
    assert_eq!(
        sent_params.get("order_id").map(String::as_str),
        Some("ord_99")
    );
    assert_eq!(
        sent_params.get("customer_id").map(String::as_str),
        Some("cust_42")
    );

    let signed = must_some(
        must(keel.get_signed_receipt(&receipt.verification_id).await),
        "signed receipt",
    );
    let vk = EnvelopeVerifyingKey::Hybrid(Box::new(receipt_vk));
    must(verify_envelope(&signed, RECEIPT_DOMAIN, &vk));

    // Tampering one field invalidates offline verification.
    let mut tampered = signed.clone();
    tampered.payload.issued_at_ms += 1;
    assert!(verify_envelope(&tampered, RECEIPT_DOMAIN, &vk).is_err());

    // Downstream draft referencing this receipt records parent_receipt_hashes.
    let child_text = "Verified parent order is eligible.".to_string();
    let child_draft = Draft {
        draft_id: must(DraftId::new("d_child")),
        agent_id: must(keel::AgentId::new("agent_1")),
        session_id: must(keel::SessionId::new("sess_1")),
        parent_agent_id: None,
        intent: must(keel::IntentId::new("refund")),
        text: child_text.clone(),
        claims: vec![Claim {
            claim_id: must(keel::ClaimId::new("c1")),
            kind: ClaimKind::Fact,
            text: child_text,
            premises: Vec::new(),
            policy_ref: None,
        }],
        expressions: BTreeMap::new(),
        actions: Vec::new(),
        inputs: vec![
            must(keel::SourceId::new("src_1")),
            must(keel::SourceId::new(receipt.verification_id.as_str())),
        ],
        allow_quarantined: Vec::new(),
    };
    let child_receipt = must(keel.submit_draft(child_draft).await);
    assert_eq!(child_receipt.status, Status::Verified);
    assert_eq!(child_receipt.provenance.parent_receipt_hashes.len(), 1);
}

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

#[tokio::test]
async fn remote_rpc_supports_new_protocol_methods() {
    let policy_key = SigningKey::from_bytes(&[10u8; 32]);
    let receipt_key = SigningKey::from_bytes(&[11u8; 32]);
    let exec = Arc::new(RecordingExec::new(ExecMode::Ok));
    let keel = Arc::new(must(
        Keel::builder()
            .store(Arc::new(MemoryStore::default()))
            .decider(Arc::new(ScriptedDecider::permissive()))
            .policy(
                refund_policy(&policy_key, false),
                policy_key.verifying_key(),
            )
            .executor("refund", Arc::clone(&exec) as Arc<dyn Executor>)
            .receipt_ed25519_key(receipt_key, None)
            .build(),
    ));

    let temp = std::env::temp_dir().join(format!("keel_rpc_test_{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&temp);
    let sock_srv = temp.clone();
    let server_handle = tokio::spawn(async move {
        let _ = serve_unix(&sock_srv, keel).await;
    });
    tokio::time::sleep(std::time::Duration::from_millis(40)).await;

    let remote = RemoteVerifier {
        socket: temp.clone(),
        spool: std::env::temp_dir().join(format!("keel_rpc_spool_{}", std::process::id())),
        fallback: None,
    };

    let stored = must(
        remote
            .register_source(RawSource {
                source_id: Some("src_rpc".to_string()),
                adapter_id: "billing".to_string(),
                adapter_version: "1".to_string(),
                trust_tier: TrustTier::Authoritative,
                floor_tier: Some(TrustTier::Authoritative),
                citable: true,
                retrieved_at_ms: Some(1),
                origins: Vec::new(),
                body: RawBody::Json(json!({ "total": "40.00" })),
            })
            .await,
    );
    let tok = stored.numbers[0].token_id.clone();
    let receipt = must(
        remote
            .submit_draft_with_context(
                refund_draft("d_rpc", "src_rpc", &tok, "idem_rpc"),
                default_pinned(),
            )
            .await,
    );
    assert_eq!(receipt.status, Status::Verified);
    let signed = must(remote.get_signed_receipt(&receipt.verification_id).await);
    assert!(signed.is_some());

    server_handle.abort();
    let _ = std::fs::remove_file(&temp);
}
