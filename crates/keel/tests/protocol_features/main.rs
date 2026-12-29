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

mod execution_tests;
mod method_tests;
mod reject_tests;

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
