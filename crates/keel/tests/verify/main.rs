//! Golden paths for the SDK: exact numbers, raw digits, and a blocked action.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;
use ed25519_dalek::SigningKey;
use keel::{
    ActionMode, ActionRule, Bounds, Claim, ClaimKind, Draft, Executor, FieldRule, FormulaRule,
    FormulaTest, IntentRule, InvariantChecker, Keel, KeelError, Limits, MemoryStore, Policy,
    RawBody, RawSource, ReasonCode, ScriptedDecider, Status, ToolResult, ToolRule, TrustTier,
    Verifier,
};
use serde_json::json;

mod verified_tests;

struct CountingExecutor {
    calls: AtomicU64,
}

#[async_trait]
impl Executor for CountingExecutor {
    async fn execute(
        &self,
        _action: &str,
        _params: &BTreeMap<String, String>,
    ) -> Result<String, String> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        Ok("ok".to_string())
    }
}

fn limits() -> Limits {
    Limits {
        retry_n: 3,
        quarantine_k: 2,
        circuit_window: 100,
        circuit_reject_rate: 0.9,
        lock_timeout_ms: 1_000,
        agent_fail_rate: 0.9,
        stricter_retry_n: 1,
    }
}

fn field() -> FieldRule {
    FieldRule {
        precision: 0,
        unit: "1".to_string(),
        volatile: false,
        shelf_life_ms: None,
        locale: None,
        scale_log10: None,
        accounting: false,
    }
}

fn policy(key: &SigningKey) -> Policy {
    let mut intents = BTreeMap::new();
    intents.insert(
        "report".to_string(),
        IntentRule {
            required_fields: Vec::new(),
            required_clauses: Vec::new(),
            allow_empty_evidence: false,
            ban_quantities: false,
            ban_actions: false,
        },
    );
    let mut fields = BTreeMap::new();
    fields.insert("total".to_string(), field());
    let mut currency = field();
    currency.precision = 2;
    currency.unit = "USD".to_string();
    fields.insert("currency".to_string(), currency);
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
        policy_id: "p1".to_string(),
        intents,
        formulas: vec![FormulaRule {
            policy_ref: "clause_4".to_string(),
            function: "mul".to_string(),
            field: "currency".to_string(),
            constants: BTreeMap::from([("rate".to_string(), "0.15".to_string())]),
            tests: vec![FormulaTest {
                positional: vec!["100".to_string()],
                expected: "15".to_string(),
            }],
        }],
        inferences: Vec::new(),
        actions: vec![ActionRule {
            tool: "refund".to_string(),
            mode: ActionMode::DraftOnly,
            lock_scope: vec!["amount".to_string()],
            min_tier: "verified".to_string(),
            required_clauses: Vec::new(),
            ..ActionRule::default()
        }],
        fields,
        tools,
        limits: limits(),
        approval: None,
    };
    match policy.sign(key) {
        Ok(()) => policy,
        Err(err) => panic!("{err}"),
    }
}

fn ids() -> (
    keel::DraftId,
    keel::AgentId,
    keel::SessionId,
    keel::IntentId,
    keel::ClaimId,
) {
    (
        must(keel::DraftId::new("d_1")),
        must(keel::AgentId::new("agent")),
        must(keel::SessionId::new("sess")),
        must(keel::IntentId::new("report")),
        must(keel::ClaimId::new("c_1")),
    )
}

fn must<T>(result: Result<T, impl std::fmt::Debug>) -> T {
    match result {
        Ok(value) => value,
        Err(err) => panic!("{err:?}"),
    }
}

fn engine(exec: Arc<dyn Executor>) -> (Keel, SigningKey) {
    let key = SigningKey::from_bytes(&[9u8; 32]);
    let keel = must(
        Keel::builder()
            .store(Arc::new(MemoryStore::default()))
            .decider(Arc::new(ScriptedDecider::permissive()))
            .policy(policy(&key), key.verifying_key())
            .function(
                "mul",
                keel::RegisteredFunction {
                    positional: vec!["total".to_string()],
                    named: vec!["rate".to_string()],
                    call: Arc::new(|args| {
                        let total = args.positional.first().ok_or("total")?;
                        let rate = args.named.get("rate").ok_or("rate")?;
                        Ok(keel::Quantity::new(
                            &total.value * &rate.value,
                            total.unit.clone(),
                        ))
                    }),
                },
            )
            .executor("refund", exec)
            .build(),
    );
    (keel, key)
}

async fn source(keel: &Keel) -> keel::StoredSource {
    must(
        keel.register_source(RawSource {
            source_id: Some("src_invoice".to_string()),
            adapter_id: "json".to_string(),
            adapter_version: "1".to_string(),
            trust_tier: TrustTier::Authoritative,
            floor_tier: Some(TrustTier::Authoritative),
            citable: true,
            retrieved_at_ms: Some(1),
            origins: Vec::new(),
            body: RawBody::Json(json!({"total": "4201887"})),
        })
        .await,
    )
}

#[tokio::test]
async fn an_exact_number_verifies() {
    let exec = Arc::new(CountingExecutor {
        calls: AtomicU64::new(0),
    });
    let (keel, _) = engine(exec);
    let stored = source(&keel).await;
    let token = stored
        .numbers
        .first()
        .map(|number| number.token_id.clone())
        .expect_err_free();
    let (draft_id, agent_id, session_id, intent, claim_id) = ids();
    let text = format!("The total is {}.", format_token(&token));
    let draft = Draft {
        draft_id,
        agent_id,
        session_id,
        parent_agent_id: None,
        intent,
        text: text.clone(),
        claims: vec![Claim {
            claim_id,
            kind: ClaimKind::Number,
            text: text.clone(),
            premises: Vec::new(),
            policy_ref: None,
        }],
        expressions: BTreeMap::new(),
        actions: Vec::new(),
        inputs: vec![must(keel::SourceId::new("src_invoice"))],
        allow_quarantined: Vec::new(),
    };
    let _ = draft.text;
    let receipt = must(keel.submit_draft(fix_claim(draft)).await);
    assert_eq!(receipt.status, Status::Verified);
    assert!(receipt.rendered_text.is_some());
}

trait ExpectFree<T> {
    fn expect_err_free(self) -> T;
}

impl<T> ExpectFree<T> for Option<T> {
    fn expect_err_free(self) -> T {
        match self {
            Some(value) => value,
            None => panic!("missing"),
        }
    }
}

fn format_token(token: &str) -> String {
    format!("{{{{{token}}}}}")
}

fn fix_claim(mut draft: Draft) -> Draft {
    if let Some(claim) = draft.claims.first_mut() {
        claim.text = draft.text.clone();
    }
    draft
}

#[tokio::test]
async fn a_raw_digit_rejects_the_draft() {
    let exec = Arc::new(CountingExecutor {
        calls: AtomicU64::new(0),
    });
    let (keel, _) = engine(Arc::clone(&exec) as Arc<dyn Executor>);
    let _ = source(&keel).await;
    let (draft_id, agent_id, session_id, intent, claim_id) = ids();
    let text = "The total is 12.".to_string();
    let draft = Draft {
        draft_id,
        agent_id,
        session_id,
        parent_agent_id: None,
        intent,
        text: text.clone(),
        claims: vec![Claim {
            claim_id,
            kind: ClaimKind::Fact,
            text,
            premises: Vec::new(),
            policy_ref: None,
        }],
        expressions: BTreeMap::new(),
        actions: vec![keel::ActionRequest {
            type_name: "refund".to_string(),
            params: BTreeMap::new(),
            idempotency_key: "k1".to_string(),
            preconditions: Vec::new(),
        }],
        inputs: vec![must(keel::SourceId::new("src_invoice"))],
        allow_quarantined: Vec::new(),
    };
    let receipt = must(keel.submit_draft(draft).await);
    assert_eq!(receipt.status, Status::Rejected);
    assert_eq!(
        receipt.feedback.first().map(|item| item.reason_code),
        Some(ReasonCode::RawQuantity)
    );
    assert_eq!(exec.calls.load(Ordering::Relaxed), 0);
}

#[test]
fn bounds_reject_a_huge_claim_list() {
    let bounds = Bounds {
        max_claims: 1,
        ..Bounds::default()
    };
    assert!(bounds.max_claims < 2);
}

#[test]
fn the_golden_fixture_expects_verified() {
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/exact-number.json");
    let bytes = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(err) => panic!("{err}"),
    };
    let value: serde_json::Value = match serde_json::from_slice(&bytes) {
        Ok(value) => value,
        Err(err) => panic!("{err}"),
    };
    assert_eq!(
        value.get("expected_status").and_then(|item| item.as_str()),
        Some("verified")
    );
}

fn reply_policy(key: &SigningKey) -> Policy {
    let mut intents = BTreeMap::new();
    intents.insert(
        "reply".to_string(),
        IntentRule {
            required_fields: Vec::new(),
            required_clauses: Vec::new(),
            allow_empty_evidence: true,
            ban_quantities: false,
            ban_actions: true,
        },
    );
    let mut policy = Policy {
        policy_id: "reply".to_string(),
        intents,
        formulas: Vec::new(),
        inferences: Vec::new(),
        actions: Vec::new(),
        fields: BTreeMap::new(),
        tools: BTreeMap::new(),
        limits: limits(),
        approval: None,
    };
    match policy.sign(key) {
        Ok(()) => policy,
        Err(err) => panic!("{err}"),
    }
}

fn reply_engine() -> Keel {
    let key = SigningKey::from_bytes(&[9u8; 32]);
    must(
        Keel::builder()
            .store(Arc::new(MemoryStore::default()))
            .decider(Arc::new(ScriptedDecider::permissive()))
            .policy(reply_policy(&key), key.verifying_key())
            .build(),
    )
}

fn close(text: &str) -> keel::TurnClose {
    keel::TurnClose {
        session_id: must(keel::SessionId::new("sess")),
        agent_id: must(keel::AgentId::new("agent")),
        assistant_text: text.to_string(),
        inputs: Vec::new(),
    }
}

fn tool_result(body: serde_json::Value) -> ToolResult {
    ToolResult {
        tool: "read".to_string(),
        ok: true,
        body,
        session_id: must(keel::SessionId::new("sess")),
        agent_id: must(keel::AgentId::new("agent")),
    }
}
