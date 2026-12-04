//! Refund fixture. One formula, one currency field, and one Rust invariant.
//!
//! The executor records the authorized amount. It does not call a payment system.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;
use ed25519_dalek::SigningKey;
use keel::{
    ActionMode, ActionRequest, ActionRule, Claim, ClaimKind, Draft, Executor, Expression, FieldId,
    FieldRule, FormulaRule, FormulaTest, InferenceRule, IntentRule, InvariantChecker, Keel, Limits,
    MemoryStore, Policy, PolicyRef, Quantity, RawBody, RawSource, ScriptedDecider, Status,
    ToolRule, TrustTier, Verifier,
};
use serde_json::json;

struct RecordingExecutor {
    calls: AtomicU64,
}

#[async_trait]
impl Executor for RecordingExecutor {
    async fn execute(
        &self,
        _action: &str,
        params: &BTreeMap<String, String>,
    ) -> Result<String, String> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        let amount = params
            .get("amount")
            .map(String::as_str)
            .unwrap_or("missing");
        Ok(amount.to_string())
    }
}

struct RefundCap;

impl InvariantChecker for RefundCap {
    fn check(&self, invariant: &str, values: &[Quantity]) -> Result<(), String> {
        if invariant != "refund_le_total" {
            return Err("unknown invariant".to_string());
        }
        let (Some(refund), Some(total)) = (values.first(), values.get(1)) else {
            return Err("missing values".to_string());
        };
        if refund.unit != total.unit {
            return Err("unit".to_string());
        }
        if refund.value <= total.value {
            Ok(())
        } else {
            Err("exceeds".to_string())
        }
    }
}

#[tokio::main]
async fn main() {
    if let Err(err) = run().await {
        eprintln!("{err}");
        std::process::exit(1);
    }
    println!("refund ok");
}

async fn run() -> Result<(), String> {
    let exec = Arc::new(RecordingExecutor {
        calls: AtomicU64::new(0),
    });
    let key = SigningKey::from_bytes(&[4u8; 32]);
    let keel = Keel::builder()
        .store(Arc::new(MemoryStore::default()))
        .decider(Arc::new(ScriptedDecider::permissive()))
        .policy(policy(&key)?, key.verifying_key())
        .function("refund_amount", refund_fn())
        .executor("refund", Arc::clone(&exec) as Arc<dyn Executor>)
        .checker(Arc::new(RefundCap))
        .build()
        .map_err(|err| err.to_string())?;
    let stored = keel
        .register_source(RawSource {
            source_id: Some("src_order".to_string()),
            adapter_id: "json".to_string(),
            adapter_version: "1".to_string(),
            trust_tier: TrustTier::Authoritative,
            floor_tier: Some(TrustTier::Authoritative),
            citable: true,
            retrieved_at_ms: Some(1),
            origins: Vec::new(),
            body: RawBody::Json(json!({ "total": "100.00" })),
        })
        .await
        .map_err(|err| err.to_string())?;
    let token = stored.numbers.first().ok_or("total")?.token_id.clone();
    let text = format!(
        "The order total is {{{{{token}}}}}. The refund is {{{{x:refund}}}}. The refund does not exceed the order total."
    );
    let sentences = sentences(&text);
    let total_text = sentences.first().cloned().ok_or("sentence")?;
    let refund_text = sentences.get(1).cloned().ok_or("sentence")?;
    let infer_text = sentences.get(2).cloned().ok_or("sentence")?;
    let mut expressions = BTreeMap::new();
    expressions.insert(
        "x:refund".to_string(),
        Expression {
            formula: format!("refund_amount({{{{{token}}}}}, rate=0.15)"),
            policy_ref: PolicyRef::new("clause_refund").map_err(|_| "id")?,
            field: FieldId::new("currency").map_err(|_| "id")?,
        },
    );
    let draft = Draft {
        draft_id: id(keel::DraftId::new("refund_1"))?,
        agent_id: id(keel::AgentId::new("refunds"))?,
        session_id: id(keel::SessionId::new("sess"))?,
        parent_agent_id: None,
        intent: id(keel::IntentId::new("refund"))?,
        text,
        claims: vec![
            number_claim("c_total", &total_text)?,
            computed_claim("c_refund", &refund_text)?,
            inference_claim("c_cap", &infer_text)?,
        ],
        expressions,
        actions: vec![ActionRequest {
            type_name: "refund".to_string(),
            params: BTreeMap::from([(
                "amount".to_string(),
                keel::ActionParam::Token(id(keel::TokenId::new("x:refund"))?),
            )]),
            idempotency_key: "refund-1".to_string(),
            preconditions: vec![id(keel::ClaimId::new("c_cap"))?],
        }],
        inputs: vec![id(keel::SourceId::new("src_order"))?],
        allow_quarantined: Vec::new(),
    };
    let receipt = keel
        .submit_draft(draft)
        .await
        .map_err(|err| err.to_string())?;
    if receipt.status != Status::Verified {
        return Err(format!("refund status {}", label(receipt.status)));
    }
    if exec.calls.load(Ordering::Relaxed) != 1 {
        return Err("executor count".to_string());
    }
    let shown = receipt.rendered_text.ok_or("rendered")?;
    if !shown.contains("$15.00") {
        return Err("rounded amount".to_string());
    }
    Ok(())
}

fn refund_fn() -> keel::RegisteredFunction {
    keel::RegisteredFunction {
        positional: vec!["total".to_string()],
        named: vec!["rate".to_string()],
        call: Arc::new(|args| {
            let total = args.positional.first().ok_or("total")?;
            let rate = args.named.get("rate").ok_or("rate")?;
            Ok(Quantity::new(&total.value * &rate.value, "USD"))
        }),
    }
}

fn number_claim(id_text: &str, text: &str) -> Result<Claim, String> {
    Ok(Claim {
        claim_id: id(keel::ClaimId::new(id_text))?,
        kind: ClaimKind::Number,
        text: text.to_string(),
        premises: Vec::new(),
        policy_ref: None,
    })
}

fn computed_claim(id_text: &str, text: &str) -> Result<Claim, String> {
    Ok(Claim {
        claim_id: id(keel::ClaimId::new(id_text))?,
        kind: ClaimKind::Computed,
        text: text.to_string(),
        premises: Vec::new(),
        policy_ref: Some(id(PolicyRef::new("clause_refund"))?),
    })
}

fn inference_claim(id_text: &str, text: &str) -> Result<Claim, String> {
    Ok(Claim {
        claim_id: id(keel::ClaimId::new(id_text))?,
        kind: ClaimKind::Inference,
        text: text.to_string(),
        premises: vec![
            id(keel::ClaimId::new("c_refund"))?,
            id(keel::ClaimId::new("c_total"))?,
        ],
        policy_ref: Some(id(PolicyRef::new("clause_cap"))?),
    })
}

fn id<T>(result: Result<T, keel::IdError>) -> Result<T, String> {
    result.map_err(|_| "id".to_string())
}

fn sentences(text: &str) -> Vec<String> {
    text.split_inclusive('.').map(str::to_string).collect()
}

fn label(status: Status) -> &'static str {
    match status {
        Status::Verified => "verified",
        Status::Rejected => "rejected",
        Status::NeedsReview => "needs_review",
        _ => "unknown",
    }
}

fn policy(key: &SigningKey) -> Result<Policy, String> {
    let mut intents = BTreeMap::new();
    intents.insert(
        "refund".to_string(),
        IntentRule {
            required_fields: vec!["total".to_string()],
            required_clauses: vec!["clause_refund".to_string(), "clause_cap".to_string()],
            allow_empty_evidence: false,
            ban_quantities: false,
            ban_actions: false,
        },
    );
    let mut fields = BTreeMap::new();
    fields.insert("total".to_string(), money());
    fields.insert("currency".to_string(), money());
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
        policy_id: "refund".to_string(),
        intents,
        formulas: vec![FormulaRule {
            policy_ref: "clause_refund".to_string(),
            function: "refund_amount".to_string(),
            field: "currency".to_string(),
            constants: BTreeMap::from([("rate".to_string(), "0.15".to_string())]),
            tests: vec![FormulaTest {
                positional: vec!["100".to_string()],
                expected: "15".to_string(),
            }],
        }],
        inferences: vec![InferenceRule {
            policy_ref: "clause_cap".to_string(),
            mode: "formal".to_string(),
            invariant: Some("refund_le_total".to_string()),
        }],
        actions: vec![ActionRule {
            tool: "refund".to_string(),
            mode: ActionMode::DraftOnly,
            lock_scope: vec!["amount".to_string()],
            min_tier: "verified".to_string(),
            required_clauses: vec!["clause_cap".to_string()],
            ..ActionRule::default()
        }],
        fields,
        tools,
        limits: Limits {
            retry_n: 3,
            quarantine_k: 2,
            circuit_window: 100,
            circuit_reject_rate: 0.9,
            lock_timeout_ms: 1_000,
            agent_fail_rate: 0.9,
            stricter_retry_n: 1,
        },
        approval: None,
    };
    policy.sign(key).map_err(|_| "sign".to_string())?;
    Ok(policy)
}

fn money() -> FieldRule {
    FieldRule {
        precision: 2,
        unit: "USD".to_string(),
        volatile: false,
        shelf_life_ms: None,
        locale: None,
        scale_log10: None,
        accounting: false,
    }
}
