//! Ops fixture. One per-call action, a lease, a volatile refresh, and an idempotent replay.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;
use ed25519_dalek::SigningKey;
use keel::{
    ActionMode, ActionRequest, ActionRule, Claim, ClaimKind, Draft, Executor, FieldRule,
    IntentRule, Keel, Limits, MemoryStore, Policy, ProposedCall, RawBody, RawSource,
    ScriptedDecider, Status, ToolRule, TrustTier, Verifier, VolatileRead, json_refresh,
};
use serde_json::json;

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
        Ok("started".to_string())
    }
}

struct SameValue;

#[async_trait]
impl VolatileRead for SameValue {
    async fn refresh(&self, source_id: &str, field: &str) -> Result<Option<RawSource>, String> {
        Ok(Some(json_refresh(source_id, field, json!("7"))))
    }
}

#[tokio::main]
async fn main() {
    if let Err(err) = run().await {
        eprintln!("{err}");
        std::process::exit(1);
    }
    println!("ops ok");
}

async fn run() -> Result<(), String> {
    let exec = Arc::new(CountingExecutor {
        calls: AtomicU64::new(0),
    });
    let key = SigningKey::from_bytes(&[5u8; 32]);
    let keel = Keel::builder()
        .store(Arc::new(MemoryStore::default()))
        .decider(Arc::new(ScriptedDecider::permissive()))
        .policy(policy(&key)?, key.verifying_key())
        .executor("deploy", Arc::clone(&exec) as Arc<dyn Executor>)
        .refresh(Arc::new(SameValue))
        .build()
        .map_err(|err| err.to_string())?;
    let stored = keel
        .register_source(RawSource {
            source_id: Some("src_gen".to_string()),
            adapter_id: "json".to_string(),
            adapter_version: "1".to_string(),
            trust_tier: TrustTier::Authoritative,
            floor_tier: Some(TrustTier::Authoritative),
            citable: true,
            retrieved_at_ms: Some(1),
            origins: Vec::new(),
            body: RawBody::Json(json!({ "generation": "7" })),
        })
        .await
        .map_err(|err| err.to_string())?;
    let token = stored.numbers.first().ok_or("generation")?.token_id.clone();
    let first = keel
        .before_tool(call("ops_1", &token)?)
        .await
        .map_err(|err| err.to_string())?;
    let second = keel
        .before_tool(call("ops_2", &token)?)
        .await
        .map_err(|err| err.to_string())?;
    let first_status = first.receipt.as_ref().map(|receipt| receipt.status);
    let second_status = second.receipt.as_ref().map(|receipt| receipt.status);
    if first_status != Some(Status::Verified) || second_status != Some(Status::Verified) {
        return Err("deploy was not verified".to_string());
    }
    if exec.calls.load(Ordering::Relaxed) != 1 {
        return Err("idempotent replay called the executor again".to_string());
    }
    Ok(())
}

fn call(draft_id: &str, token: &str) -> Result<ProposedCall, String> {
    let text = format!("The generation is {{{{{token}}}}}.");
    Ok(ProposedCall {
        tool: "deploy".to_string(),
        arguments: serde_json::json!({}),
        session_id: id(keel::SessionId::new("sess"))?,
        agent_id: id(keel::AgentId::new("ops"))?,
        pinned: keel::PinnedContext::default(),
        draft: Some(Draft {
            draft_id: id(keel::DraftId::new(draft_id))?,
            agent_id: id(keel::AgentId::new("ops"))?,
            session_id: id(keel::SessionId::new("sess"))?,
            parent_agent_id: None,
            intent: id(keel::IntentId::new("deploy"))?,
            text: text.clone(),
            claims: vec![Claim {
                claim_id: id(keel::ClaimId::new("c1"))?,
                kind: ClaimKind::Number,
                text,
                premises: Vec::new(),
                policy_ref: None,
            }],
            expressions: BTreeMap::new(),
            actions: vec![ActionRequest {
                type_name: "deploy".to_string(),
                params: BTreeMap::from([(
                    "generation".to_string(),
                    keel::ActionParam::Token(id(keel::TokenId::new(token))?),
                )]),
                idempotency_key: "deploy-1".to_string(),
                preconditions: vec![id(keel::ClaimId::new("c1"))?],
            }],
            inputs: vec![id(keel::SourceId::new("src_gen"))?],
            allow_quarantined: Vec::new(),
        }),
    })
}

fn id<T>(result: Result<T, keel::IdError>) -> Result<T, String> {
    result.map_err(|_| "id".to_string())
}

fn policy(key: &SigningKey) -> Result<Policy, String> {
    let mut intents = BTreeMap::new();
    intents.insert(
        "deploy".to_string(),
        IntentRule {
            required_fields: vec!["generation".to_string()],
            required_clauses: Vec::new(),
            allow_empty_evidence: false,
            ban_quantities: false,
            ban_actions: false,
        },
    );
    let mut fields = BTreeMap::new();
    fields.insert(
        "generation".to_string(),
        FieldRule {
            precision: 0,
            unit: "1".to_string(),
            volatile: true,
            shelf_life_ms: None,
            locale: None,
            scale_log10: None,
            accounting: false,
        },
    );
    let mut tools = BTreeMap::new();
    tools.insert(
        "deploy".to_string(),
        ToolRule {
            tier: "authoritative".to_string(),
            gated: true,
            mode: ActionMode::PerCall,
        },
    );
    let mut policy = Policy {
        policy_id: "ops".to_string(),
        intents,
        formulas: Vec::new(),
        inferences: Vec::new(),
        actions: vec![ActionRule {
            tool: "deploy".to_string(),
            mode: ActionMode::PerCall,
            lock_scope: vec!["generation".to_string()],
            min_tier: "verified".to_string(),
            required_clauses: Vec::new(),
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
