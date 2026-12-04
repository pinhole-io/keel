//! Books fixture. JSON rows and the number lane. No executor and no live model.

use std::collections::BTreeMap;
use std::sync::Arc;

use ed25519_dalek::SigningKey;
use keel::{
    Claim, ClaimKind, Draft, FieldRule, IntentRule, Keel, Limits, MemoryStore, Policy, RawBody,
    RawSource, ScriptedDecider, Status, TrustTier, Verifier,
};
use serde_json::json;

#[tokio::main]
async fn main() {
    if let Err(err) = run().await {
        eprintln!("{err}");
        std::process::exit(1);
    }
    println!("books ok");
}

async fn run() -> Result<(), String> {
    let key = SigningKey::from_bytes(&[3u8; 32]);
    let keel = Keel::builder()
        .store(Arc::new(MemoryStore::default()))
        .decider(Arc::new(ScriptedDecider::permissive()))
        .policy(policy(&key)?, key.verifying_key())
        .build()
        .map_err(|err| err.to_string())?;
    let stored = keel
        .register_source(RawSource {
            source_id: Some("src_books".to_string()),
            adapter_id: "json".to_string(),
            adapter_version: "1".to_string(),
            trust_tier: TrustTier::Authoritative,
            floor_tier: Some(TrustTier::Authoritative),
            citable: true,
            retrieved_at_ms: Some(1),
            origins: Vec::new(),
            body: RawBody::Json(json!([{ "amount": "12.50" }, { "amount": "7.50" }])),
        })
        .await
        .map_err(|err| err.to_string())?;
    if stored.numbers.len() != 2 {
        return Err("expected two amounts".to_string());
    }
    let first = &stored.numbers[0].token_id;
    let second = &stored.numbers[1].token_id;
    let text =
        format!("The first amount is {{{{{first}}}}}. The second amount is {{{{{second}}}}}.");
    let draft = Draft {
        draft_id: keel::DraftId::new("books_1").map_err(|_| "id")?,
        agent_id: keel::AgentId::new("books").map_err(|_| "id")?,
        session_id: keel::SessionId::new("sess").map_err(|_| "id")?,
        parent_agent_id: None,
        intent: keel::IntentId::new("books").map_err(|_| "id")?,
        text: text.clone(),
        claims: vec![
            claim("c1", &sentence(&text, 0)?)?,
            claim("c2", &sentence(&text, 1)?)?,
        ],
        expressions: BTreeMap::new(),
        actions: Vec::new(),
        inputs: vec![keel::SourceId::new("src_books").map_err(|_| "id")?],
        allow_quarantined: Vec::new(),
    };
    let receipt = keel
        .submit_draft(draft)
        .await
        .map_err(|err| err.to_string())?;
    if receipt.status != Status::Verified {
        return Err(format!("books status {}", status(&receipt.status)));
    }
    Ok(())
}

fn claim(id: &str, text: &str) -> Result<Claim, String> {
    Ok(Claim {
        claim_id: keel::ClaimId::new(id).map_err(|_| "id".to_string())?,
        kind: ClaimKind::Number,
        text: text.to_string(),
        premises: Vec::new(),
        policy_ref: None,
    })
}

fn sentence(text: &str, index: usize) -> Result<String, String> {
    let parts: Vec<_> = text.split_inclusive('.').map(str::to_string).collect();
    parts
        .get(index)
        .cloned()
        .ok_or_else(|| "sentence".to_string())
}

fn status(status: &Status) -> &'static str {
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
        "books".to_string(),
        IntentRule {
            required_fields: vec!["amount".to_string()],
            required_clauses: Vec::new(),
            allow_empty_evidence: false,
            ban_quantities: false,
            ban_actions: true,
        },
    );
    let mut fields = BTreeMap::new();
    fields.insert(
        "amount".to_string(),
        FieldRule {
            precision: 2,
            unit: "USD".to_string(),
            volatile: false,
            shelf_life_ms: None,
            locale: None,
            scale_log10: None,
            accounting: false,
        },
    );
    let mut policy = Policy {
        policy_id: "books".to_string(),
        intents,
        formulas: Vec::new(),
        inferences: Vec::new(),
        actions: Vec::new(),
        fields,
        tools: BTreeMap::new(),
        limits: limits(),
        approval: None,
    };
    policy.sign(key).map_err(|_| "sign".to_string())?;
    Ok(policy)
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
