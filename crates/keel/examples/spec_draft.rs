//! Live combinations of the spec refund draft.
//!
//! Each row is a real `submit_draft` or `register_source` call.
//! The decider is scripted. The executor only counts calls. No payment system runs.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;
use ed25519_dalek::SigningKey;
use keel::{
    ActionMode, ActionRequest, ActionRule, Claim, ClaimKind, Decider, Draft, Executor, Expression,
    FieldId, FieldRule, FormulaRule, FormulaTest, InferenceRule, IntentRule, InvariantChecker,
    Keel, Limits, MemoryStore, Policy, PolicyRef, Quantity, RawBody, RawSource, ReasonCode,
    RejectingChecker, ScriptedDecider, Status, ToolRule, TrustTier, Verifier,
};
use serde_json::{Value, json};

struct Calls(AtomicU64);

#[async_trait]
impl Executor for Calls {
    async fn execute(
        &self,
        _action: &str,
        _params: &BTreeMap<String, String>,
    ) -> Result<String, String> {
        self.0.fetch_add(1, Ordering::Relaxed);
        Ok("recorded".to_string())
    }
}

struct Cap;

impl InvariantChecker for Cap {
    fn check(&self, invariant: &str, values: &[Quantity]) -> Result<(), String> {
        if invariant != "refund_le_total" {
            return Err("unknown invariant".to_string());
        }
        let (Some(refund), Some(total)) = (values.first(), values.get(1)) else {
            return Err("missing values".to_string());
        };
        if refund.value <= total.value {
            Ok(())
        } else {
            Err("exceeds".to_string())
        }
    }
}

struct Row {
    name: String,
    status: String,
    calls: u64,
    detail: String,
}

#[tokio::main]
async fn main() {
    if let Err(err) = run().await {
        eprintln!("{err}");
        std::process::exit(1);
    }
}

async fn run() -> Result<(), String> {
    let key = SigningKey::from_bytes(&[6u8; 32]);
    let policy = policy(&key)?;
    let mut rows = Vec::new();

    rows.push(
        refund_row(
            &policy,
            &key,
            "grouped 4,201,887 at 0.15",
            "4,201,887",
            true,
        )
        .await?,
    );
    rows.push(refund_row(&policy, &key, "plain digits 4201887", "4201887", true).await?);
    rows.push(
        refund_row(
            &policy,
            &key,
            "english words for the same total",
            "four million two hundred one thousand eight hundred eighty-seven",
            true,
        )
        .await?,
    );
    rows.push(same_value(&policy, &key).await?);
    rows.push(gap_row(&policy, &key).await?);
    rows.push(raw_digit_row(&policy, &key).await?);
    rows.push(bad_rate_row(&policy, &key).await?);
    rows.push(swapped_token_row(&policy, &key).await?);
    rows.push(contradicted_fact(&policy, &key).await?);
    rows.push(provisional_action(&policy, &key).await?);
    rows.push(
        register_row(
            &policy,
            &key,
            "4.200 with no locale",
            json!({"total": "4.200"}),
        )
        .await?,
    );
    rows.push(eu_row(&policy, &key).await?);
    rows.push(percent_row(&policy, &key).await?);
    rows.push(scale_row(&policy, &key).await?);
    rows.push(exceeds_row(&policy, &key).await?);
    rows.push(replay_row(&policy, &key).await?);
    rows.push(missing_field(&policy, &key).await?);

    println!(
        "{:<36} {:<10} {:>5}  result",
        "combination", "status", "exec"
    );
    for row in &rows {
        println!(
            "{:<36} {:<10} {:>5}  {}",
            row.name, row.status, row.calls, row.detail
        );
    }
    let verified = rows.iter().filter(|row| row.status == "verified").count();
    let registered = rows.iter().filter(|row| row.status == "registered").count();
    let rejected = rows.iter().filter(|row| row.status == "rejected").count();
    let errors = rows.iter().filter(|row| row.status == "error").count();
    println!();
    println!("{verified} verified, {rejected} rejected, {errors} register errors");
    println!("{registered} registered");
    Ok(())
}

async fn refund_row(
    policy: &Policy,
    key: &SigningKey,
    name: &str,
    total: &str,
    action: bool,
) -> Result<Row, String> {
    let (keel, calls) = open(
        policy,
        key,
        Arc::new(ScriptedDecider::permissive()),
        Arc::new(RejectingChecker),
    )?;
    let token = match register(
        &keel,
        "src_total",
        json!({"total": total}),
        TrustTier::Authoritative,
    )
    .await
    {
        Ok(token) => token,
        Err(err) => {
            return Ok(Row {
                name: name.to_string(),
                status: "error".to_string(),
                calls: 0,
                detail: err,
            });
        }
    };
    let text =
        format!("Your order total was {{{{{token}}}}}, so a refund of {{{{x:01}}}} applies.");
    let claims = vec![
        claim(
            "c_total",
            ClaimKind::Number,
            &format!("Your order total was {{{{{token}}}}}, so"),
        )?,
        claim(
            "c_refund",
            ClaimKind::Computed,
            "a refund of {{x:01}} applies.",
        )?,
    ];
    let draft = refund_draft(
        "d_refund",
        &text,
        claims,
        &token,
        "0.15",
        "policy_refunds#clause_4",
        action,
    )?;
    finish(name, &keel, draft, &calls).await
}

async fn same_value(policy: &Policy, key: &SigningKey) -> Result<Row, String> {
    let (keel, calls) = open(
        policy,
        key,
        Arc::new(ScriptedDecider::permissive()),
        Arc::new(RejectingChecker),
    )?;
    let grouped = value_of(&keel, "src_g", "4,201,887").await?;
    let digits = value_of(&keel, "src_d", "4201887").await?;
    let words = value_of(
        &keel,
        "src_w",
        "four million two hundred one thousand eight hundred eighty-seven",
    )
    .await?;
    let equal = grouped == digits && digits == words;
    Ok(Row {
        name: "grouped, digits, and words".to_string(),
        status: if equal {
            "registered".to_string()
        } else {
            "rejected".to_string()
        },
        calls: calls.0.load(Ordering::Relaxed),
        detail: format!("{grouped} | {digits} | {words}"),
    })
}

async fn gap_row(policy: &Policy, key: &SigningKey) -> Result<Row, String> {
    let (keel, calls) = open(
        policy,
        key,
        Arc::new(ScriptedDecider::permissive()),
        Arc::new(RejectingChecker),
    )?;
    let token = register(
        &keel,
        "src_gap",
        json!({"total": "4,201,887"}),
        TrustTier::Authoritative,
    )
    .await?;
    let text =
        format!("Your order total was {{{{{token}}}}}, so a refund of {{{{x:01}}}} applies.");
    let claims = vec![
        claim(
            "c_011",
            ClaimKind::Number,
            &format!("Your order total was {{{{{token}}}}}"),
        )?,
        claim("c_012", ClaimKind::Computed, "a refund of {{x:01}} applies")?,
    ];
    finish(
        "spec claims leave a gap",
        &keel,
        refund_draft(
            "d_gap",
            &text,
            claims,
            &token,
            "0.15",
            "policy_refunds#clause_4",
            true,
        )?,
        &calls,
    )
    .await
}

async fn raw_digit_row(policy: &Policy, key: &SigningKey) -> Result<Row, String> {
    let (keel, calls) = open(
        policy,
        key,
        Arc::new(ScriptedDecider::permissive()),
        Arc::new(RejectingChecker),
    )?;
    let _ = register(
        &keel,
        "src_raw",
        json!({"total": "4,201,887"}),
        TrustTier::Authoritative,
    )
    .await?;
    let text = "The total is 4201887.".to_string();
    let draft = bare(
        "d_raw",
        &text,
        vec![claim("c_raw", ClaimKind::Fact, &text)?],
        true,
    )?;
    finish("raw digits in the sentence", &keel, draft, &calls).await
}

async fn bad_rate_row(policy: &Policy, key: &SigningKey) -> Result<Row, String> {
    let (keel, calls) = open(
        policy,
        key,
        Arc::new(ScriptedDecider::permissive()),
        Arc::new(RejectingChecker),
    )?;
    let token = register(
        &keel,
        "src_rate",
        json!({"total": "100"}),
        TrustTier::Authoritative,
    )
    .await?;
    let text =
        format!("Your order total was {{{{{token}}}}}, so a refund of {{{{x:01}}}} applies.");
    let claims = vec![
        claim(
            "c_total",
            ClaimKind::Number,
            &format!("Your order total was {{{{{token}}}}}, so"),
        )?,
        claim(
            "c_refund",
            ClaimKind::Computed,
            "a refund of {{x:01}} applies.",
        )?,
    ];
    finish(
        "rate 0.20 is not in policy",
        &keel,
        refund_draft(
            "d_rate",
            &text,
            claims,
            &token,
            "0.20",
            "policy_refunds#clause_4",
            true,
        )?,
        &calls,
    )
    .await
}

async fn swapped_token_row(policy: &Policy, key: &SigningKey) -> Result<Row, String> {
    let (keel, calls) = open(
        policy,
        key,
        Arc::new(ScriptedDecider::permissive()),
        Arc::new(RejectingChecker),
    )?;
    let _ = register(
        &keel,
        "src_swap",
        json!({"total": "4,201,887"}),
        TrustTier::Authoritative,
    )
    .await?;
    let text = "Your order total was {{n:deadbeefdeadbeef}}.".to_string();
    let draft = bare(
        "d_swap",
        &text,
        vec![claim("c_swap", ClaimKind::Number, &text)?],
        true,
    )?;
    finish("swapped token id", &keel, draft, &calls).await
}

async fn contradicted_fact(policy: &Policy, key: &SigningKey) -> Result<Row, String> {
    let decider = ScriptedDecider::permissive().with("paraphrase", "contradicted");
    let (keel, calls) = open(policy, key, Arc::new(decider), Arc::new(RejectingChecker))?;
    let _ = register(
        &keel,
        "src_fact",
        json!({"total": "4,201,887"}),
        TrustTier::Authoritative,
    )
    .await?;
    let text = "The total is disputed.".to_string();
    let draft = bare(
        "d_fact",
        &text,
        vec![claim("c_fact", ClaimKind::Fact, &text)?],
        true,
    )?;
    finish("fact, decider says contradicted", &keel, draft, &calls).await
}

async fn provisional_action(policy: &Policy, key: &SigningKey) -> Result<Row, String> {
    let (keel, calls) = open(
        policy,
        key,
        Arc::new(ScriptedDecider::permissive()),
        Arc::new(RejectingChecker),
    )?;
    let token = register(
        &keel,
        "src_prov",
        json!({"total": "80"}),
        TrustTier::Provisional,
    )
    .await?;
    let text = format!("The order total is {{{{{token}}}}}.");
    let draft = bare(
        "d_prov",
        &text,
        vec![claim("c_prov", ClaimKind::Number, &text)?],
        true,
    )?;
    finish("provisional source, refund action", &keel, draft, &calls).await
}

async fn register_row(
    policy: &Policy,
    key: &SigningKey,
    name: &str,
    body: Value,
) -> Result<Row, String> {
    let (keel, calls) = open(
        policy,
        key,
        Arc::new(ScriptedDecider::permissive()),
        Arc::new(RejectingChecker),
    )?;
    match register(&keel, "src_bad", body, TrustTier::Authoritative).await {
        Ok(token) => Ok(Row {
            name: name.to_string(),
            status: "verified".to_string(),
            calls: calls.0.load(Ordering::Relaxed),
            detail: token,
        }),
        Err(err) => Ok(Row {
            name: name.to_string(),
            status: "error".to_string(),
            calls: 0,
            detail: err,
        }),
    }
}

async fn eu_row(policy: &Policy, key: &SigningKey) -> Result<Row, String> {
    let mut local = policy.clone();
    local.fields.get_mut("total").ok_or("total")?.locale = Some("eu".to_string());
    local.sign(key).map_err(|_| "sign".to_string())?;
    let (keel, calls) = open(
        &local,
        key,
        Arc::new(ScriptedDecider::permissive()),
        Arc::new(RejectingChecker),
    )?;
    let token = register(
        &keel,
        "src_eu",
        json!({"total": "4.200"}),
        TrustTier::Authoritative,
    )
    .await?;
    let text = format!("The order total is {{{{{token}}}}}.");
    finish(
        "4.200 with eu locale",
        &keel,
        bare(
            "d_eu",
            &text,
            vec![claim("c_eu", ClaimKind::Number, &text)?],
            false,
        )?,
        &calls,
    )
    .await
}

async fn percent_row(policy: &Policy, key: &SigningKey) -> Result<Row, String> {
    let mut local = policy.clone();
    local
        .intents
        .get_mut("refund")
        .ok_or("intent")?
        .required_fields
        .clear();
    local.sign(key).map_err(|_| "sign".to_string())?;
    let (keel, calls) = open(
        &local,
        key,
        Arc::new(ScriptedDecider::permissive()),
        Arc::new(RejectingChecker),
    )?;
    let stored = keel
        .register_source(source(
            "src_pct",
            json!({"rate": "15%"}),
            TrustTier::Authoritative,
        ))
        .await
        .map_err(|err| err.to_string())?;
    let number = stored.numbers.first().ok_or("rate")?;
    let token = &number.token_id;
    let text = format!("The rate is {{{{{token}}}}}.");
    let draft = bare(
        "d_pct",
        &text,
        vec![claim("c_pct", ClaimKind::Number, &text)?],
        false,
    )?;
    finish("15% is a percent", &keel, draft, &calls).await
}

async fn scale_row(policy: &Policy, key: &SigningKey) -> Result<Row, String> {
    register_row(policy, key, "4.2K with no scale", json!({"total": "4.2K"})).await
}

async fn exceeds_row(policy: &Policy, key: &SigningKey) -> Result<Row, String> {
    let (keel, calls) = open(
        policy,
        key,
        Arc::new(ScriptedDecider::permissive()),
        Arc::new(Cap),
    )?;
    let token = register(
        &keel,
        "src_big",
        json!({"total": "100"}),
        TrustTier::Authoritative,
    )
    .await?;
    let text = format!(
        "The order total is {{{{{token}}}}}. The refund is {{{{x:big}}}}. The refund does not exceed the order total."
    );
    let parts = sentences(&text);
    let claims = vec![
        claim(
            "c_total",
            ClaimKind::Number,
            parts.first().ok_or("sentence")?,
        )?,
        claim(
            "c_refund",
            ClaimKind::Computed,
            parts.get(1).ok_or("sentence")?,
        )?,
        inference("c_cap", parts.get(2).ok_or("sentence")?)?,
    ];
    let mut draft = refund_draft("d_big", &text, claims, &token, "2", "clause_double", true)?;
    draft.actions[0].preconditions = vec![id(keel::ClaimId::new("c_cap"))?];
    finish("refund is twice the total", &keel, draft, &calls).await
}

async fn replay_row(policy: &Policy, key: &SigningKey) -> Result<Row, String> {
    let (keel, calls) = open(
        policy,
        key,
        Arc::new(ScriptedDecider::permissive()),
        Arc::new(RejectingChecker),
    )?;
    let token = register(
        &keel,
        "src_replay",
        json!({"total": "100"}),
        TrustTier::Authoritative,
    )
    .await?;
    let text =
        format!("Your order total was {{{{{token}}}}}, so a refund of {{{{x:01}}}} applies.");
    let claims = vec![
        claim(
            "c_total",
            ClaimKind::Number,
            &format!("Your order total was {{{{{token}}}}}, so"),
        )?,
        claim(
            "c_refund",
            ClaimKind::Computed,
            "a refund of {{x:01}} applies.",
        )?,
    ];
    let first = refund_draft(
        "d_once",
        &text,
        claims.clone(),
        &token,
        "0.15",
        "policy_refunds#clause_4",
        true,
    )?;
    let again = first.clone();
    let mut second = refund_draft(
        "d_twice",
        &text,
        claims,
        &token,
        "0.15",
        "policy_refunds#clause_4",
        true,
    )?;
    second.actions[0].idempotency_key = first.actions[0].idempotency_key.clone();
    let one = keel
        .submit_draft(first)
        .await
        .map_err(|err| err.to_string())?;
    let replay = keel
        .submit_draft(again)
        .await
        .map_err(|err| err.to_string())?;
    let two = keel
        .submit_draft(second)
        .await
        .map_err(|err| err.to_string())?;
    Ok(Row {
        name: "replay, then a second draft id".to_string(),
        status: if one.status == two.status {
            status_name(one.status).to_string()
        } else {
            format!("{} / {}", status_name(one.status), status_name(two.status))
        },
        calls: calls.0.load(Ordering::Relaxed),
        detail: format!(
            "replay {} ; second {}",
            receipt_detail(&replay),
            receipt_detail(&two)
        ),
    })
}

async fn missing_field(policy: &Policy, key: &SigningKey) -> Result<Row, String> {
    let mut local = policy.clone();
    local
        .intents
        .get_mut("refund")
        .ok_or("intent")?
        .required_fields = vec!["tax".to_string()];
    local.sign(key).map_err(|_| "sign".to_string())?;
    let (keel, calls) = open(
        &local,
        key,
        Arc::new(ScriptedDecider::permissive()),
        Arc::new(RejectingChecker),
    )?;
    let token = register(
        &keel,
        "src_tax",
        json!({"total": "100"}),
        TrustTier::Authoritative,
    )
    .await?;
    let text = format!("The order total is {{{{{token}}}}}.");
    finish(
        "required field tax is absent",
        &keel,
        bare(
            "d_tax",
            &text,
            vec![claim("c_tax", ClaimKind::Number, &text)?],
            false,
        )?,
        &calls,
    )
    .await
}

async fn finish(name: &str, keel: &Keel, draft: Draft, calls: &Calls) -> Result<Row, String> {
    let receipt = keel
        .submit_draft(draft)
        .await
        .map_err(|err| err.to_string())?;
    Ok(Row {
        name: name.to_string(),
        status: status_name(receipt.status).to_string(),
        calls: calls.0.load(Ordering::Relaxed),
        detail: receipt_detail(&receipt),
    })
}

fn receipt_detail(receipt: &keel::Receipt) -> String {
    if let Some(text) = &receipt.rendered_text {
        return text.clone();
    }
    let failed = receipt
        .claims
        .iter()
        .flat_map(|claim| claim.checks.iter())
        .find(|check| check.result == "fail")
        .map(|check| check.check_type.as_str());
    let feedback = match receipt.feedback.first() {
        Some(item) => format!("{}: {}", code_name(item.reason_code), item.detail),
        None => status_name(receipt.status).to_string(),
    };
    let mut detail = match failed {
        Some(name) => format!("{feedback}; {name}"),
        None => feedback,
    };
    if let Some(note) = decider_note(receipt) {
        detail = format!("{detail}; {note}");
    }
    detail
}

fn decider_note(receipt: &keel::Receipt) -> Option<String> {
    let check = receipt
        .claims
        .iter()
        .filter(|claim| claim.verdict != keel::Verdict::Grounded)
        .flat_map(|claim| claim.checks.iter())
        .find(|check| check.choice.is_some())?;
    let model = check.model.as_deref()?;
    let choice = check.choice.as_deref()?;
    Some(format!("model {model}; choice {choice}"))
}

fn code_name(code: ReasonCode) -> String {
    match serde_json::to_value(code) {
        Ok(Value::String(name)) => name,
        _ => "reason".to_string(),
    }
}

fn status_name(status: Status) -> &'static str {
    match status {
        Status::Verified => "verified",
        Status::Rejected => "rejected",
        Status::NeedsReview => "needs_review",
        _ => "unknown",
    }
}

fn open(
    policy: &Policy,
    key: &SigningKey,
    decider: Arc<dyn Decider>,
    checker: Arc<dyn InvariantChecker>,
) -> Result<(Keel, Arc<Calls>), String> {
    let calls = Arc::new(Calls(AtomicU64::new(0)));
    let keel = Keel::builder()
        .store(Arc::new(MemoryStore::default()))
        .decider(decider)
        .policy(policy.clone(), key.verifying_key())
        .function("refund_amount", refund_fn())
        .executor("refund", Arc::clone(&calls) as Arc<dyn Executor>)
        .checker(checker)
        .build()
        .map_err(|err| err.to_string())?;
    Ok((keel, calls))
}

async fn register(
    keel: &Keel,
    source_id: &str,
    body: Value,
    tier: TrustTier,
) -> Result<String, String> {
    let stored = keel
        .register_source(source(source_id, body, tier))
        .await
        .map_err(|err| err.to_string())?;
    stored
        .numbers
        .first()
        .map(|number| number.token_id.clone())
        .ok_or_else(|| "no number".to_string())
}

async fn value_of(keel: &Keel, source_id: &str, total: &str) -> Result<String, String> {
    let stored = keel
        .register_source(source(
            source_id,
            json!({"total": total}),
            TrustTier::Authoritative,
        ))
        .await
        .map_err(|err| err.to_string())?;
    let number = stored.numbers.first().ok_or("no number")?;
    Ok(format!("{}/{}", number.numer, number.denom))
}

fn source(source_id: &str, body: Value, tier: TrustTier) -> RawSource {
    RawSource {
        source_id: Some(source_id.to_string()),
        adapter_id: "json".to_string(),
        adapter_version: "1".to_string(),
        trust_tier: tier,
        floor_tier: Some(tier),
        citable: true,
        retrieved_at_ms: Some(1),
        origins: Vec::new(),
        body: RawBody::Json(body),
    }
}

fn refund_draft(
    draft_id: &str,
    text: &str,
    claims: Vec<Claim>,
    token: &str,
    rate: &str,
    policy_ref: &str,
    action: bool,
) -> Result<Draft, String> {
    let mut expressions = BTreeMap::new();
    let key = if policy_ref == "clause_double" {
        "x:big"
    } else {
        "x:01"
    };
    expressions.insert(
        key.to_string(),
        Expression {
            formula: format!("refund_amount({{{{{token}}}}}, rate={rate})"),
            policy_ref: id(PolicyRef::new(policy_ref))?,
            field: id(FieldId::new("currency"))?,
        },
    );
    let mut draft = bare(draft_id, text, claims, action)?;
    draft.expressions = expressions;
    Ok(draft)
}

fn bare(draft_id: &str, text: &str, claims: Vec<Claim>, action: bool) -> Result<Draft, String> {
    let actions = if action {
        vec![ActionRequest {
            type_name: "refund".to_string(),
            params: BTreeMap::from([(
                "amount".to_string(),
                keel::ActionParam::Token(id(keel::TokenId::new("x:01"))?),
            )]),
            idempotency_key: format!("{draft_id}_refund"),
            preconditions: Vec::new(),
        }]
    } else {
        Vec::new()
    };
    Ok(Draft {
        draft_id: id(keel::DraftId::new(draft_id))?,
        agent_id: id(keel::AgentId::new("support_bot_2"))?,
        session_id: id(keel::SessionId::new("s_9041"))?,
        parent_agent_id: Some(id(keel::AgentId::new("orchestrator_1"))?),
        intent: id(keel::IntentId::new("refund"))?,
        text: text.to_string(),
        claims,
        expressions: BTreeMap::new(),
        actions,
        inputs: vec![id(keel::SourceId::new(match draft_id {
            "d_refund" => "src_total",
            "d_gap" => "src_gap",
            "d_raw" => "src_raw",
            "d_rate" => "src_rate",
            "d_swap" => "src_swap",
            "d_fact" => "src_fact",
            "d_prov" => "src_prov",
            "d_eu" => "src_eu",
            "d_pct" => "src_pct",
            "d_big" => "src_big",
            "d_once" | "d_twice" => "src_replay",
            "d_tax" => "src_tax",
            _ => "src_total",
        }))?],
        allow_quarantined: Vec::new(),
    })
}

fn claim(id_text: &str, kind: ClaimKind, text: &str) -> Result<Claim, String> {
    Ok(Claim {
        claim_id: id(keel::ClaimId::new(id_text))?,
        kind,
        text: text.to_string(),
        premises: Vec::new(),
        policy_ref: None,
    })
}

fn inference(id_text: &str, text: &str) -> Result<Claim, String> {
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

fn sentences(text: &str) -> Vec<String> {
    text.split_inclusive('.').map(str::to_string).collect()
}

fn id<T>(result: Result<T, keel::IdError>) -> Result<T, String> {
    result.map_err(|_| "id".to_string())
}

fn refund_fn() -> keel::RegisteredFunction {
    keel::RegisteredFunction {
        positional: vec!["total".to_string()],
        named: vec!["rate".to_string()],
        call: Arc::new(|args| {
            let total = args.positional.first().ok_or("total")?;
            let rate = args.named.get("rate").ok_or("rate")?;
            Ok(Quantity::new(&total.value * &rate.value, "1"))
        }),
    }
}

fn policy(key: &SigningKey) -> Result<Policy, String> {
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
    fields.insert("total".to_string(), field(0, "1"));
    fields.insert("currency".to_string(), field(2, "1"));
    fields.insert("rate".to_string(), field(0, "percent"));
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
        policy_id: "policy_refunds".to_string(),
        intents,
        formulas: vec![
            FormulaRule {
                policy_ref: "policy_refunds#clause_4".to_string(),
                function: "refund_amount".to_string(),
                field: "currency".to_string(),
                constants: BTreeMap::from([("rate".to_string(), "0.15".to_string())]),
                tests: vec![FormulaTest {
                    positional: vec!["4201887".to_string()],
                    expected: "630283.05".to_string(),
                }],
            },
            FormulaRule {
                policy_ref: "clause_double".to_string(),
                function: "refund_amount".to_string(),
                field: "currency".to_string(),
                constants: BTreeMap::from([("rate".to_string(), "2".to_string())]),
                tests: vec![FormulaTest {
                    positional: vec!["10".to_string()],
                    expected: "20".to_string(),
                }],
            },
        ],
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

fn field(precision: u32, unit: &str) -> FieldRule {
    FieldRule {
        precision,
        unit: unit.to_string(),
        volatile: false,
        shelf_life_ms: None,
        locale: None,
        scale_log10: None,
        accounting: false,
    }
}
