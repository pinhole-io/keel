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

mod refund;
mod row;

use refund::{
    bare, claim, contradicted_fact, open, policy, provisional_action, refund_draft, register,
    value_of,
};
use row::{
    eu_row, exceeds_row, finish, id, missing_field, percent_row, register_row, replay_row,
    scale_row,
};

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
