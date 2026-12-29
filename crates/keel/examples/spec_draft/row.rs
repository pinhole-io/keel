use super::refund::{inference, source};
use super::*;

pub(crate) async fn register_row(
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

pub(crate) async fn eu_row(policy: &Policy, key: &SigningKey) -> Result<Row, String> {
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

pub(crate) async fn percent_row(policy: &Policy, key: &SigningKey) -> Result<Row, String> {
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

pub(crate) async fn scale_row(policy: &Policy, key: &SigningKey) -> Result<Row, String> {
    register_row(policy, key, "4.2K with no scale", json!({"total": "4.2K"})).await
}

pub(crate) async fn exceeds_row(policy: &Policy, key: &SigningKey) -> Result<Row, String> {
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

pub(crate) async fn replay_row(policy: &Policy, key: &SigningKey) -> Result<Row, String> {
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

pub(crate) async fn missing_field(policy: &Policy, key: &SigningKey) -> Result<Row, String> {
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

pub(crate) async fn finish(
    name: &str,
    keel: &Keel,
    draft: Draft,
    calls: &Calls,
) -> Result<Row, String> {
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

pub(crate) fn receipt_detail(receipt: &keel::Receipt) -> String {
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

pub(crate) fn decider_note(receipt: &keel::Receipt) -> Option<String> {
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

pub(crate) fn code_name(code: ReasonCode) -> String {
    match serde_json::to_value(code) {
        Ok(Value::String(name)) => name,
        _ => "reason".to_string(),
    }
}

pub(crate) fn status_name(status: Status) -> &'static str {
    match status {
        Status::Verified => "verified",
        Status::Rejected => "rejected",
        Status::NeedsReview => "needs_review",
        _ => "unknown",
    }
}

pub(crate) fn sentences(text: &str) -> Vec<String> {
    text.split_inclusive('.').map(str::to_string).collect()
}

pub(crate) fn id<T>(result: Result<T, keel::IdError>) -> Result<T, String> {
    result.map_err(|_| "id".to_string())
}
