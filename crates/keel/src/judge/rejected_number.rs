use super::ask_counter::{ask, record_counters};
use super::source::{citation_in_sources, note};
use super::*;

pub(super) async fn rejected(
    engine: &Engine,
    draft: &Draft,
    policy: &Policy,
    code: ReasonCode,
    detail: &str,
    persist: bool,
) -> Result<Receipt, KeelError> {
    let verification_id = VerificationId::new(format!(
        "v_reject_{}",
        engine
            .seq
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ))
    .map_err(|_| KeelError::Store("id".to_string()))?;
    let issued_at_ms = engine.clock.now_ms();
    let expires_at_ms = engine
        .receipt_ttl_ms
        .map(|ttl| issued_at_ms.saturating_add(i64::try_from(ttl).unwrap_or(0)));
    let receipt = Receipt {
        protocol_version: PROTOCOL_VERSION.to_string(),
        verification_id,
        draft_id: draft.draft_id.clone(),
        policy_id: policy.policy_id.clone(),
        policy_hash: policy.policy_hash().unwrap_or_default(),
        draft_hash: canonical_sha256_hex(draft).unwrap_or_default(),
        normalizer_version: NORMALIZER_VERSION.to_string(),
        issued_at_ms,
        expires_at_ms,
        status: Status::Rejected,
        rendered_text: None,
        render: None,
        claims: Vec::new(),
        actions: Vec::new(),
        feedback: vec![note(None, code, detail)],
        provenance: Provenance {
            depends_on: draft.inputs.clone(),
            parent_receipt_hashes: Vec::new(),
        },
    };
    if persist {
        record_counters(engine, &engine.policy, draft, &[], Status::Rejected).await?;
    }
    Ok(receipt)
}

pub(super) async fn classify_digits(
    engine: &Engine,
    decider: &dyn Decider,
    draft: &Draft,
    sources: &[StoredSource],
    transcripts: &mut Transcripts,
) -> Result<Result<(), Span>, KeelError> {
    for span in raw_digit_spans(&draft.text) {
        let slice = &draft.text[span.start..span.end];
        let answer = ask(
            engine,
            decider,
            transcripts,
            "numeral_class",
            slice,
            &[
                ("quantity", "quantity"),
                ("identifier", "identifier"),
                ("date", "date"),
                ("ordinal", "ordinal"),
                ("version", "version"),
            ],
        )
        .await?;
        let class = if answer.confidence < engine.thresholds.floor("numeral_class") {
            "quantity"
        } else {
            answer.option_id.as_str()
        };
        if class == "quantity" {
            return Ok(Err(span));
        }
        let found = sources.iter().any(|source| source.text.contains(slice));
        if !found {
            return Ok(Err(span));
        }
    }
    Ok(Ok(()))
}

pub(super) async fn classify_reply_numbers(
    engine: &Engine,
    decider: &dyn Decider,
    draft: &Draft,
    sources: &[StoredSource],
    transcripts: &mut Transcripts,
) -> Result<Vec<Span>, KeelError> {
    let scripted = engine.thresholds.model_id == "scripted";
    let mut failed = Vec::new();
    for hit in reply_number_hits(&draft.text) {
        let slice = &draft.text[hit.span.start..hit.span.end];
        if !scripted {
            let sentence = sentence_around(&draft.text, hit.span.start, hit.span.end);
            let data = format!("NUMERAL\n{slice}\nSENTENCE\n{sentence}");
            let _ = ask(
                engine,
                decider,
                transcripts,
                "numeral_class",
                &data,
                &[
                    ("quantity", "quantity"),
                    ("identifier", "identifier"),
                    ("date", "date"),
                    ("ordinal", "ordinal"),
                    ("version", "version"),
                ],
            )
            .await?;
        }
        let grounded = match &hit.citation {
            Some(cite) => citation_in_sources(cite, sources),
            None => number_in_sources(slice, sources),
        };
        if !grounded {
            failed.push(hit.span);
        }
    }
    Ok(failed)
}

pub(super) fn sentence_around(text: &str, start: usize, end: usize) -> String {
    sentence_spans(text)
        .into_iter()
        .find(|(sentence_start, sentence_end)| start >= *sentence_start && end <= *sentence_end)
        .map(|(sentence_start, sentence_end)| text[sentence_start..sentence_end].trim().to_string())
        .unwrap_or_else(|| text[start..end].to_string())
}

pub(super) fn number_in_sources(slice: &str, sources: &[StoredSource]) -> bool {
    if sources
        .iter()
        .any(|source| contains_bounded(&source.text, slice))
    {
        return true;
    }
    let Ok(quantity) = parse_quantity(slice, &ParseHints::default()) else {
        return false;
    };
    sources.iter().any(|source| {
        source
            .numbers
            .iter()
            .any(|number| quantity_of(number).is_some_and(|stored| stored.value == quantity.value))
    })
}

pub(super) fn contains_bounded(text: &str, slice: &str) -> bool {
    if slice.is_empty() {
        return false;
    }
    let mut from = 0;
    while let Some(offset) = text[from..].find(slice) {
        let at = from + offset;
        let before = at == 0 || !text.as_bytes()[at - 1].is_ascii_digit();
        let after_at = at + slice.len();
        let after = after_at >= text.len() || !text.as_bytes()[after_at].is_ascii_digit();
        if before && after {
            return true;
        }
        from = at + 1;
    }
    false
}

pub(super) async fn rejected_quantities(
    engine: &Engine,
    draft: &Draft,
    policy: &Policy,
    spans: &[Span],
    persist: bool,
) -> Result<Receipt, KeelError> {
    let sentences = sentence_spans(&draft.text);
    let mut feedback = Vec::new();
    let mut seen = BTreeSet::new();
    for span in spans {
        let key = sentences
            .iter()
            .find(|(start, end)| span.start >= *start && span.end <= *end)
            .copied()
            .unwrap_or((span.start, span.end));
        if !seen.insert(key) {
            continue;
        }
        feedback.push(note(
            None,
            ReasonCode::RawQuantity,
            &format!("raw quantity at {}..{}", span.start, span.end),
        ));
    }
    rejected_notes(engine, draft, policy, feedback, persist).await
}

pub(super) async fn rejected_notes(
    engine: &Engine,
    draft: &Draft,
    policy: &Policy,
    feedback: Vec<Feedback>,
    persist: bool,
) -> Result<Receipt, KeelError> {
    let verification_id = VerificationId::new(format!(
        "v_reject_{}",
        engine
            .seq
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ))
    .map_err(|_| KeelError::Store("id".to_string()))?;
    let issued_at_ms = engine.clock.now_ms();
    let expires_at_ms = engine
        .receipt_ttl_ms
        .map(|ttl| issued_at_ms.saturating_add(i64::try_from(ttl).unwrap_or(0)));
    let receipt = Receipt {
        protocol_version: PROTOCOL_VERSION.to_string(),
        verification_id,
        draft_id: draft.draft_id.clone(),
        policy_id: policy.policy_id.clone(),
        policy_hash: policy.policy_hash().unwrap_or_default(),
        draft_hash: canonical_sha256_hex(draft).unwrap_or_default(),
        normalizer_version: NORMALIZER_VERSION.to_string(),
        issued_at_ms,
        expires_at_ms,
        status: Status::Rejected,
        rendered_text: None,
        render: None,
        claims: Vec::new(),
        actions: Vec::new(),
        feedback,
        provenance: Provenance {
            depends_on: draft.inputs.clone(),
            parent_receipt_hashes: Vec::new(),
        },
    };
    if persist {
        record_counters(engine, &engine.policy, draft, &[], Status::Rejected).await?;
    }
    Ok(receipt)
}

pub(super) fn format_number_quantity(quantity: &Quantity, precision: u32) -> String {
    let grouped = format_grouped(&format_fixed(&quantity.value, precision));
    if quantity.unit == "USD" {
        format!("${grouped}")
    } else if quantity.unit == "percent" {
        format!("{grouped}%")
    } else {
        grouped
    }
}

pub(super) fn format_number(number: &StoredNumber, policy: &Policy) -> String {
    let Some(quantity) = quantity_of(number) else {
        return number.numer.clone();
    };
    let precision = number
        .field
        .as_ref()
        .and_then(|field| policy.fields.get(field))
        .map(|field| field.precision)
        .unwrap_or(0);
    let fixed = format_fixed(&quantity.value, precision);
    let grouped = format_grouped(&fixed);
    if quantity.unit == "USD" {
        format!("${grouped}")
    } else if quantity.unit == "percent" {
        format!("{grouped}%")
    } else {
        grouped
    }
}

pub(super) fn quantity_of(number: &StoredNumber) -> Option<Quantity> {
    let numer = BigInt::parse_bytes(number.numer.as_bytes(), 10)?;
    let denom = BigInt::parse_bytes(number.denom.as_bytes(), 10)?;
    if denom.is_zero() {
        return None;
    }
    Some(Quantity::new(
        BigRational::new(numer, denom),
        number.unit.clone(),
    ))
}

pub(super) fn status_name(status: Status) -> String {
    match status {
        Status::Verified => "verified".to_string(),
        Status::Rejected => "rejected".to_string(),
        Status::NeedsReview => "needs_review".to_string(),
        _ => "unknown".to_string(),
    }
}

pub(super) async fn maybe_pause(
    engine: &Engine,
    policy: &Policy,
    kind: &str,
    id: &str,
    accepts: u64,
    rejects: u64,
) -> Result<(), KeelError> {
    let total = accepts + rejects;
    if total >= policy.limits.circuit_window {
        let rate = (rejects as f64) / (total as f64);
        if rate >= policy.limits.circuit_reject_rate {
            engine.store.pause_set(kind, id).await?;
        }
    }
    Ok(())
}
