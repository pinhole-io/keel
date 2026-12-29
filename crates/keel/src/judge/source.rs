use super::ask_counter::{compute_call, eval_arg};
use super::*;

pub(super) fn citation_in_sources(cite: &FileCite, sources: &[StoredSource]) -> bool {
    let needle = if cite.start_line == cite.end_line {
        format!("{}:{}", cite.path, cite.start_line)
    } else {
        format!("{}:{}-{}", cite.path, cite.start_line, cite.end_line)
    };
    if sources
        .iter()
        .any(|source| contains_citation(&source.text, &needle))
    {
        return true;
    }
    sources.iter().any(|source| read_covers(source, cite))
}

pub(super) fn contains_citation(text: &str, needle: &str) -> bool {
    let bytes = text.as_bytes();
    let mut from = 0;
    while let Some(offset) = text[from..].find(needle) {
        let at = from + offset;
        let after = at + needle.len();
        if bytes.get(after).is_some_and(|byte| byte.is_ascii_digit()) {
            from = at + 1;
            continue;
        }
        return true;
    }
    false
}

pub(super) fn read_covers(source: &StoredSource, cite: &FileCite) -> bool {
    if source.adapter_id != "tool:read" {
        return false;
    }
    let mut path = None;
    let mut start = None;
    let mut lines = None;
    for line in source.text.lines() {
        if let Some(value) = line.strip_prefix("path: ") {
            path = Some(value.trim());
        } else if let Some(value) = line.strip_prefix("start: ") {
            start = value.trim().parse::<u64>().ok();
        } else if let Some(value) = line.strip_prefix("lines: ") {
            lines = value.trim().parse::<u64>().ok();
        }
    }
    let (Some(path), Some(start), Some(count)) = (path, start, lines) else {
        return false;
    };
    if !paths_match(path, &cite.path) {
        return false;
    }
    let end = start.saturating_add(count);
    cite.start_line >= start && cite.end_line >= cite.start_line && cite.end_line < end
}

pub(super) fn paths_match(stored: &str, cited: &str) -> bool {
    stored == cited
        || stored.ends_with(&format!("/{cited}"))
        || cited.ends_with(&format!("/{stored}"))
}

pub(super) fn source_fallback() -> keel_protocol::SourceId {
    keel_protocol::SourceId::new("src_invalid").unwrap_or_else(|_| panic!("static id"))
}

pub(super) fn id_source(value: &str) -> Result<keel_protocol::SourceId, KeelError> {
    keel_protocol::SourceId::new(value.to_string()).map_err(|_| KeelError::Blocked {
        code: ReasonCode::InvalidDraft,
        detail: "source id".to_string(),
    })
}

pub(super) fn token_bodies(text: &str) -> Vec<String> {
    let mut found = Vec::new();
    let bytes = text.as_bytes();
    let mut index = 0;
    while index + 4 < bytes.len() {
        if bytes[index] == b'{'
            && bytes[index + 1] == b'{'
            && let Some(end) = text[index + 2..].find("}}")
        {
            found.push(text[index + 2..index + 2 + end].to_string());
            index += end + 4;
            continue;
        }
        index += 1;
    }
    found
}

pub(super) fn note(
    claim: Option<keel_protocol::ClaimId>,
    code: ReasonCode,
    detail: &str,
) -> Feedback {
    Feedback {
        claim_id: claim,
        reason_code: code,
        detail: detail.to_string(),
        missing: Vec::new(),
    }
}

pub(super) fn feedback_from(verdicts: &[ClaimVerdict]) -> Vec<Feedback> {
    verdicts
        .iter()
        .filter(|verdict| verdict.verdict != Verdict::Grounded)
        .map(|verdict| {
            note(
                Some(verdict.claim_id.clone()),
                match verdict.verdict {
                    Verdict::Contradicted => ReasonCode::Contradicted,
                    Verdict::SourceInvalid => ReasonCode::SourceInvalid,
                    Verdict::NeedsReview => ReasonCode::AttemptLimit,
                    _ => ReasonCode::Ungrounded,
                },
                verdict.claim_id.as_str(),
            )
        })
        .collect()
}

pub(super) fn cited_clauses(draft: &Draft, verdicts: &[ClaimVerdict]) -> Vec<String> {
    draft
        .claims
        .iter()
        .filter(|claim| {
            draft
                .actions
                .iter()
                .any(|action| action.preconditions.iter().any(|id| id == &claim.claim_id))
                && verdicts.iter().any(|verdict| {
                    verdict.claim_id == claim.claim_id && verdict.verdict == Verdict::Grounded
                })
        })
        .filter_map(|claim| {
            claim
                .policy_ref
                .as_ref()
                .map(|item| item.as_str().to_string())
        })
        .collect()
}

pub(super) fn evidence_meets_tier(verdicts: &[ClaimVerdict]) -> bool {
    verdicts
        .iter()
        .filter(|verdict| !verdict.evidence.is_empty())
        .all(|verdict| {
            verdict
                .evidence
                .iter()
                .any(|item| item.floor_tier >= TrustTier::Verified)
        })
}

pub(super) fn formal_values(
    engine: &Engine,
    draft: &Draft,
    claim: &Claim,
    sources: &[StoredSource],
) -> Vec<Quantity> {
    let mut values = Vec::new();
    for premise in &claim.premises {
        let Some(prior) = draft.claims.iter().find(|item| &item.claim_id == premise) else {
            continue;
        };
        for token in token_bodies(&prior.text) {
            if let Some(expression) = draft.expressions.get(&token) {
                let Ok(formula) =
                    parse_formula(&expression.formula, engine.bounds.max_formula_depth)
                else {
                    continue;
                };
                let Some(function) = engine.functions.get(&formula.name) else {
                    continue;
                };
                if let Ok(quantity) = compute_call(function, &formula, sources) {
                    values.push(quantity);
                }
                continue;
            }
            if let Ok(quantity) = eval_arg(&Arg::Token(token), sources) {
                values.push(quantity);
            }
        }
    }
    values
}

pub(crate) async fn register_receipt_source(
    engine: &Engine,
    receipt: &Receipt,
    sources: &[StoredSource],
) -> Result<(), KeelError> {
    let floor = sources
        .iter()
        .map(|source| tier_parse(&source.floor_tier))
        .reduce(TrustTier::min)
        .unwrap_or(TrustTier::Verified);
    let text = receipt.rendered_text.clone().unwrap_or_default();
    if text.trim().is_empty() {
        return Ok(());
    }
    let raw = crate::ingest::RawSource {
        source_id: Some(receipt.verification_id.to_string()),
        adapter_id: "receipt".to_string(),
        adapter_version: "1".to_string(),
        trust_tier: TrustTier::Verified,
        floor_tier: Some(floor),
        citable: true,
        retrieved_at_ms: Some(engine.clock.now_ms()),
        origins: sources
            .iter()
            .map(|source| source.source_id.clone())
            .collect(),
        body: crate::ingest::RawBody::Text {
            text,
            // Render always writes US grouping, so 4,200 means four thousand two hundred.
            locale: Some("us".to_string()),
        },
    };
    let mut stored = crate::ingest::ingest_lenient(&raw, &engine.policy)?;
    stored.trust_tier = "verified".to_string();
    stored.floor_tier = crate::ingest::tier_name(floor);
    engine.store.put_source(stored).await?;
    Ok(())
}

pub(super) fn write_golden(engine: &Engine, receipt: &Receipt) -> Result<(), KeelError> {
    let Some(dir) = &engine.golden_dir else {
        return Ok(());
    };
    std::fs::create_dir_all(dir).map_err(|err| KeelError::Store(err.to_string()))?;
    let path = dir.join(format!("{}.json", receipt.verification_id));
    let body =
        serde_json::to_vec_pretty(receipt).map_err(|err| KeelError::Store(err.to_string()))?;
    std::fs::write(path, body).map_err(|err| KeelError::Store(err.to_string()))?;
    Ok(())
}

impl From<StoreError> for KeelError {
    fn from(error: StoreError) -> Self {
        match error {
            StoreError::LockHeld => KeelError::Blocked {
                code: ReasonCode::LockHeld,
                detail: "lock held".to_string(),
            },
            StoreError::InFlight => KeelError::Blocked {
                code: ReasonCode::IdempotentInFlight,
                detail: "in flight".to_string(),
            },
            StoreError::Backend(message) => KeelError::Store(message),
        }
    }
}

pub(super) fn newer(left: Option<i64>, right: Option<i64>) -> Option<bool> {
    match (left, right) {
        (Some(left), Some(right)) if left != right => Some(left > right),
        _ => None,
    }
}

pub(super) fn stronger(left: &str, right: &str) -> Option<bool> {
    let rank = |tier: &str| match tier {
        "authoritative" => 2,
        "verified" => 1,
        _ => 0,
    };
    let left = rank(left);
    let right = rank(right);
    (left != right).then_some(left > right)
}

/// Three votes. Missing metadata does not invent a winner.
pub(super) fn preference_votes(
    left_newer: Option<bool>,
    left_stronger: Option<bool>,
    left_shorter: Option<bool>,
) -> (u32, u32) {
    let mut left = 0;
    let mut right = 0;
    for vote in [left_newer, left_stronger, left_shorter] {
        match vote {
            Some(true) => left += 1,
            Some(false) => right += 1,
            None => {}
        }
    }
    (left, right)
}
