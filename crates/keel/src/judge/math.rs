use super::ask_counter::{ask, check, compute_call, evidence_of, run_vectors, verdict, with_alt};
use super::source::{id_source, newer, preference_votes, stronger, token_bodies};
use super::views::ClaimView;
use super::*;

pub(super) async fn judge_claim(
    engine: &Engine,
    policy: &Policy,
    decider: &dyn Decider,
    view: ClaimView<'_>,
    transcripts: &mut Transcripts,
) -> Result<ClaimVerdict, KeelError> {
    let ClaimView {
        draft,
        claim,
        sources,
        intent,
    } = view;
    if claim.kind == ClaimKind::Computed {
        return judge_math(engine, policy, draft, claim, sources, transcripts).await;
    }
    let tokens = token_bodies(&claim.text);
    let scripted = engine.thresholds.model_id == "scripted";
    if tokens.is_empty()
        && intent.allow_empty_evidence
        && !intent.ban_quantities
        && (scripted || sources.is_empty())
    {
        return Ok(verdict(
            claim,
            Verdict::Grounded,
            Vec::new(),
            vec![check("empty_evidence", "pass", None)],
            None,
        ));
    }
    if let Some(token) = tokens.iter().find(|token| token.starts_with("n:")) {
        return judge_number(engine, decider, claim, token, sources, transcripts).await;
    }
    if let Some(source) = sources
        .iter()
        .find(|source| source.text.contains(&claim.text))
    {
        let start = source.text.find(&claim.text).unwrap_or(0);
        let evidence = evidence_of(source, start, start + claim.text.len());
        return Ok(verdict(
            claim,
            Verdict::Grounded,
            vec![evidence],
            vec![check("exact_match", "pass", None)],
            None,
        ));
    }
    let mut best: Option<(&StoredSource, usize, usize, u32)> = None;
    for source in sources {
        for (start, end) in sentence_spans(&source.text) {
            let score = overlap_score(&claim.text, &source.text[start..end]);
            if best.as_ref().is_none_or(|(_, _, _, prev)| score > *prev) {
                best = Some((source, start, end, score));
            }
        }
    }
    let Some((source, start, end, _)) = best else {
        return Ok(verdict(
            claim,
            Verdict::Ungrounded,
            Vec::new(),
            vec![check("exact_match", "fail", None)],
            None,
        ));
    };
    let data = format!("CLAIM\n{}\nSPAN\n{}", claim.text, &source.text[start..end]);
    let answer = ask(
        engine,
        decider,
        transcripts,
        "paraphrase",
        &data,
        &[
            ("supported", "supported"),
            ("contradicted", "contradicted"),
            ("insufficient", "insufficient"),
        ],
    )
    .await?;
    if answer.confidence < engine.thresholds.floor("paraphrase") {
        return Ok(verdict(
            claim,
            Verdict::Ungrounded,
            Vec::new(),
            vec![check("paraphrase", "below_threshold", Some(&answer))],
            None,
        ));
    }
    let verdict_kind = match answer.option_id.as_str() {
        "supported" => Verdict::Grounded,
        "contradicted" => Verdict::Contradicted,
        _ => Verdict::Ungrounded,
    };
    Ok(verdict(
        claim,
        verdict_kind,
        vec![evidence_of(source, start, end)],
        vec![check("paraphrase", &answer.option_id, Some(&answer))],
        None,
    ))
}

pub(super) async fn judge_number(
    engine: &Engine,
    decider: &dyn Decider,
    claim: &Claim,
    token: &str,
    sources: &[StoredSource],
    transcripts: &mut Transcripts,
) -> Result<ClaimVerdict, KeelError> {
    let hits: Vec<_> = sources
        .iter()
        .filter_map(|source| {
            source
                .numbers
                .iter()
                .find(|number| number.token_id == token)
                .map(|number| (source, number))
        })
        .collect();
    let Some((source, number)) = hits.first() else {
        return Ok(verdict(
            claim,
            Verdict::SourceInvalid,
            Vec::new(),
            vec![check("exact_match", "fail", None)],
            None,
        ));
    };
    let mut alternatives = Vec::new();
    let conflict = hits.iter().any(|(_, other)| {
        other.numer != number.numer || other.denom != number.denom || other.unit != number.unit
    });
    if conflict && hits.len() >= 2 {
        let (left_votes, right_votes) = preference_votes(
            newer(hits[0].0.retrieved_at_ms, hits[1].0.retrieved_at_ms),
            stronger(&hits[0].0.floor_tier, &hits[1].0.floor_tier),
            Some((hits[0].1.end - hits[0].1.start) < (hits[1].1.end - hits[1].1.start)),
        );
        let votes = [left_votes, right_votes];
        for (index, (source, other)) in hits.iter().take(2).enumerate() {
            alternatives.push(Alternative {
                source_id: id_source(&source.source_id)?,
                value: format!("{}/{} {}", other.numer, other.denom, other.unit),
                preference: f64::from(votes[index]) / 3.0,
                reasons: vec![
                    "recency".to_string(),
                    "tier".to_string(),
                    "span".to_string(),
                ],
            });
        }
    }
    let label_data = format!("CLAIM\n{}\nLABEL\n{}", claim.text, number.label);
    let answer = ask(
        engine,
        decider,
        transcripts,
        "token_label",
        &label_data,
        &[("supported", "supported"), ("unsupported", "unsupported")],
    )
    .await?;
    let mut checks = vec![
        check("exact_match", "pass", None),
        check("token_label", &answer.option_id, Some(&answer)),
    ];
    if answer.confidence < engine.thresholds.floor("token_label") || answer.option_id != "supported"
    {
        checks[1].result = "fail".to_string();
        return Ok(with_alt(
            verdict(
                claim,
                Verdict::Ungrounded,
                vec![evidence_of(source, number.start, number.end)],
                checks,
                None,
            ),
            alternatives,
        ));
    }
    if conflict {
        return Ok(with_alt(
            verdict(
                claim,
                Verdict::Contradicted,
                vec![evidence_of(source, number.start, number.end)],
                checks,
                None,
            ),
            alternatives,
        ));
    }
    Ok(verdict(
        claim,
        Verdict::Grounded,
        vec![evidence_of(source, number.start, number.end)],
        checks,
        None,
    ))
}

pub(super) async fn judge_math(
    engine: &Engine,
    policy: &Policy,
    draft: &Draft,
    claim: &Claim,
    sources: &[StoredSource],
    transcripts: &mut Transcripts,
) -> Result<ClaimVerdict, KeelError> {
    let Some(token) = token_bodies(&claim.text)
        .into_iter()
        .find(|token| token.starts_with("x:"))
    else {
        return Ok(verdict(
            claim,
            Verdict::Ungrounded,
            Vec::new(),
            vec![check("formula", "fail", None)],
            None,
        ));
    };
    let Some(expression) = draft.expressions.get(&token) else {
        return Ok(verdict(
            claim,
            Verdict::SourceInvalid,
            Vec::new(),
            vec![check("formula", "fail", None)],
            None,
        ));
    };
    let _ = transcripts;
    let formula = match parse_formula(&expression.formula, engine.bounds.max_formula_depth) {
        Ok(formula) => formula,
        Err(_) => {
            return Ok(verdict(
                claim,
                Verdict::Ungrounded,
                Vec::new(),
                vec![check("formula", "fail", None)],
                Some(expression.formula.clone()),
            ));
        }
    };
    let Some(rule) = policy.formula(expression.policy_ref.as_str()) else {
        return Ok(verdict(
            claim,
            Verdict::Ungrounded,
            Vec::new(),
            vec![check("formula", "fail", None)],
            Some(expression.formula.clone()),
        ));
    };
    if formula.name != rule.function || expression.field.as_str() != rule.field {
        return Ok(verdict(
            claim,
            Verdict::Ungrounded,
            Vec::new(),
            vec![check("wrong_formula", "fail", None)],
            Some(expression.formula.clone()),
        ));
    }
    let mut constants = BTreeMap::new();
    for (name, raw) in &rule.constants {
        let Some(value) = parse_canonical_rational(raw) else {
            return Ok(verdict(
                claim,
                Verdict::Ungrounded,
                Vec::new(),
                vec![check("policy_literal", "fail", None)],
                Some(expression.formula.clone()),
            ));
        };
        constants.insert(name.clone(), value);
    }
    if !literals_match(&formula, &constants) {
        return Ok(verdict(
            claim,
            Verdict::Ungrounded,
            Vec::new(),
            vec![check("policy_literal", "fail", None)],
            Some(expression.formula.clone()),
        ));
    }
    let Some(function) = engine.functions.get(&formula.name) else {
        return Ok(verdict(
            claim,
            Verdict::Ungrounded,
            Vec::new(),
            vec![check("wrong_formula", "fail", None)],
            Some(expression.formula.clone()),
        ));
    };
    if !run_vectors(engine, rule, function) {
        return Ok(verdict(
            claim,
            Verdict::Ungrounded,
            Vec::new(),
            vec![check("wrong_formula", "fail", None)],
            Some(expression.formula.clone()),
        ));
    }
    let value = match compute_call(function, &formula, sources) {
        Ok(value) => value,
        Err(_) => {
            return Ok(verdict(
                claim,
                Verdict::Ungrounded,
                Vec::new(),
                vec![check("formula", "fail", None)],
                Some(expression.formula.clone()),
            ));
        }
    };
    let Some(field) = policy.fields.get(expression.field.as_str()) else {
        return Ok(verdict(
            claim,
            Verdict::Ungrounded,
            Vec::new(),
            vec![check("rounding", "fail", None)],
            Some(expression.formula.clone()),
        ));
    };
    if value.unit != "1" && field.unit != "1" && value.unit != field.unit {
        return Ok(verdict(
            claim,
            Verdict::Ungrounded,
            Vec::new(),
            vec![check("rounding", "fail", None)],
            Some(expression.formula.clone()),
        ));
    }
    let unit = if value.unit == "1" {
        field.unit.clone()
    } else {
        value.unit.clone()
    };
    let pre = value.canonical();
    let rounded = Quantity::new(round_half_even(&value.value, field.precision), unit);
    Ok(verdict(
        claim,
        Verdict::Grounded,
        Vec::new(),
        vec![
            check("formula", "pass", None),
            check("pre_round", &pre, None),
            check("post_round", &rounded.canonical(), None),
        ],
        Some(expression.formula.clone()),
    ))
}
