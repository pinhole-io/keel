use super::ask_counter::compute_call;
use super::rejected_number::{format_number, format_number_quantity, quantity_of};
use super::*;

pub(crate) fn finalize_verified_render(
    engine: &Engine,
    draft: &Draft,
    verdicts: &[ClaimVerdict],
    sources: &[StoredSource],
    policy: &Policy,
) -> (String, RenderDocument) {
    let doc = render_doc(engine, draft, verdicts, sources, policy);
    let plain = doc.plain();
    (plain, doc)
}

pub(super) fn collect_verified_quantities(
    engine: &Engine,
    draft: &Draft,
    sources: &[StoredSource],
    policy: &Policy,
) -> BTreeMap<String, Quantity> {
    let mut out = BTreeMap::new();
    for source in sources {
        for number in &source.numbers {
            if let Some(qty) = quantity_of(number) {
                out.insert(number.token_id.clone(), qty);
            }
        }
    }
    for (token_id, expression) in &draft.expressions {
        if let Ok(formula) = parse_formula(&expression.formula, engine.bounds.max_formula_depth)
            && let Some(function) = engine.functions.get(&formula.name)
            && let Ok(value) = compute_call(function, &formula, sources)
            && let Some(field) = policy.fields.get(expression.field.as_str())
        {
            let unit = if value.unit == "1" {
                field.unit.clone()
            } else {
                value.unit.clone()
            };
            let rounded = Quantity::new(round_half_even(&value.value, field.precision), unit);
            out.insert(token_id.clone(), rounded);
        }
    }
    out
}

pub(super) fn render_doc(
    engine: &Engine,
    draft: &Draft,
    verdicts: &[ClaimVerdict],
    sources: &[StoredSource],
    policy: &Policy,
) -> RenderDocument {
    let mut runs = Vec::new();
    let text = &draft.text;
    let mut index = 0;
    let bytes = text.as_bytes();
    while index < bytes.len() {
        if bytes.get(index) == Some(&b'{')
            && bytes.get(index + 1) == Some(&b'{')
            && let Some(rel) = text[index + 2..].find("}}")
        {
            let body = &text[index + 2..index + 2 + rel];
            let shown = render_token(engine, body, draft, sources, policy);
            let claim = verdicts.iter().find(|verdict| verdict.text.contains(body));
            if let Some(claim) = claim {
                if let Some(evidence) = claim.evidence.first() {
                    runs.push(RenderRun::Citation {
                        text: shown,
                        claim_id: claim.claim_id.clone(),
                        source_id: evidence.source_id.clone(),
                        span: evidence.span,
                    });
                } else {
                    runs.push(RenderRun::Text { text: shown });
                }
            } else {
                runs.push(RenderRun::Text { text: shown });
            }
            index += rel + 4;
            continue;
        }
        let next = text[index + 1..]
            .find("{{")
            .map(|offset| index + 1 + offset)
            .unwrap_or(text.len());
        runs.push(RenderRun::Text {
            text: text[index..next].to_string(),
        });
        index = next;
    }
    RenderDocument { runs }
}

pub(super) fn render_token(
    engine: &Engine,
    body: &str,
    draft: &Draft,
    sources: &[StoredSource],
    policy: &Policy,
) -> String {
    if let Some(number) = sources
        .iter()
        .flat_map(|source| source.numbers.iter())
        .find(|number| number.token_id == body)
    {
        return format_number(number, policy);
    }
    if let Some(expression) = draft.expressions.get(body)
        && let Ok(formula) = parse_formula(&expression.formula, engine.bounds.max_formula_depth)
        && let Some(function) = engine.functions.get(&formula.name)
        && let Ok(value) = compute_call(function, &formula, sources)
        && let Some(field) = policy.fields.get(expression.field.as_str())
    {
        let unit = if value.unit == "1" {
            field.unit.clone()
        } else {
            value.unit.clone()
        };
        let rounded = Quantity::new(round_half_even(&value.value, field.precision), unit);
        return format_number_quantity(&rounded, field.precision);
    }
    body.to_string()
}
