use super::ask_counter::{ask, check, verdict};
use super::source::formal_values;
use super::views::InferenceView;
use super::*;

pub(super) async fn judge_inference(
    engine: &Engine,
    policy: &Policy,
    decider: &dyn Decider,
    view: InferenceView<'_>,
    transcripts: &mut Transcripts,
) -> Result<ClaimVerdict, KeelError> {
    let InferenceView {
        draft,
        claim,
        sources,
        prior,
    } = view;
    let Some(policy_ref) = &claim.policy_ref else {
        return Ok(verdict(
            claim,
            Verdict::Ungrounded,
            Vec::new(),
            vec![check("inference", "fail", None)],
            None,
        ));
    };
    if claim.premises.is_empty()
        || claim.premises.iter().any(|id| {
            !prior
                .iter()
                .any(|item| &item.claim_id == id && item.verdict == Verdict::Grounded)
        })
    {
        return Ok(verdict(
            claim,
            Verdict::Ungrounded,
            Vec::new(),
            vec![check("inference", "fail", None)],
            None,
        ));
    }
    let Some(rule) = policy.inference(policy_ref.as_str()) else {
        return Ok(verdict(
            claim,
            Verdict::Ungrounded,
            Vec::new(),
            vec![check("inference", "fail", None)],
            None,
        ));
    };
    if rule.mode == "formal" {
        let values = formal_values(engine, draft, claim, sources);
        if engine
            .checker
            .check(rule.invariant.as_deref().unwrap_or(""), &values)
            .is_err()
        {
            return Ok(verdict(
                claim,
                Verdict::Ungrounded,
                Vec::new(),
                vec![check("invariant", "fail", None)],
                None,
            ));
        }
        return Ok(verdict(
            claim,
            Verdict::Grounded,
            Vec::new(),
            vec![check("invariant", "pass", None)],
            None,
        ));
    }
    let answer = ask(
        engine,
        decider,
        transcripts,
        "inference",
        &claim.text,
        &[
            ("follows", "follows"),
            ("does_not_follow", "does not follow"),
        ],
    )
    .await?;
    if answer.confidence < engine.thresholds.floor("inference") || answer.option_id != "follows" {
        return Ok(verdict(
            claim,
            Verdict::Ungrounded,
            Vec::new(),
            vec![check("inference", "fail", Some(&answer))],
            None,
        ));
    }
    Ok(verdict(
        claim,
        Verdict::Grounded,
        Vec::new(),
        vec![check("inference", "pass", Some(&answer))],
        None,
    ))
}
