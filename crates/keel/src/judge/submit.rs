use super::ask_counter::{record_counters, structural_bounds};
use super::inference::judge_inference;
use super::math::judge_claim;
use super::rejected_number::{
    classify_digits, classify_reply_numbers, rejected, rejected_quantities, status_name,
};
use super::render::collect_verified_quantities;
use super::source::{cited_clauses, evidence_meets_tier, feedback_from, note, write_golden};
use super::views::{ClaimView, InferenceView};
use super::*;

pub(crate) async fn submit_with_context(
    engine: &Engine,
    draft: Draft,
    pinned: PinnedContext,
    persist: bool,
    policy: &Policy,
    decider: &dyn Decider,
) -> Result<Receipt, KeelError> {
    if engine
        .store
        .pause_get("agent", draft.agent_id.as_str())
        .await?
    {
        return rejected(
            engine,
            &draft,
            policy,
            ReasonCode::Paused,
            "agent is paused",
            persist,
        )
        .await;
    }
    if structural_bounds(engine, &draft).is_err() {
        return rejected(
            engine,
            &draft,
            policy,
            ReasonCode::Bounds,
            "draft exceeds a bound",
            persist,
        )
        .await;
    }
    let body_hash = canonical_sha256_hex(&(&draft, &pinned))?;
    let draft_hash = canonical_sha256_hex(&draft)?;
    if persist && let Some(existing) = engine.store.get_draft_hash(draft.draft_id.as_str()).await? {
        if existing != body_hash {
            return Err(KeelError::DraftConflict {
                draft_id: draft.draft_id.to_string(),
            });
        }
        if let Some(case) = engine
            .store
            .get_case_by_draft(draft.draft_id.as_str())
            .await?
        {
            return Ok(case.receipt);
        }
    }
    if !policy.intents.contains_key(draft.intent.as_str()) {
        return rejected(
            engine,
            &draft,
            policy,
            ReasonCode::UnknownIntent,
            "unknown intent",
            persist,
        )
        .await;
    }
    let intent = policy.intents.get(draft.intent.as_str()).cloned();
    let Some(intent) = intent else {
        return rejected(
            engine,
            &draft,
            policy,
            ReasonCode::UnknownIntent,
            "unknown intent",
            persist,
        )
        .await;
    };
    if intent.ban_actions && !draft.actions.is_empty() {
        return rejected(
            engine,
            &draft,
            policy,
            ReasonCode::InvalidDraft,
            "intent bans actions",
            persist,
        )
        .await;
    }
    if cover_draft(&draft).is_err() {
        return rejected(
            engine,
            &draft,
            policy,
            ReasonCode::CoverageGap,
            "a sentence is uncovered",
            persist,
        )
        .await;
    }
    let mut sources = Vec::new();
    let mut parent_receipt_hashes = Vec::new();
    for id in &draft.inputs {
        let Some(source) = engine.store.get_source(id.as_str()).await? else {
            return rejected(
                engine,
                &draft,
                policy,
                ReasonCode::SourceInvalid,
                "missing input",
                persist,
            )
            .await;
        };
        if source.invalid
            || engine
                .store
                .get_case(id.as_str())
                .await?
                .is_some_and(|case| case.stale)
        {
            return rejected(
                engine,
                &draft,
                policy,
                ReasonCode::SourceInvalid,
                "stale or invalid input",
                persist,
            )
            .await;
        }
        if let Some(parent_case) = engine.store.get_case(id.as_str()).await? {
            parent_receipt_hashes.push(canonical_sha256_hex(&parent_case.receipt)?);
        }
        let allowed = draft
            .allow_quarantined
            .iter()
            .any(|item| item.as_str() == source.source_id);
        if source.quarantined && !allowed {
            return rejected(
                engine,
                &draft,
                policy,
                ReasonCode::SourceInvalid,
                "quarantined input",
                persist,
            )
            .await;
        }
        sources.push(source);
    }
    let mut transcripts = Transcripts {
        keys: Vec::new(),
        answers: Vec::new(),
    };
    let failed_spans = if draft.intent.as_str() == "reply" {
        classify_reply_numbers(engine, decider, &draft, &sources, &mut transcripts).await?
    } else {
        match classify_digits(engine, decider, &draft, &sources, &mut transcripts).await? {
            Ok(()) => Vec::new(),
            Err(span) => vec![span],
        }
    };
    if !failed_spans.is_empty() {
        return rejected_quantities(engine, &draft, policy, &failed_spans, persist).await;
    }
    for clause in &intent.required_clauses {
        let cited = draft.claims.iter().any(|claim| {
            claim
                .policy_ref
                .as_ref()
                .is_some_and(|item| item.as_str() == clause)
        }) || draft
            .expressions
            .values()
            .any(|expr| expr.policy_ref.as_str() == clause);
        if !cited {
            return rejected(
                engine,
                &draft,
                policy,
                ReasonCode::CoverageGap,
                "required clause is missing",
                persist,
            )
            .await;
        }
    }
    for field in &intent.required_fields {
        let present = sources.iter().any(|source| {
            source
                .numbers
                .iter()
                .any(|number| number.field.as_deref() == Some(field.as_str()))
        });
        if !present {
            return rejected(
                engine,
                &draft,
                policy,
                ReasonCode::CoverageGap,
                "required field is missing",
                persist,
            )
            .await;
        }
    }
    let mut verdicts = Vec::new();
    for claim in &draft.claims {
        if claim.kind == ClaimKind::Inference {
            continue;
        }
        verdicts.push(
            judge_claim(
                engine,
                policy,
                decider,
                ClaimView {
                    draft: &draft,
                    claim,
                    sources: &sources,
                    intent: &intent,
                },
                &mut transcripts,
            )
            .await?,
        );
    }
    for claim in &draft.claims {
        if claim.kind != ClaimKind::Inference {
            continue;
        }
        verdicts.push(
            judge_inference(
                engine,
                policy,
                decider,
                InferenceView {
                    draft: &draft,
                    claim,
                    sources: &sources,
                    prior: &verdicts,
                },
                &mut transcripts,
            )
            .await?,
        );
    }
    let mut status = if verdicts
        .iter()
        .all(|verdict| verdict.verdict == Verdict::Grounded)
    {
        Status::Verified
    } else if verdicts
        .iter()
        .any(|verdict| verdict.verdict == Verdict::NeedsReview)
    {
        Status::NeedsReview
    } else {
        Status::Rejected
    };
    let (accepts, rejects) = engine
        .store
        .counter_get("agent", draft.agent_id.as_str())
        .await?;
    let total = accepts + rejects;
    let stricter = total > 0 && (rejects as f64) / (total as f64) >= policy.limits.agent_fail_rate;
    let retry_n = if stricter {
        policy.limits.stricter_retry_n
    } else {
        policy.limits.retry_n
    };
    if status != Status::Verified {
        for verdict in &verdicts {
            if verdict.verdict == Verdict::Grounded {
                continue;
            }
            let attempts = engine
                .store
                .attempt_bump(&AttemptKey {
                    agent_id: draft.agent_id.to_string(),
                    session_id: draft.session_id.to_string(),
                    intent: draft.intent.to_string(),
                    claim_text: canonicalize(&verdict.text),
                })
                .await?;
            if attempts >= retry_n {
                status = Status::NeedsReview;
            }
        }
    }
    let contradicted_precondition = draft.actions.iter().any(|action| {
        action.preconditions.iter().any(|id| {
            verdicts
                .iter()
                .any(|verdict| verdict.claim_id == *id && verdict.verdict == Verdict::Contradicted)
        })
    });
    if contradicted_precondition {
        status = Status::NeedsReview;
    }
    let verification_id = VerificationId::new(format!(
        "v_{:x}_{}",
        engine.clock.now_ms().unsigned_abs(),
        engine
            .seq
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ))
    .map_err(|_| KeelError::Blocked {
        code: ReasonCode::InvalidDraft,
        detail: "verification id".to_string(),
    })?;
    let hashes: Vec<String> = sources
        .iter()
        .map(|source| source.source_hash.clone())
        .collect();
    let policy_hash = policy.policy_hash()?;
    let issued_at_ms = engine.clock.now_ms();
    let expires_at_ms = engine
        .receipt_ttl_ms
        .map(|ttl| issued_at_ms.saturating_add(i64::try_from(ttl).unwrap_or(0)));
    let mut actions = Vec::new();
    let mut resolved_actions: BTreeMap<String, ResolvedActionSnapshot> = BTreeMap::new();
    let mut feedback = feedback_from(&verdicts);
    if status == Status::Verified && !draft.actions.is_empty() && persist {
        let cited = cited_clauses(&draft, &verdicts);
        let quarantined = sources.iter().any(|source| source.quarantined);
        let provisional = !evidence_meets_tier(&verdicts);
        let quantities = collect_verified_quantities(engine, &draft, &sources, policy);
        let outcome = crate::action::run_actions(crate::action::ActionRunContext {
            engine,
            verification_id: verification_id.as_str(),
            draft_hash: &draft_hash,
            policy_hash: &policy_hash,
            actions: &draft.actions,
            pinned: &pinned,
            quantities: &quantities,
            evidence_hashes: &hashes,
            gate: crate::action::ActionGate {
                preconditions_ok: !provisional,
                quarantined,
                contradicted: contradicted_precondition,
                stricter,
            },
            sources: &sources,
            cited_clauses: &cited,
        })
        .await?;
        status = outcome.status;
        actions = outcome.decisions;
        resolved_actions = outcome.resolved;
        if let Some(code) = outcome.feedback_code {
            feedback.push(note(None, code, &outcome.detail));
        }
    } else if !draft.actions.is_empty() {
        actions = draft
            .actions
            .iter()
            .map(|action| ActionDecision {
                type_name: action.type_name.clone(),
                decision: ActionAuthorization::Blocked,
                execution: ExecutionState::NotRun,
                evidence_hashes: hashes.clone(),
                idempotency_key: action.idempotency_key.clone(),
                approval: None,
                downstream_request_id: None,
                reconciled_at_ms: None,
            })
            .collect();
    }
    let (rendered_text, render) = if status == Status::Verified {
        let (plain, doc) = finalize_verified_render(engine, &draft, &verdicts, &sources, policy);
        (Some(plain), Some(doc))
    } else {
        (None, None)
    };
    let receipt = Receipt {
        protocol_version: PROTOCOL_VERSION.to_string(),
        verification_id: verification_id.clone(),
        draft_id: draft.draft_id.clone(),
        policy_id: policy.policy_id.clone(),
        policy_hash,
        draft_hash,
        normalizer_version: NORMALIZER_VERSION.to_string(),
        issued_at_ms,
        expires_at_ms,
        status,
        rendered_text: rendered_text.clone(),
        render,
        claims: verdicts,
        actions,
        feedback,
        provenance: Provenance {
            depends_on: draft.inputs.clone(),
            parent_receipt_hashes,
        },
    };
    let signed_receipt = if persist {
        engine
            .receipt_signer
            .as_ref()
            .map(|signer| {
                SignedEnvelope::sign(
                    RECEIPT_DOMAIN,
                    receipt.clone(),
                    signer,
                    engine.receipt_key_id.clone(),
                )
            })
            .transpose()?
    } else {
        None
    };
    if persist {
        let case = StoredCase {
            verification_id: verification_id.to_string(),
            draft_id: draft.draft_id.to_string(),
            body_hash,
            session_id: draft.session_id.to_string(),
            agent_id: draft.agent_id.to_string(),
            status: status_name(status),
            rendered_text,
            draft: draft.clone(),
            receipt: receipt.clone(),
            signed_receipt,
            pinned,
            resolved_actions,
            policy_id: policy.policy_id.clone(),
            stale: false,
            transcripts: transcripts.answers,
            transcript_keys: transcripts.keys,
        };
        engine.store.put_case(case).await?;
        let body = format!("receipt {}", verification_id.as_str());
        engine.store.append_ledger("receipt", &body).await?;
        record_counters(engine, policy, &draft, &sources, status).await?;
        if status == Status::Verified {
            register_receipt_source(engine, &receipt, &sources).await?;
        }
        if status == Status::NeedsReview {
            write_golden(engine, &receipt)?;
        }
    }
    Ok(receipt)
}
