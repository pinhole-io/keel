use super::*;

/// Reconcile an `Unknown` or `Partial` action execution from an external [`ExecutionReport`].
pub(crate) async fn reconcile_action(
    engine: &Engine,
    report: ExecutionReport,
) -> Result<Receipt, KeelError> {
    if !matches!(
        report.state,
        ExecutionState::Executed
            | ExecutionState::Failed
            | ExecutionState::Partial
            | ExecutionState::Unknown
    ) {
        return Err(KeelError::Blocked {
            code: ReasonCode::InvalidDraft,
            detail: "invalid reconciliation state".to_string(),
        });
    }

    let vid = report.verification_id.as_str().to_string();
    let Some(mut case) = engine.store.get_case(&vid).await? else {
        return Err(KeelError::Blocked {
            code: ReasonCode::SourceInvalid,
            detail: format!("unknown receipt {vid}"),
        });
    };

    let Some(action_idx) = case
        .receipt
        .actions
        .iter()
        .position(|dec| dec.idempotency_key == report.idempotency_key)
    else {
        return Err(KeelError::Blocked {
            code: ReasonCode::InvalidDraft,
            detail: "unknown idempotency key".to_string(),
        });
    };

    let Some(record) = engine
        .store
        .idempotency_get(&report.idempotency_key)
        .await?
    else {
        return Err(KeelError::Blocked {
            code: ReasonCode::SourceInvalid,
            detail: "missing idempotency record".to_string(),
        });
    };
    if record.verification_id != vid {
        return Err(KeelError::Blocked {
            code: ReasonCode::DraftConflict,
            detail: report.idempotency_key,
        });
    }
    if !matches!(record.state.as_str(), "started" | "unknown" | "partial") {
        return Err(KeelError::Blocked {
            code: ReasonCode::DraftConflict,
            detail: "idempotency state is already terminal".to_string(),
        });
    }

    let state_str = match report.state {
        ExecutionState::Executed => "executed",
        ExecutionState::Failed => "failed",
        ExecutionState::Partial => "partial",
        ExecutionState::Unknown => "unknown",
        _ => "unknown",
    };

    engine
        .store
        .idempotency_put(IdemRecord {
            key: report.idempotency_key.clone(),
            state: state_str.to_string(),
            verification_id: vid.clone(),
            note: report.note.clone(),
            downstream_request_id: report.downstream_request_id.clone(),
            reconciled_at_ms: Some(report.reconciled_at_ms),
        })
        .await?;

    case.receipt.actions[action_idx].execution = report.state;
    case.receipt.actions[action_idx].downstream_request_id = report.downstream_request_id;
    case.receipt.actions[action_idx].reconciled_at_ms = Some(report.reconciled_at_ms);

    let mut sources = Vec::new();
    for source_id in &case.draft.inputs {
        if let Some(src) = engine.store.get_source(source_id.as_str()).await? {
            sources.push(src);
        }
    }
    finalize_post_action_update(engine, &mut case, &sources).await?;
    engine
        .store
        .append_ledger(
            "reconcile",
            &format!("{vid}:{}:{state_str}", report.idempotency_key),
        )
        .await?;
    Ok(case.receipt)
}

pub(super) fn apply_exec_result(
    receipt: &mut Receipt,
    action_idx: usize,
    exec_res: Result<ActionDecision, (Vec<ActionDecision>, Status, ReasonCode)>,
) {
    match exec_res {
        Ok(dec) => {
            receipt.actions[action_idx] = dec;
        }
        Err((mut decs, _status, code)) => {
            if let Some(dec) = decs.pop() {
                receipt.actions[action_idx] = dec;
            }
            receipt.feedback.push(Feedback {
                claim_id: None,
                reason_code: code,
                detail: format!("{code:?}"),
                missing: Vec::new(),
            });
        }
    }
}

pub(super) async fn finalize_post_action_update(
    engine: &Engine,
    case: &mut crate::record::StoredCase,
    sources: &[StoredSource],
) -> Result<(), KeelError> {
    let all_claims_ok = case
        .receipt
        .claims
        .iter()
        .all(|c| c.verdict == keel_protocol::Verdict::Grounded);
    let all_actions_executed = case.receipt.actions.iter().all(|a| {
        a.decision == ActionAuthorization::Authorized && a.execution == ExecutionState::Executed
    });
    let any_failed = case.receipt.actions.iter().any(|a| {
        a.execution == ExecutionState::Failed || a.decision == ActionAuthorization::Blocked
    });

    if all_claims_ok && all_actions_executed {
        case.receipt.status = Status::Verified;
        case.receipt.feedback.retain(|item| {
            !matches!(
                item.reason_code,
                ReasonCode::ApprovalRequired | ReasonCode::ExecutionUnknown
            )
        });
        let (rendered_text, render) = finalize_verified_render(
            engine,
            &case.draft,
            &case.receipt.claims,
            sources,
            &engine.policy,
        );
        case.receipt.rendered_text = Some(rendered_text.clone());
        case.receipt.render = Some(render);
        case.status = "verified".to_string();
        case.rendered_text = Some(rendered_text);
        register_receipt_source(engine, &case.receipt, sources).await?;
    } else {
        let _ = any_failed;
        case.receipt.status = Status::NeedsReview;
        case.receipt.rendered_text = None;
        case.receipt.render = None;
        case.status = "needs_review".to_string();
        case.rendered_text = None;
    }

    resign_and_store_case(engine, case).await
}

pub(super) async fn resign_and_store_case(
    engine: &Engine,
    case: &mut crate::record::StoredCase,
) -> Result<(), KeelError> {
    if let Some(signer) = &engine.receipt_signer {
        case.signed_receipt = Some(SignedEnvelope::sign(
            RECEIPT_DOMAIN,
            case.receipt.clone(),
            signer,
            engine.receipt_key_id.clone(),
        )?);
    }
    engine.store.put_case(case.clone()).await?;
    Ok(())
}

pub(super) fn blocked(
    actions: &[ActionRequest],
    evidence_hashes: &[String],
    status: Status,
    code: ReasonCode,
) -> ActionOutcome {
    ActionOutcome {
        decisions: actions
            .iter()
            .map(|action| ActionDecision {
                type_name: action.type_name.clone(),
                decision: ActionAuthorization::Blocked,
                execution: ExecutionState::NotRun,
                evidence_hashes: evidence_hashes.to_vec(),
                idempotency_key: action.idempotency_key.clone(),
                approval: None,
                downstream_request_id: None,
                reconciled_at_ms: None,
            })
            .collect(),
        resolved: BTreeMap::new(),
        status,
        feedback_code: Some(code),
        detail: format!("{code:?}"),
    }
}

/// Parameters used by refresh tests. The live reader is supplied by the host.
pub fn json_refresh(
    source_id: &str,
    field: &str,
    value: serde_json::Value,
) -> crate::ingest::RawSource {
    let mut map = serde_json::Map::new();
    map.insert(field.to_string(), value);
    crate::ingest::RawSource {
        source_id: Some(source_id.to_string()),
        adapter_id: "json".to_string(),
        adapter_version: "1".to_string(),
        trust_tier: keel_protocol::TrustTier::Authoritative,
        floor_tier: None,
        citable: true,
        retrieved_at_ms: Some(0),
        origins: Vec::new(),
        body: RawBody::Json(serde_json::Value::Object(map)),
    }
}
