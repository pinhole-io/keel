use super::approval::recheck_volatile;
use super::*;

#[allow(clippy::too_many_arguments)]
pub(super) async fn execute_prepared(
    engine: &Engine,
    verification_id: &str,
    rule: &ActionRule,
    type_name: &str,
    idempotency_key: &str,
    resolved_params: &BTreeMap<String, String>,
    evidence_hashes: &[String],
    sources: &[StoredSource],
    approval: Option<ApprovalChallenge>,
) -> Result<Result<ActionDecision, (Vec<ActionDecision>, Status, ReasonCode)>, KeelError> {
    let now = engine.clock.now_ms();
    let mut keys = Vec::new();
    for name in &rule.lock_scope {
        if let Some(value) = resolved_params.get(name) {
            keys.push(format!("{type_name}:{value}"));
        }
    }
    keys.sort();
    let expires =
        now.saturating_add(i64::try_from(engine.policy.limits.lock_timeout_ms).unwrap_or(0));
    if engine
        .store
        .acquire_leases(&keys, verification_id, expires, now)
        .await
        .is_err()
    {
        return Ok(Err((
            vec![ActionDecision {
                type_name: type_name.to_string(),
                decision: ActionAuthorization::Blocked,
                execution: ExecutionState::NotRun,
                evidence_hashes: evidence_hashes.to_vec(),
                idempotency_key: idempotency_key.to_string(),
                approval,
                downstream_request_id: None,
                reconciled_at_ms: None,
            }],
            Status::Rejected,
            ReasonCode::LockHeld,
        )));
    }
    if let Err(code) = recheck_volatile(engine, sources).await {
        let _ = engine.store.release_leases(verification_id).await;
        return Ok(Err((
            vec![ActionDecision {
                type_name: type_name.to_string(),
                decision: ActionAuthorization::Blocked,
                execution: ExecutionState::NotRun,
                evidence_hashes: evidence_hashes.to_vec(),
                idempotency_key: idempotency_key.to_string(),
                approval,
                downstream_request_id: None,
                reconciled_at_ms: None,
            }],
            Status::NeedsReview,
            code,
        )));
    }
    engine
        .store
        .idempotency_put(IdemRecord {
            key: idempotency_key.to_string(),
            state: "started".to_string(),
            verification_id: verification_id.to_string(),
            note: String::new(),
            downstream_request_id: None,
            reconciled_at_ms: None,
        })
        .await?;
    let Some(executor) = engine.executors.get(type_name) else {
        engine
            .store
            .idempotency_put(IdemRecord {
                key: idempotency_key.to_string(),
                state: "failed".to_string(),
                verification_id: verification_id.to_string(),
                note: "no executor".to_string(),
                downstream_request_id: None,
                reconciled_at_ms: None,
            })
            .await?;
        let _ = engine.store.release_leases(verification_id).await;
        return Ok(Err((
            vec![ActionDecision {
                type_name: type_name.to_string(),
                decision: ActionAuthorization::Blocked,
                execution: ExecutionState::Failed,
                evidence_hashes: evidence_hashes.to_vec(),
                idempotency_key: idempotency_key.to_string(),
                approval,
                downstream_request_id: None,
                reconciled_at_ms: None,
            }],
            Status::NeedsReview,
            ReasonCode::Unsupported,
        )));
    };
    let ran = executor.execute_checked(type_name, resolved_params).await;
    let _ = engine.store.release_leases(verification_id).await;
    match ran {
        Ok(outcome) => {
            engine
                .store
                .idempotency_put(IdemRecord {
                    key: idempotency_key.to_string(),
                    state: "executed".to_string(),
                    verification_id: verification_id.to_string(),
                    note: outcome.note,
                    downstream_request_id: outcome.downstream_request_id.clone(),
                    reconciled_at_ms: Some(now),
                })
                .await?;
            Ok(Ok(ActionDecision {
                type_name: type_name.to_string(),
                decision: ActionAuthorization::Authorized,
                execution: ExecutionState::Executed,
                evidence_hashes: evidence_hashes.to_vec(),
                idempotency_key: idempotency_key.to_string(),
                approval,
                downstream_request_id: outcome.downstream_request_id,
                reconciled_at_ms: Some(now),
            }))
        }
        Err(ExecutionFailure::Unknown(note)) => {
            engine
                .store
                .idempotency_put(IdemRecord {
                    key: idempotency_key.to_string(),
                    state: "unknown".to_string(),
                    verification_id: verification_id.to_string(),
                    note,
                    downstream_request_id: None,
                    reconciled_at_ms: None,
                })
                .await?;
            Ok(Err((
                vec![ActionDecision {
                    type_name: type_name.to_string(),
                    decision: ActionAuthorization::Authorized,
                    execution: ExecutionState::Unknown,
                    evidence_hashes: evidence_hashes.to_vec(),
                    idempotency_key: idempotency_key.to_string(),
                    approval,
                    downstream_request_id: None,
                    reconciled_at_ms: None,
                }],
                Status::NeedsReview,
                ReasonCode::ExecutionUnknown,
            )))
        }
        Err(ExecutionFailure::Partial(note)) => {
            engine
                .store
                .idempotency_put(IdemRecord {
                    key: idempotency_key.to_string(),
                    state: "partial".to_string(),
                    verification_id: verification_id.to_string(),
                    note,
                    downstream_request_id: None,
                    reconciled_at_ms: None,
                })
                .await?;
            Ok(Err((
                vec![ActionDecision {
                    type_name: type_name.to_string(),
                    decision: ActionAuthorization::Authorized,
                    execution: ExecutionState::Partial,
                    evidence_hashes: evidence_hashes.to_vec(),
                    idempotency_key: idempotency_key.to_string(),
                    approval,
                    downstream_request_id: None,
                    reconciled_at_ms: None,
                }],
                Status::NeedsReview,
                ReasonCode::ExecutionUnknown,
            )))
        }
        Err(ExecutionFailure::Failed(_)) => {
            engine
                .store
                .idempotency_put(IdemRecord {
                    key: idempotency_key.to_string(),
                    state: "failed".to_string(),
                    verification_id: verification_id.to_string(),
                    note: "executor failed".to_string(),
                    downstream_request_id: None,
                    reconciled_at_ms: None,
                })
                .await?;
            Ok(Err((
                vec![ActionDecision {
                    type_name: type_name.to_string(),
                    decision: ActionAuthorization::Blocked,
                    execution: ExecutionState::Failed,
                    evidence_hashes: evidence_hashes.to_vec(),
                    idempotency_key: idempotency_key.to_string(),
                    approval,
                    downstream_request_id: None,
                    reconciled_at_ms: None,
                }],
                Status::NeedsReview,
                ReasonCode::Unsupported,
            )))
        }
    }
}

pub(super) fn resolve_and_validate_params(
    action: &ActionRequest,
    rule: &ActionRule,
    pinned: &PinnedContext,
    quantities: &BTreeMap<String, Quantity>,
) -> Result<BTreeMap<String, String>, ReasonCode> {
    // Reject drafts that try to supply a host-pinned key.
    for key in &rule.pinned_params {
        if action.params.contains_key(key) {
            return Err(ReasonCode::PinnedParamViolation);
        }
    }
    let host_pinned = pinned.params_for(&action.idempotency_key);
    for key in &rule.pinned_params {
        if !host_pinned.contains_key(key) {
            return Err(ReasonCode::PinnedParamViolation);
        }
    }
    for key in &rule.token_params {
        let Some(ActionParam::Token(tok)) = action.params.get(key) else {
            return Err(ReasonCode::PinnedParamViolation);
        };
        if !quantities.contains_key(tok.as_str()) {
            return Err(ReasonCode::UnknownToken);
        }
    }
    let mut resolved = BTreeMap::new();
    for (key, param) in &action.params {
        match param {
            ActionParam::Token(tok) => {
                if !quantities.contains_key(tok.as_str()) {
                    return Err(ReasonCode::UnknownToken);
                }
                resolved.insert(key.clone(), tok.as_str().to_string());
            }
            ActionParam::Literal(value) => {
                resolved.insert(key.clone(), value.clone());
            }
            _ => return Err(ReasonCode::InvalidDraft),
        }
    }
    for (key, value) in host_pinned {
        if action.params.contains_key(&key) {
            return Err(ReasonCode::PinnedParamViolation);
        }
        resolved.insert(key, value);
    }
    Ok(resolved)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn evaluate_limits(
    engine: &Engine,
    verification_id: &str,
    action_index: usize,
    now_ms: i64,
    action: &ActionRequest,
    rule: &ActionRule,
    quantities: &BTreeMap<String, Quantity>,
    action_hash: &str,
    draft_hash: &str,
    policy_hash: &str,
) -> Result<Option<ApprovalChallenge>, (Status, ReasonCode)> {
    let has_numeric_limits =
        rule.auto_limit.is_some() || rule.approval_limit.is_some() || rule.hard_limit.is_some();

    let amount: Option<BigRational> = if let Some(param_name) = &rule.amount_param {
        let Some(ActionParam::Token(tok)) = action.params.get(param_name) else {
            return Err((Status::Rejected, ReasonCode::PinnedParamViolation));
        };
        let Some(qty) = quantities.get(tok.as_str()) else {
            return Err((Status::Rejected, ReasonCode::UnknownToken));
        };
        Some(qty.value.clone())
    } else if has_numeric_limits {
        return Err((Status::Rejected, ReasonCode::Unsupported));
    } else {
        None
    };

    if let (Some(amt), Some(hard_str)) = (&amount, &rule.hard_limit) {
        let Some(hard) = parse_canonical_rational(hard_str) else {
            return Err((Status::Rejected, ReasonCode::Unsupported));
        };
        if amt > &hard {
            return Err((Status::Rejected, ReasonCode::Bounds));
        }
    }

    let over_auto = match (&amount, &rule.auto_limit) {
        (Some(amt), Some(auto_str)) => {
            let Some(auto) = parse_canonical_rational(auto_str) else {
                return Err((Status::Rejected, ReasonCode::Unsupported));
            };
            amt > &auto
        }
        _ => false,
    };

    if !rule.never_autonomous && !over_auto {
        return Ok(None);
    }

    let over_approval = match (&amount, &rule.approval_limit) {
        (Some(amt), Some(app_str)) => {
            let Some(app) = parse_canonical_rational(app_str) else {
                return Err((Status::Rejected, ReasonCode::Unsupported));
            };
            amt > &app
        }
        _ => false,
    };

    let role = if over_approval {
        rule.escalation_role
            .as_ref()
            .or(rule.approver_role.as_ref())
    } else {
        rule.approver_role
            .as_ref()
            .or(rule.escalation_role.as_ref())
    };
    let Some(role) = role else {
        return Err((Status::Rejected, ReasonCode::Unsupported));
    };

    let escalation_id = EscalationId::new(format!("esc_{verification_id}_{action_index}"))
        .map_err(|_| (Status::Rejected, ReasonCode::InvalidDraft))?;
    let ttl = rule.approval_ttl_ms.unwrap_or(engine.approval_ttl_ms);
    let expires_at_ms = now_ms.saturating_add(i64::try_from(ttl).unwrap_or(0));
    Ok(Some(ApprovalChallenge {
        escalation_id,
        action_hash: action_hash.to_string(),
        draft_hash: draft_hash.to_string(),
        policy_hash: policy_hash.to_string(),
        required_roles: vec![role.clone()],
        expires_at_ms,
    }))
}
