//! Action lane. Authorization finishes before any executor runs.

use std::collections::BTreeMap;

use keel_protocol::{
    APPROVAL_DOMAIN, ActionAuthorization, ActionDecision, ActionParam, ActionRequest,
    ApprovalAttestation, ApprovalChallenge, ApprovalDecision, EscalationId, ExecutionReport,
    ExecutionState, Feedback, PinnedContext, RECEIPT_DOMAIN, ReasonCode, Receipt, SignedEnvelope,
    Status, canonical_sha256_hex, verify_envelope,
};
use num_rational::BigRational;

use crate::engine::{Engine, ExecutionFailure};
use crate::error::KeelError;
use crate::ingest::{RawBody, ingest, tier_parse};
use crate::judge::{finalize_verified_render, register_receipt_source};
use crate::policy::{ActionMode, ActionRule};
use crate::quantity::{Quantity, parse_canonical_rational};
use crate::record::{IdemRecord, ResolvedActionSnapshot, StoredSource};

pub(crate) struct ActionOutcome {
    pub decisions: Vec<ActionDecision>,
    pub resolved: BTreeMap<String, ResolvedActionSnapshot>,
    pub status: Status,
    pub feedback_code: Option<ReasonCode>,
    pub detail: String,
}

pub(crate) struct ActionGate {
    pub preconditions_ok: bool,
    pub quarantined: bool,
    pub contradicted: bool,
    pub stricter: bool,
}

pub(crate) struct ActionRunContext<'a> {
    pub engine: &'a Engine,
    pub verification_id: &'a str,
    pub draft_hash: &'a str,
    pub policy_hash: &'a str,
    pub actions: &'a [ActionRequest],
    pub pinned: &'a PinnedContext,
    pub quantities: &'a BTreeMap<String, Quantity>,
    pub evidence_hashes: &'a [String],
    pub gate: ActionGate,
    pub sources: &'a [StoredSource],
    pub cited_clauses: &'a [String],
}

struct PreparedAction<'a> {
    request: &'a ActionRequest,
    rule: &'a ActionRule,
    resolved_params: BTreeMap<String, String>,
    challenge: Option<ApprovalChallenge>,
    already_executed: Option<IdemRecord>,
}

/// Authorize and maybe execute. A failed claim must not call this.
pub(crate) async fn run_actions(ctx: ActionRunContext<'_>) -> Result<ActionOutcome, KeelError> {
    let ActionRunContext {
        engine,
        verification_id,
        draft_hash,
        policy_hash,
        actions,
        pinned,
        quantities,
        evidence_hashes,
        gate,
        sources,
        cited_clauses,
    } = ctx;
    let ActionGate {
        preconditions_ok,
        quarantined,
        contradicted,
        stricter,
    } = gate;
    if contradicted {
        return Ok(blocked(
            actions,
            evidence_hashes,
            Status::NeedsReview,
            ReasonCode::Contradicted,
        ));
    }
    if quarantined {
        return Ok(blocked(
            actions,
            evidence_hashes,
            Status::NeedsReview,
            ReasonCode::QuarantinedAction,
        ));
    }
    if !preconditions_ok {
        return Ok(blocked(
            actions,
            evidence_hashes,
            Status::Rejected,
            ReasonCode::ProvisionalOnly,
        ));
    }

    let now = engine.clock.now_ms();
    let mut prepared = Vec::with_capacity(actions.len());
    let mut resolved_map = BTreeMap::new();

    // Phase 1: Validate every action, host-pinning, limits, and idempotency before executing any.
    for (idx, action) in actions.iter().enumerate() {
        let Some(rule) = engine.policy.action(&action.type_name) else {
            return Ok(blocked(
                actions,
                evidence_hashes,
                Status::Rejected,
                ReasonCode::UnknownIntent,
            ));
        };
        if stricter && matches!(rule.mode, ActionMode::PerCall) {
            return Ok(blocked(
                actions,
                evidence_hashes,
                Status::Rejected,
                ReasonCode::Paused,
            ));
        }
        for clause in &rule.required_clauses {
            if !cited_clauses.iter().any(|item| item == clause) {
                return Ok(blocked(
                    actions,
                    evidence_hashes,
                    Status::Rejected,
                    ReasonCode::Ungrounded,
                ));
            }
        }
        let min = tier_parse(&rule.min_tier);
        let floors: Vec<_> = sources
            .iter()
            .map(|source| tier_parse(&source.floor_tier))
            .collect();
        if floors.iter().all(|tier| *tier < min) {
            return Ok(blocked(
                actions,
                evidence_hashes,
                Status::Rejected,
                ReasonCode::ProvisionalOnly,
            ));
        }

        let resolved_params = match resolve_and_validate_params(action, rule, pinned, quantities) {
            Ok(params) => params,
            Err(code) => {
                return Ok(blocked(actions, evidence_hashes, Status::Rejected, code));
            }
        };

        let action_hash = canonical_sha256_hex(&(
            &action.type_name,
            &resolved_params,
            &action.idempotency_key,
            &action.preconditions,
        ))?;
        resolved_map.insert(
            action.idempotency_key.clone(),
            ResolvedActionSnapshot {
                type_name: action.type_name.clone(),
                params: resolved_params.clone(),
                action_hash: action_hash.clone(),
                idempotency_key: action.idempotency_key.clone(),
            },
        );

        let challenge = match evaluate_limits(
            engine,
            verification_id,
            idx,
            now,
            action,
            rule,
            quantities,
            &action_hash,
            draft_hash,
            policy_hash,
        ) {
            Ok(challenge) => challenge,
            Err((status, code)) => {
                return Ok(blocked(actions, evidence_hashes, status, code));
            }
        };

        let mut already_executed = None;
        if let Some(record) = engine
            .store
            .idempotency_get(&action.idempotency_key)
            .await?
        {
            match record.state.as_str() {
                "started" => {
                    return Ok(blocked(
                        actions,
                        evidence_hashes,
                        Status::NeedsReview,
                        ReasonCode::IdempotentInFlight,
                    ));
                }
                "unknown" | "partial" => {
                    return Ok(blocked(
                        actions,
                        evidence_hashes,
                        Status::NeedsReview,
                        ReasonCode::ExecutionUnknown,
                    ));
                }
                "executed" => {
                    already_executed = Some(record);
                }
                _ => {}
            }
        }

        prepared.push(PreparedAction {
            request: action,
            rule,
            resolved_params,
            challenge,
            already_executed,
        });
    }

    // If any action requires approval (and wasn't already executed), pause all actions before side effects.
    if prepared
        .iter()
        .any(|item| item.challenge.is_some() && item.already_executed.is_none())
    {
        let decisions = prepared
            .iter()
            .map(|item| {
                if let Some(record) = &item.already_executed {
                    ActionDecision {
                        type_name: item.request.type_name.clone(),
                        decision: ActionAuthorization::Authorized,
                        execution: ExecutionState::Executed,
                        evidence_hashes: evidence_hashes.to_vec(),
                        idempotency_key: item.request.idempotency_key.clone(),
                        approval: None,
                        downstream_request_id: record.downstream_request_id.clone(),
                        reconciled_at_ms: record.reconciled_at_ms,
                    }
                } else if let Some(challenge) = &item.challenge {
                    ActionDecision {
                        type_name: item.request.type_name.clone(),
                        decision: ActionAuthorization::RequiresApproval,
                        execution: ExecutionState::NotRun,
                        evidence_hashes: evidence_hashes.to_vec(),
                        idempotency_key: item.request.idempotency_key.clone(),
                        approval: Some(challenge.clone()),
                        downstream_request_id: None,
                        reconciled_at_ms: None,
                    }
                } else {
                    ActionDecision {
                        type_name: item.request.type_name.clone(),
                        decision: ActionAuthorization::Blocked,
                        execution: ExecutionState::NotRun,
                        evidence_hashes: evidence_hashes.to_vec(),
                        idempotency_key: item.request.idempotency_key.clone(),
                        approval: None,
                        downstream_request_id: None,
                        reconciled_at_ms: None,
                    }
                }
            })
            .collect();
        return Ok(ActionOutcome {
            decisions,
            resolved: resolved_map,
            status: Status::NeedsReview,
            feedback_code: Some(ReasonCode::ApprovalRequired),
            detail: "approval_required".to_string(),
        });
    }

    // Phase 2: Acquire leases, verify volatile fields, and execute each action.
    let mut decisions = Vec::with_capacity(prepared.len());
    for item in prepared {
        if let Some(record) = item.already_executed {
            decisions.push(ActionDecision {
                type_name: item.request.type_name.clone(),
                decision: ActionAuthorization::Authorized,
                execution: ExecutionState::Executed,
                evidence_hashes: evidence_hashes.to_vec(),
                idempotency_key: item.request.idempotency_key.clone(),
                approval: None,
                downstream_request_id: record.downstream_request_id,
                reconciled_at_ms: record.reconciled_at_ms,
            });
            continue;
        }

        let decision = execute_prepared(
            engine,
            verification_id,
            item.rule,
            &item.request.type_name,
            &item.request.idempotency_key,
            &item.resolved_params,
            evidence_hashes,
            sources,
            None,
        )
        .await?;

        match decision {
            Ok(dec) => decisions.push(dec),
            Err((partial_decisions, status, code)) => {
                // Combine completed prior decisions with the failing/unknown action decision.
                decisions.extend(partial_decisions);
                return Ok(ActionOutcome {
                    decisions,
                    resolved: resolved_map,
                    status,
                    feedback_code: Some(code),
                    detail: format!("{code:?}"),
                });
            }
        }
    }

    Ok(ActionOutcome {
        decisions,
        resolved: resolved_map,
        status: Status::Verified,
        feedback_code: None,
        detail: String::new(),
    })
}

#[allow(clippy::too_many_arguments)]
async fn execute_prepared(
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

fn resolve_and_validate_params(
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
fn evaluate_limits(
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

/// Verify a signed [`ApprovalAttestation`] and resume or deny the challenged action.
pub(crate) async fn submit_approval(
    engine: &Engine,
    attestation: SignedEnvelope<ApprovalAttestation>,
) -> Result<Receipt, KeelError> {
    if engine.approval_verifiers.is_empty() {
        return Err(KeelError::Blocked {
            code: ReasonCode::ApprovalInvalid,
            detail: "no approval verifying keys configured".to_string(),
        });
    }
    let sig_ok = engine
        .approval_verifiers
        .iter()
        .any(|key| verify_envelope(&attestation, APPROVAL_DOMAIN, key).is_ok());
    if !sig_ok {
        return Err(KeelError::Blocked {
            code: ReasonCode::ApprovalInvalid,
            detail: "approval signature invalid".to_string(),
        });
    }

    let vid = attestation.payload.verification_id.as_str().to_string();
    let Some(mut case) = engine.store.get_case(&vid).await? else {
        return Err(KeelError::Blocked {
            code: ReasonCode::ApprovalInvalid,
            detail: format!("unknown receipt {vid}"),
        });
    };

    let Some(action_idx) = case.receipt.actions.iter().position(|dec| {
        dec.decision == ActionAuthorization::RequiresApproval
            && dec
                .approval
                .as_ref()
                .is_some_and(|ch| ch.escalation_id == attestation.payload.escalation_id)
    }) else {
        return Err(KeelError::Blocked {
            code: ReasonCode::ApprovalInvalid,
            detail: "no matching approval challenge".to_string(),
        });
    };

    let challenge = case.receipt.actions[action_idx]
        .approval
        .clone()
        .ok_or_else(|| KeelError::Blocked {
            code: ReasonCode::ApprovalInvalid,
            detail: "missing challenge".to_string(),
        })?;

    let active_policy_hash = engine.policy.policy_hash()?;
    if attestation.payload.draft_hash != case.receipt.draft_hash
        || attestation.payload.draft_hash != challenge.draft_hash
        || attestation.payload.policy_hash != case.receipt.policy_hash
        || attestation.payload.policy_hash != challenge.policy_hash
        || attestation.payload.policy_hash != active_policy_hash
        || attestation.payload.action_hash != challenge.action_hash
    {
        return Err(KeelError::Blocked {
            code: ReasonCode::ApprovalInvalid,
            detail: "approval binding mismatch".to_string(),
        });
    }

    if !challenge
        .required_roles
        .iter()
        .any(|role| role == &attestation.payload.approver_role)
    {
        return Err(KeelError::Blocked {
            code: ReasonCode::ApprovalInvalid,
            detail: "approver role not authorized".to_string(),
        });
    }

    let now = engine.clock.now_ms();
    if attestation.payload.issued_at_ms > now
        || attestation.payload.expires_at_ms < attestation.payload.issued_at_ms
    {
        return Err(KeelError::Blocked {
            code: ReasonCode::ApprovalInvalid,
            detail: "approval timestamp invalid".to_string(),
        });
    }
    if now > challenge.expires_at_ms || now > attestation.payload.expires_at_ms {
        return Err(KeelError::Blocked {
            code: ReasonCode::ApprovalExpired,
            detail: format!("challenge {} expired", challenge.escalation_id),
        });
    }

    match attestation.payload.decision {
        ApprovalDecision::Deny => {
            case.receipt.actions[action_idx].decision = ActionAuthorization::Blocked;
            case.receipt.actions[action_idx].execution = ExecutionState::NotRun;
            case.receipt.status = Status::Rejected;
            case.receipt.rendered_text = None;
            case.receipt.render = None;
            case.receipt.feedback.push(Feedback {
                claim_id: None,
                reason_code: ReasonCode::ApprovalInvalid,
                detail: format!("denied by {}", attestation.payload.approver_id),
                missing: Vec::new(),
            });
            case.status = "rejected".to_string();
            case.rendered_text = None;
            resign_and_store_case(engine, &mut case).await?;
            engine
                .store
                .append_ledger(
                    "approval_denied",
                    &format!("{vid}:{}", challenge.escalation_id),
                )
                .await?;
            Ok(case.receipt)
        }
        ApprovalDecision::Approve => {
            if case.stale {
                return Err(KeelError::Blocked {
                    code: ReasonCode::SourceInvalid,
                    detail: "receipt is stale".to_string(),
                });
            }
            let mut sources = Vec::new();
            for source_id in &case.draft.inputs {
                let Some(src) = engine.store.get_source(source_id.as_str()).await? else {
                    return Err(KeelError::Blocked {
                        code: ReasonCode::SourceInvalid,
                        detail: format!("missing source {source_id}"),
                    });
                };
                if src.invalid {
                    return Err(KeelError::Blocked {
                        code: ReasonCode::SourceInvalid,
                        detail: format!("invalid source {source_id}"),
                    });
                }
                let allowed_q = case
                    .draft
                    .allow_quarantined
                    .iter()
                    .any(|item| item.as_str() == src.source_id);
                if src.quarantined && !allowed_q {
                    return Err(KeelError::Blocked {
                        code: ReasonCode::QuarantinedAction,
                        detail: format!("quarantined source {source_id}"),
                    });
                }
                sources.push(src);
            }

            let idempotency_key = case.receipt.actions[action_idx].idempotency_key.clone();
            let snapshot = case
                .resolved_actions
                .get(&idempotency_key)
                .cloned()
                .ok_or_else(|| KeelError::Blocked {
                    code: ReasonCode::ApprovalInvalid,
                    detail: "missing resolved action snapshot".to_string(),
                })?;
            if snapshot.action_hash != challenge.action_hash {
                return Err(KeelError::Blocked {
                    code: ReasonCode::ApprovalInvalid,
                    detail: "action snapshot hash mismatch".to_string(),
                });
            }
            let Some(rule) = engine.policy.action(&snapshot.type_name) else {
                return Err(KeelError::Blocked {
                    code: ReasonCode::UnknownIntent,
                    detail: snapshot.type_name,
                });
            };

            if let Some(record) = engine.store.idempotency_get(&idempotency_key).await? {
                match record.state.as_str() {
                    "started" => {
                        return Err(KeelError::Blocked {
                            code: ReasonCode::IdempotentInFlight,
                            detail: idempotency_key,
                        });
                    }
                    "unknown" | "partial" => {
                        return Err(KeelError::Blocked {
                            code: ReasonCode::ExecutionUnknown,
                            detail: idempotency_key,
                        });
                    }
                    "executed" => {
                        case.receipt.actions[action_idx].decision = ActionAuthorization::Authorized;
                        case.receipt.actions[action_idx].execution = ExecutionState::Executed;
                        case.receipt.actions[action_idx].downstream_request_id =
                            record.downstream_request_id;
                        case.receipt.actions[action_idx].reconciled_at_ms = record.reconciled_at_ms;
                    }
                    _ => {
                        let ev_hashes = case.receipt.actions[action_idx].evidence_hashes.clone();
                        let exec_res = execute_prepared(
                            engine,
                            &vid,
                            rule,
                            &snapshot.type_name,
                            &idempotency_key,
                            &snapshot.params,
                            &ev_hashes,
                            &sources,
                            Some(challenge.clone()),
                        )
                        .await?;
                        apply_exec_result(&mut case.receipt, action_idx, exec_res);
                    }
                }
            } else {
                let ev_hashes = case.receipt.actions[action_idx].evidence_hashes.clone();
                let exec_res = execute_prepared(
                    engine,
                    &vid,
                    rule,
                    &snapshot.type_name,
                    &idempotency_key,
                    &snapshot.params,
                    &ev_hashes,
                    &sources,
                    Some(challenge.clone()),
                )
                .await?;
                apply_exec_result(&mut case.receipt, action_idx, exec_res);
            }

            finalize_post_action_update(engine, &mut case, &sources).await?;
            engine
                .store
                .append_ledger(
                    "approval",
                    &format!(
                        "{vid}:{}:{}",
                        challenge.escalation_id, attestation.payload.approver_id
                    ),
                )
                .await?;
            Ok(case.receipt)
        }
        _ => Err(KeelError::Blocked {
            code: ReasonCode::ApprovalInvalid,
            detail: "unsupported approval decision".to_string(),
        }),
    }
}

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

fn apply_exec_result(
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

async fn finalize_post_action_update(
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

async fn resign_and_store_case(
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

fn blocked(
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

async fn recheck_volatile(engine: &Engine, sources: &[StoredSource]) -> Result<(), ReasonCode> {
    for source in sources {
        for number in &source.numbers {
            let Some(field) = &number.field else {
                continue;
            };
            let Some(rule) = engine.policy.fields.get(field) else {
                continue;
            };
            if !rule.volatile {
                continue;
            }
            if let Some(retrieved) = source.retrieved_at_ms
                && let Some(shelf) = rule.shelf_life_ms
            {
                let age = engine.clock.now_ms().saturating_sub(retrieved);
                if age > i64::try_from(shelf).unwrap_or(i64::MAX) {
                    return Err(ReasonCode::VolatileChanged);
                }
            }
            let refreshed = engine
                .refresh
                .refresh(&source.source_id, field)
                .await
                .map_err(|_| ReasonCode::VolatileChanged)?;
            let Some(raw) = refreshed else {
                return Err(ReasonCode::VolatileChanged);
            };
            let new_source =
                ingest(&raw, &engine.policy).map_err(|_| ReasonCode::VolatileChanged)?;
            let same = new_source.numbers.iter().any(|item| {
                item.field.as_ref() == Some(field)
                    && item.numer == number.numer
                    && item.denom == number.denom
                    && item.unit == number.unit
            });
            if !same {
                return Err(ReasonCode::VolatileChanged);
            }
        }
    }
    Ok(())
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
