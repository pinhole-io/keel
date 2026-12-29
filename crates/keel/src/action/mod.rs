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

mod action_reconcile;
mod approval;
mod execute;

use action_reconcile::blocked;
pub use action_reconcile::json_refresh;
pub(crate) use action_reconcile::reconcile_action;
pub(crate) use approval::submit_approval;
use execute::{evaluate_limits, execute_prepared, resolve_and_validate_params};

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
