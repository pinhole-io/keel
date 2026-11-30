//! Action lane. Authorization finishes before any executor runs.

use keel_protocol::{
    ActionAuthorization, ActionDecision, ActionRequest, ExecutionState, ReasonCode, Status,
};

use crate::engine::Engine;
use crate::error::KeelError;
use crate::ingest::{RawBody, ingest, tier_parse};
use crate::record::{IdemRecord, StoredSource};

pub(crate) struct ActionOutcome {
    pub decisions: Vec<ActionDecision>,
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

/// Authorize and maybe execute. A failed claim must not call this.
pub(crate) async fn run_actions(
    engine: &Engine,
    verification_id: &str,
    actions: &[ActionRequest],
    evidence_hashes: &[String],
    gate: ActionGate,
    sources: &[StoredSource],
    cited_clauses: &[String],
) -> Result<ActionOutcome, KeelError> {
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
    let mut decisions = Vec::new();
    for action in actions {
        let Some(rule) = engine.policy.action(&action.type_name) else {
            return Ok(blocked(
                actions,
                evidence_hashes,
                Status::Rejected,
                ReasonCode::UnknownIntent,
            ));
        };
        if stricter && matches!(rule.mode, crate::policy::ActionMode::PerCall) {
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
        if let Some(record) = engine
            .store
            .idempotency_get(&action.idempotency_key)
            .await?
        {
            if record.state == "started" {
                return Ok(blocked(
                    actions,
                    evidence_hashes,
                    Status::NeedsReview,
                    ReasonCode::IdempotentInFlight,
                ));
            }
            if record.state == "executed" {
                decisions.push(ActionDecision {
                    type_name: action.type_name.clone(),
                    decision: ActionAuthorization::Authorized,
                    execution: ExecutionState::Executed,
                    evidence_hashes: evidence_hashes.to_vec(),
                    idempotency_key: action.idempotency_key.clone(),
                });
                continue;
            }
        }
        let now = engine.clock.now_ms();
        let mut keys = Vec::new();
        for name in &rule.lock_scope {
            if let Some(value) = action.params.get(name) {
                keys.push(format!("{}:{value}", action.type_name));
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
            return Ok(blocked(
                actions,
                evidence_hashes,
                Status::Rejected,
                ReasonCode::LockHeld,
            ));
        }
        if let Err(code) = recheck_volatile(engine, sources).await {
            let _ = engine.store.release_leases(verification_id).await;
            return Ok(blocked(actions, evidence_hashes, Status::NeedsReview, code));
        }
        engine
            .store
            .idempotency_put(IdemRecord {
                key: action.idempotency_key.clone(),
                state: "started".to_string(),
                verification_id: verification_id.to_string(),
                note: String::new(),
            })
            .await?;
        let Some(executor) = engine.executors.get(&action.type_name) else {
            engine
                .store
                .idempotency_put(IdemRecord {
                    key: action.idempotency_key.clone(),
                    state: "failed".to_string(),
                    verification_id: verification_id.to_string(),
                    note: "no executor".to_string(),
                })
                .await?;
            let _ = engine.store.release_leases(verification_id).await;
            return Ok(blocked(
                actions,
                evidence_hashes,
                Status::NeedsReview,
                ReasonCode::Unsupported,
            ));
        };
        let ran = executor.execute(&action.type_name, &action.params).await;
        let _ = engine.store.release_leases(verification_id).await;
        match ran {
            Ok(note) => {
                engine
                    .store
                    .idempotency_put(IdemRecord {
                        key: action.idempotency_key.clone(),
                        state: "executed".to_string(),
                        verification_id: verification_id.to_string(),
                        note,
                    })
                    .await?;
                decisions.push(ActionDecision {
                    type_name: action.type_name.clone(),
                    decision: ActionAuthorization::Authorized,
                    execution: ExecutionState::Executed,
                    evidence_hashes: evidence_hashes.to_vec(),
                    idempotency_key: action.idempotency_key.clone(),
                });
            }
            Err(_) => {
                engine
                    .store
                    .idempotency_put(IdemRecord {
                        key: action.idempotency_key.clone(),
                        state: "failed".to_string(),
                        verification_id: verification_id.to_string(),
                        note: "executor failed".to_string(),
                    })
                    .await?;
                return Ok(blocked(
                    actions,
                    evidence_hashes,
                    Status::NeedsReview,
                    ReasonCode::Unsupported,
                ));
            }
        }
    }
    Ok(ActionOutcome {
        decisions,
        status: Status::Verified,
        feedback_code: None,
        detail: String::new(),
    })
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
            })
            .collect(),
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
