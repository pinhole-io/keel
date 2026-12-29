use super::action_reconcile::{
    apply_exec_result, finalize_post_action_update, resign_and_store_case,
};
use super::*;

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

pub(super) async fn recheck_volatile(
    engine: &Engine,
    sources: &[StoredSource],
) -> Result<(), ReasonCode> {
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
