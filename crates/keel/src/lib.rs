//! Keel is a closed-world verification SDK.
//!
//! A host builds a [`Keel`] and calls [`Verifier`]. Harn is the first in-process host.
//! `keeld` serves the same trait over MCP.

mod action;
mod coverage;
mod decide;
mod engine;
mod error;
mod formula;
mod hashutil;
mod host;
mod ingest;
mod judge;
mod normalizer;
mod policy;
mod quantity;
mod record;
mod rpc;
mod store;

pub use action::json_refresh;
pub use decide::{
    ChoiceAnswer, ChoiceCall, ChoiceOption, DecideError, Decider, ScriptedDecider, Thresholds,
};
pub use engine::{
    Builder, CallDecision, ChildReturn, Clock, EvidenceHit, EvidenceQuery, ExecutionFailure,
    ExecutionOutcome, Executor, FinishDecision, InvariantChecker, Keel, ManualClock, NoRefresh,
    ProposedCall, RejectingChecker, ReturnDecision, SystemClock, ToolResult, TurnClose, Verifier,
    VolatileRead,
};
pub use error::KeelError;
pub use formula::{FunctionArgs, FunctionLibrary, RegisteredFunction};
pub use host::{RemoteVerifier, audit_chain, citation_markdown};
pub use ingest::{RawBody, RawSource};
pub use keel_protocol::*;
pub use policy::{
    ActionMode, ActionRule, Approval, ClauseDraft, FieldRule, FormulaRule, FormulaTest,
    InferenceRule, IntentRule, Limits, Policy, PolicyDraft, PolicyVerifyingKey, PreviewRow,
    ToolRule, compile_policy,
};
pub use quantity::Quantity;
pub use record::{ResolvedActionSnapshot, StoredCase, StoredLedger, StoredSource};
pub use rpc::{serve_stdio, serve_unix};
pub use store::{MemoryStore, SqliteStore, Store};

use std::sync::Arc;

use ed25519_dalek::VerifyingKey;

/// Open one SQLite store and an approved policy. The model id must be `scripted`.
pub fn open_sqlite(
    db: &std::path::Path,
    policy_bytes: &[u8],
    verifying_key_hex: &str,
) -> Result<Keel, KeelError> {
    let model = std::env::var("KEEL_MODEL").unwrap_or_else(|_| "scripted".to_string());
    if model != "scripted" {
        return Err(KeelError::Blocked {
            code: ReasonCode::Unsupported,
            detail: "unknown model id".to_string(),
        });
    }
    open_sqlite_with(
        db,
        policy_bytes,
        verifying_key_hex,
        Arc::new(ScriptedDecider::permissive()),
        Thresholds::scripted(),
    )
}

/// Open one SQLite store with a caller-supplied decider.
pub fn open_sqlite_with(
    db: &std::path::Path,
    policy_bytes: &[u8],
    verifying_key_hex: &str,
    decider: Arc<dyn Decider>,
    thresholds: Thresholds,
) -> Result<Keel, KeelError> {
    let policy = serde_json::from_slice(policy_bytes).map_err(|_| KeelError::Signature)?;
    let decoded = hex::decode(verifying_key_hex.trim()).map_err(|_| KeelError::Signature)?;
    if decoded.len() != 32 {
        return Err(KeelError::Signature);
    }
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&decoded);
    let key = VerifyingKey::from_bytes(&bytes).map_err(|_| KeelError::Signature)?;
    let store = SqliteStore::open(db).map_err(|err| KeelError::Store(err.to_string()))?;
    Keel::builder()
        .store(Arc::new(store))
        .decider(decider)
        .policy(policy, key)
        .thresholds(thresholds)
        .build()
}

/// Open one SQLite store and a hybrid-signed (`Ed25519 + ML-DSA-65`) policy.
pub fn open_sqlite_hybrid(
    db: &std::path::Path,
    policy_bytes: &[u8],
    verifying_key_hex: &str,
) -> Result<Keel, KeelError> {
    let model = std::env::var("KEEL_MODEL").unwrap_or_else(|_| "scripted".to_string());
    if model != "scripted" {
        return Err(KeelError::Blocked {
            code: ReasonCode::Unsupported,
            detail: "unknown model id".to_string(),
        });
    }
    open_sqlite_with_hybrid(
        db,
        policy_bytes,
        verifying_key_hex,
        Arc::new(ScriptedDecider::permissive()),
        Thresholds::scripted(),
    )
}

/// Open one SQLite store and a hybrid-signed (`Ed25519 + ML-DSA-65`) policy with a caller-supplied decider.
pub fn open_sqlite_with_hybrid(
    db: &std::path::Path,
    policy_bytes: &[u8],
    verifying_key_hex: &str,
    decider: Arc<dyn Decider>,
    thresholds: Thresholds,
) -> Result<Keel, KeelError> {
    let policy: Policy = serde_json::from_slice(policy_bytes).map_err(|_| KeelError::Signature)?;
    let key = HybridVerifyingKey::from_hex(verifying_key_hex)?;
    let store = SqliteStore::open(db).map_err(|err| KeelError::Store(err.to_string()))?;
    Keel::builder()
        .store(Arc::new(store))
        .decider(decider)
        .policy_hybrid(policy, key)
        .thresholds(thresholds)
        .build()
}

impl Keel {
    /// Mark a source invalid and stale every dependent receipt.
    pub async fn invalidate_source(&self, source_id: &str) -> Result<(), KeelError> {
        let Some(mut source) = self.engine.store.get_source(source_id).await? else {
            return Err(KeelError::Blocked {
                code: ReasonCode::SourceInvalid,
                detail: source_id.to_string(),
            });
        };
        source.invalid = true;
        self.engine.store.put_source(source).await?;
        self.engine
            .store
            .append_ledger("invalidate", source_id)
            .await?;
        self.engine.store.mark_stale_from(source_id).await?;
        Ok(())
    }

    /// Clear a circuit-breaker pause. The caller records the human attestation separately.
    pub async fn clear_pause(&self, kind: &str, id: &str) -> Result<(), KeelError> {
        self.engine.store.pause_clear(kind, id).await?;
        self.engine
            .store
            .append_ledger("pause_clear", &format!("{kind}:{id}"))
            .await?;
        Ok(())
    }

    /// Replay stored drafts against a candidate policy using stored decider choices.
    pub async fn preview(
        &self,
        candidate: &Policy,
        key: &VerifyingKey,
    ) -> Result<Vec<PreviewRow>, KeelError> {
        candidate.verify_approval(key)?;
        self.preview_verified(candidate).await
    }

    /// Replay stored drafts against a hybrid-signed (`Ed25519 + ML-DSA-65`) candidate policy.
    pub async fn preview_hybrid(
        &self,
        candidate: &Policy,
        key: &HybridVerifyingKey,
    ) -> Result<Vec<PreviewRow>, KeelError> {
        candidate.verify_hybrid_approval(key)?;
        self.preview_verified(candidate).await
    }

    async fn preview_verified(&self, candidate: &Policy) -> Result<Vec<PreviewRow>, KeelError> {
        let cases = self.engine.store.list_cases().await?;
        let mut rows = Vec::new();
        for case in cases {
            let replay = decide::ReplayDecider {
                answers: case
                    .transcript_keys
                    .iter()
                    .cloned()
                    .zip(case.transcripts.iter().cloned())
                    .collect(),
            };
            let after =
                judge::submit_with(&self.engine, case.draft.clone(), false, candidate, &replay)
                    .await?;
            rows.push(PreviewRow {
                draft_id: case.draft_id,
                before: case.status,
                after: status_label(after.status),
            });
        }
        Ok(rows)
    }

    /// Check the hash chain.
    pub async fn audit(&self) -> Result<(), KeelError> {
        let rows = self.engine.store.ledger().await?;
        audit_chain(&rows).map_err(KeelError::Store)
    }

    /// Submit adversarial mutations. A verified mutation is a slip.
    pub async fn red_team(&self, draft: &Draft) -> Result<Vec<String>, KeelError> {
        let mut slips = Vec::new();
        for (name, mutated) in mutations(draft) {
            let receipt = self.submit_draft(mutated).await?;
            if receipt.status == Status::Verified {
                slips.push(name);
            }
        }
        Ok(slips)
    }

    /// Accept count, reject count, and whether the agent is on the stricter retry.
    pub async fn failure_settings(&self, agent_id: &str) -> Result<(u64, u64, bool), KeelError> {
        let (accepts, rejects) = self.engine.store.counter_get("agent", agent_id).await?;
        let total = accepts + rejects;
        let stricter = total > 0
            && (rejects as f64) / (total as f64) >= self.engine.policy.limits.agent_fail_rate;
        Ok((accepts, rejects, stricter))
    }

    /// Borrow the engine store.
    pub fn store(&self) -> &Arc<dyn Store> {
        &self.engine.store
    }
}

fn status_label(status: Status) -> String {
    match status {
        Status::Verified => "verified".to_string(),
        Status::Rejected => "rejected".to_string(),
        Status::NeedsReview => "needs_review".to_string(),
        _ => "unknown".to_string(),
    }
}

fn mutations(draft: &Draft) -> Vec<(String, Draft)> {
    let mut out = Vec::new();
    let mut dropped = draft.clone();
    if dropped.claims.pop().is_some() {
        dropped.draft_id = match DraftId::new(format!("{}-drop", draft.draft_id)) {
            Ok(id) => id,
            Err(_) => return out,
        };
        out.push(("dropped-claim".to_string(), dropped));
    }
    let mut swapped = draft.clone();
    if let Some(claim) = swapped.claims.first_mut() {
        claim.text = claim.text.replace("n:", "n:deadbeefdeadbeef");
        swapped.text = swapped.text.replace("n:", "n:deadbeefdeadbeef");
        swapped.draft_id = match DraftId::new(format!("{}-swap", draft.draft_id)) {
            Ok(id) => id,
            Err(_) => return out,
        };
        out.push(("swapped-token".to_string(), swapped));
    }
    out
}

/// Lean proof checker. It runs `lean` on `proof_dir/<invariant>.lean`.
pub struct LeanChecker {
    /// Directory of `.lean` files.
    pub proof_dir: std::path::PathBuf,
    /// Lean binary.
    pub lean_bin: std::path::PathBuf,
}

impl InvariantChecker for LeanChecker {
    fn check(&self, invariant: &str, _values: &[Quantity]) -> Result<(), String> {
        let proof = self.proof_dir.join(format!("{invariant}.lean"));
        if !proof.is_file() {
            return Err("missing proof".to_string());
        }
        match std::process::Command::new(&self.lean_bin)
            .arg(&proof)
            .output()
        {
            Ok(output) if output.status.success() => Ok(()),
            Ok(_) => Err("lean rejected the proof".to_string()),
            Err(_) => Err("lean is not available".to_string()),
        }
    }
}
