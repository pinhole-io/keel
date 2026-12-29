//! `Verifier` for the in-process engine, plus the remote client.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use async_trait::async_trait;
use keel_protocol::{
    ApprovalAttestation, Claim, ClaimId, ClaimKind, Draft, DraftId, ExecutionReport, Feedback,
    HANDOFF_DOMAIN, HandoffEnvelope, IntentId, PROTOCOL_VERSION, PinnedContext, ReasonCode,
    Receipt, SignedEnvelope, SourceId, Status, TrustTier, VerificationId, verify_handoff,
};

use crate::engine::{
    CallDecision, ChildReturn, Engine, EvidenceHit, EvidenceQuery, FinishDecision, Keel,
    ProposedCall, ReturnDecision, ToolResult, TurnClose, Verifier,
};
use crate::error::KeelError;
use crate::ingest::{self, RawBody, RawSource, tier_name};
use crate::judge;
use crate::policy::ActionMode;
use crate::record::StoredSource;

mod sentence;

pub use sentence::{RemoteVerifier, audit_chain, citation_markdown};
use sentence::{register, register_lenient, reply_draft, sentence_feedback, simple, store_source};

#[async_trait]
impl Verifier for Keel {
    async fn register_source(&self, raw: RawSource) -> Result<StoredSource, KeelError> {
        register(&self.engine, raw).await
    }

    async fn submit_draft(
        &self,
        draft: keel_protocol::Draft,
    ) -> Result<keel_protocol::Receipt, KeelError> {
        judge::submit(&self.engine, draft, true).await
    }

    async fn submit_draft_with_context(
        &self,
        draft: keel_protocol::Draft,
        pinned: PinnedContext,
    ) -> Result<keel_protocol::Receipt, KeelError> {
        judge::submit_with_context(
            &self.engine,
            draft,
            pinned,
            true,
            &self.engine.policy,
            self.engine.decider.as_ref(),
        )
        .await
    }

    async fn get_receipt(
        &self,
        id: &VerificationId,
    ) -> Result<Option<keel_protocol::Receipt>, KeelError> {
        Ok(self
            .engine
            .store
            .get_case(id.as_str())
            .await?
            .map(|case| case.receipt))
    }

    async fn get_signed_receipt(
        &self,
        id: &VerificationId,
    ) -> Result<Option<SignedEnvelope<Receipt>>, KeelError> {
        Ok(self
            .engine
            .store
            .get_case(id.as_str())
            .await?
            .and_then(|case| case.signed_receipt))
    }

    async fn submit_approval(
        &self,
        attestation: SignedEnvelope<ApprovalAttestation>,
    ) -> Result<Receipt, KeelError> {
        crate::action::submit_approval(&self.engine, attestation).await
    }

    async fn reconcile_action(&self, report: ExecutionReport) -> Result<Receipt, KeelError> {
        crate::action::reconcile_action(&self.engine, report).await
    }

    async fn admit_envelope(
        &self,
        envelope: SignedEnvelope<HandoffEnvelope>,
    ) -> Result<StoredSource, KeelError> {
        verify_handoff(
            &envelope,
            &self.engine.trust_policy,
            self.engine.clock.now_ms(),
        )?;
        let text = envelope
            .payload
            .receipt
            .rendered_text
            .clone()
            .filter(|t| !t.trim().is_empty())
            .ok_or_else(|| KeelError::Blocked {
                code: ReasonCode::SourceInvalid,
                detail: "handoff receipt has no rendered text".to_string(),
            })?;
        let floor = envelope.payload.floor_tier;
        let raw = RawSource {
            source_id: Some(envelope.payload.receipt.verification_id.to_string()),
            adapter_id: "handoff".to_string(),
            adapter_version: "1".to_string(),
            trust_tier: TrustTier::Verified,
            floor_tier: Some(floor),
            citable: true,
            retrieved_at_ms: Some(envelope.payload.receipt.issued_at_ms),
            origins: envelope.payload.parent_digests.clone(),
            body: RawBody::Text {
                text,
                locale: Some("us".to_string()),
            },
        };
        let mut stored = ingest::ingest_lenient(&raw, &self.engine.policy)?;
        stored.trust_tier = "verified".to_string();
        stored.floor_tier = tier_name(floor);
        let saved = store_source(&self.engine, stored).await?;
        self.engine
            .store
            .append_ledger("admit_envelope", &saved.source_id)
            .await?;
        Ok(saved)
    }

    async fn find_evidence(&self, query: &EvidenceQuery) -> Result<Vec<EvidenceHit>, KeelError> {
        let sources = self.engine.store.list_sources().await?;
        let mut hits = Vec::new();
        for source in sources {
            if !source.citable || source.invalid {
                continue;
            }
            for (start, end) in crate::coverage::sentence_spans(&source.text) {
                let quote = source.text[start..end].to_string();
                let score = ingest::overlap_score(&query.text, &quote);
                if score == 0 {
                    continue;
                }
                hits.push(EvidenceHit {
                    source_id: SourceId::new(source.source_id.clone()).map_err(|_| {
                        KeelError::Blocked {
                            code: ReasonCode::InvalidDraft,
                            detail: "source id".to_string(),
                        }
                    })?,
                    start,
                    end,
                    quote,
                    score,
                });
            }
        }
        hits.sort_by_key(|hit| std::cmp::Reverse(hit.score));
        hits.truncate(query.limit.max(1));
        Ok(hits)
    }

    async fn after_tool(&self, result: ToolResult) -> Result<StoredSource, KeelError> {
        let tier = self
            .engine
            .policy
            .tools
            .get(&result.tool)
            .map(|rule| rule.tier.as_str())
            .unwrap_or("provisional");
        let trust = match tier {
            "authoritative" => TrustTier::Authoritative,
            "verified" => TrustTier::Verified,
            _ => TrustTier::Provisional,
        };
        let raw = RawSource {
            source_id: None,
            adapter_id: format!("tool:{}", result.tool),
            adapter_version: "1".to_string(),
            trust_tier: trust,
            floor_tier: Some(trust),
            citable: true,
            retrieved_at_ms: Some(self.engine.clock.now_ms()),
            origins: Vec::new(),
            body: RawBody::Json(result.body),
        };
        register(&self.engine, raw).await
    }

    async fn before_tool(&self, call: ProposedCall) -> Result<CallDecision, KeelError> {
        let Some(rule) = self.engine.policy.tools.get(&call.tool) else {
            return Ok(CallDecision {
                allowed: true,
                reason: None,
                receipt: None,
            });
        };
        if !rule.gated {
            return Ok(CallDecision {
                allowed: true,
                reason: None,
                receipt: None,
            });
        }
        if matches!(rule.mode, ActionMode::DraftOnly) {
            return Ok(CallDecision {
                allowed: false,
                reason: Some(simple(ReasonCode::Unsupported, "draft-only tool")),
                receipt: None,
            });
        }
        let Some(draft) = call.draft else {
            return Ok(CallDecision {
                allowed: false,
                reason: Some(simple(
                    ReasonCode::InvalidDraft,
                    "per-call tool needs a draft",
                )),
                receipt: None,
            });
        };
        let receipt = judge::submit_with_context(
            &self.engine,
            draft,
            call.pinned,
            true,
            &self.engine.policy,
            self.engine.decider.as_ref(),
        )
        .await?;
        let allowed = receipt.status == keel_protocol::Status::Verified;
        Ok(CallDecision {
            allowed,
            reason: if allowed {
                None
            } else {
                receipt.feedback.first().cloned()
            },
            receipt: Some(receipt),
        })
    }

    async fn before_finish(&self, turn: TurnClose) -> Result<FinishDecision, KeelError> {
        let draft = reply_draft(&turn)?;
        let receipt = judge::submit(&self.engine, draft, true).await?;
        if receipt.status == Status::Verified {
            return Ok(FinishDecision {
                allowed: true,
                reason: None,
                rendered_text: receipt.rendered_text,
                feedback: Vec::new(),
                verification_id: Some(receipt.verification_id),
            });
        }
        let feedback = sentence_feedback(&turn.assistant_text, &receipt);
        Ok(FinishDecision {
            allowed: false,
            reason: feedback.first().cloned(),
            rendered_text: None,
            feedback,
            verification_id: None,
        })
    }

    async fn before_subagent_return(
        &self,
        child: ChildReturn,
    ) -> Result<ReturnDecision, KeelError> {
        let receipt_source = if let Some(handoff) = child.handoff {
            match self.admit_envelope(handoff).await {
                Ok(stored) => SourceId::new(stored.source_id).ok(),
                Err(KeelError::Blocked { code, detail }) => {
                    return Ok(ReturnDecision {
                        allowed: false,
                        reason: Some(simple(code, &detail)),
                        notes_source: None,
                        receipt_source: None,
                    });
                }
                Err(err) => {
                    return Ok(ReturnDecision {
                        allowed: false,
                        reason: Some(simple(ReasonCode::ApprovalInvalid, &err.to_string())),
                        notes_source: None,
                        receipt_source: None,
                    });
                }
            }
        } else {
            let Some(receipt_id) = &child.receipt_id else {
                return Ok(ReturnDecision {
                    allowed: false,
                    reason: Some(simple(ReasonCode::Ungrounded, "subagent has no receipt")),
                    notes_source: None,
                    receipt_source: None,
                });
            };
            let Some(case) = self.engine.store.get_case(receipt_id.as_str()).await? else {
                return Ok(ReturnDecision {
                    allowed: false,
                    reason: Some(simple(ReasonCode::SourceInvalid, "unknown receipt")),
                    notes_source: None,
                    receipt_source: None,
                });
            };
            if case.status != "verified" {
                return Ok(ReturnDecision {
                    allowed: false,
                    reason: Some(simple(ReasonCode::Ungrounded, "receipt is not verified")),
                    notes_source: None,
                    receipt_source: None,
                });
            }
            match self.engine.store.get_source(receipt_id.as_str()).await? {
                Some(source) => SourceId::new(source.source_id).ok(),
                None => None,
            }
        };
        let notes_source = if let Some(notes) = child.notes.filter(|text| !text.trim().is_empty()) {
            let raw = RawSource {
                source_id: None,
                adapter_id: "notes".to_string(),
                adapter_version: "1".to_string(),
                trust_tier: TrustTier::Provisional,
                floor_tier: Some(TrustTier::Provisional),
                citable: false,
                retrieved_at_ms: Some(self.engine.clock.now_ms()),
                origins: Vec::new(),
                body: RawBody::Text {
                    text: notes,
                    locale: None,
                },
            };
            Some(
                SourceId::new(register_lenient(&self.engine, raw).await?.source_id).map_err(
                    |_| KeelError::Blocked {
                        code: ReasonCode::InvalidDraft,
                        detail: "notes".to_string(),
                    },
                )?,
            )
        } else {
            None
        };
        Ok(ReturnDecision {
            allowed: true,
            reason: None,
            notes_source,
            receipt_source,
        })
    }
}

#[cfg(test)]
mod tests;
