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

async fn register(engine: &Engine, raw: RawSource) -> Result<StoredSource, KeelError> {
    store_source(engine, ingest::ingest(&raw, &engine.policy)?).await
}

async fn register_lenient(engine: &Engine, raw: RawSource) -> Result<StoredSource, KeelError> {
    store_source(engine, ingest::ingest_lenient(&raw, &engine.policy)?).await
}

async fn store_source(engine: &Engine, stored: StoredSource) -> Result<StoredSource, KeelError> {
    if stored.text.len() > engine.bounds.max_source_bytes {
        return Err(KeelError::Blocked {
            code: ReasonCode::Bounds,
            detail: "source too large".to_string(),
        });
    }
    if let Some(existing) = engine.store.get_source(&stored.source_id).await? {
        if existing.source_hash != stored.source_hash {
            return Err(KeelError::Blocked {
                code: ReasonCode::DraftConflict,
                detail: stored.source_id,
            });
        }
        return Ok(existing);
    }
    engine.store.put_source(stored.clone()).await?;
    engine
        .store
        .append_ledger("source", &stored.source_id)
        .await?;
    Ok(stored)
}

fn reply_draft(turn: &TurnClose) -> Result<Draft, KeelError> {
    let text = crate::normalizer::canonicalize(&turn.assistant_text);
    let spans = crate::coverage::sentence_spans(&text);
    let mut claims = Vec::new();
    let mut index = 0;
    while index < spans.len() {
        if text[spans[index].0..spans[index].1].trim().is_empty() {
            index += 1;
            continue;
        }
        let start = spans[index].0;
        let mut end_index = index;
        while end_index + 1 < spans.len() && !claim_is_unique(&text, start, spans[end_index].1) {
            end_index += 1;
        }
        let sentence = text[start..spans[end_index].1].to_string();
        let claim_id = if end_index == index {
            format!("s{index}")
        } else {
            format!("s{index}-{end_index}")
        };
        claims.push(Claim {
            claim_id: ClaimId::new(claim_id).map_err(|_| invalid("claim id"))?,
            kind: ClaimKind::Fact,
            text: sentence,
            premises: Vec::new(),
            policy_ref: None,
        });
        index = end_index + 1;
    }
    let sources = turn
        .inputs
        .iter()
        .map(|id| id.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    let hash = crate::hashutil::sha256_hex(
        format!("{}\n{text}\n{sources}", turn.session_id.as_str()).as_bytes(),
    );
    Ok(Draft {
        draft_id: DraftId::new(format!("r{}", &hash[..32])).map_err(|_| invalid("draft id"))?,
        agent_id: turn.agent_id.clone(),
        session_id: turn.session_id.clone(),
        parent_agent_id: None,
        intent: IntentId::new("reply").map_err(|_| invalid("intent"))?,
        text,
        claims,
        expressions: BTreeMap::new(),
        actions: Vec::new(),
        inputs: turn.inputs.clone(),
        allow_quarantined: Vec::new(),
    })
}

fn sentence_feedback(text: &str, receipt: &Receipt) -> Vec<Feedback> {
    let canonical = crate::normalizer::canonicalize(text);
    let sentences = crate::coverage::sentence_spans(&canonical);
    receipt
        .feedback
        .iter()
        .map(|item| Feedback {
            claim_id: item.claim_id.clone(),
            reason_code: item.reason_code,
            detail: sentence_of(item, &canonical, &sentences),
            missing: item.missing.clone(),
        })
        .collect()
}

fn sentence_of(item: &Feedback, text: &str, sentences: &[(usize, usize)]) -> String {
    if let Some((start, end)) = quantity_span(&item.detail)
        && let Some(sentence) = sentences
            .iter()
            .find(|(sentence_start, sentence_end)| start >= *sentence_start && end <= *sentence_end)
    {
        return text[sentence.0..sentence.1].trim().to_string();
    }
    if let Some(id) = &item.claim_id
        && let Some(sentence) = claim_sentence(id.as_str(), text, sentences)
    {
        return sentence;
    }
    item.detail.clone()
}

/// A claim covers one ICU sentence, or several when one sentence is not unique.
fn claim_is_unique(text: &str, start: usize, end: usize) -> bool {
    let sentence = &text[start..end];
    if sentence.trim().is_empty() {
        return false;
    }
    match text.find(sentence) {
        Some(found) if found == start => !text[end..].contains(sentence),
        _ => false,
    }
}

fn claim_sentence(id: &str, text: &str, sentences: &[(usize, usize)]) -> Option<String> {
    let rest = id.strip_prefix('s')?;
    let (first, last) = match rest.split_once('-') {
        Some((first, last)) => (first.parse::<usize>().ok()?, last.parse::<usize>().ok()?),
        None => {
            let index = rest.parse::<usize>().ok()?;
            (index, index)
        }
    };
    let (start, _) = sentences.get(first)?;
    let (_, end) = sentences.get(last)?;
    if start > end {
        return None;
    }
    Some(text[*start..*end].trim().to_string())
}

fn quantity_span(detail: &str) -> Option<(usize, usize)> {
    let rest = detail.strip_prefix("raw quantity at ")?;
    let (start, end) = rest.split_once("..")?;
    Some((start.parse().ok()?, end.parse().ok()?))
}

fn invalid(detail: &str) -> KeelError {
    KeelError::Blocked {
        code: ReasonCode::InvalidDraft,
        detail: detail.to_string(),
    }
}

fn simple(code: ReasonCode, detail: &str) -> Feedback {
    Feedback {
        claim_id: None,
        reason_code: code,
        detail: detail.to_string(),
        missing: Vec::new(),
    }
}

/// Remote `Verifier`. Ungated registrations spool on the client when the socket is down.
pub struct RemoteVerifier {
    /// Unix socket path.
    pub socket: PathBuf,
    /// Spool directory for ungated tool results.
    pub spool: PathBuf,
    /// In-process engine used by tests of the spool. Production leaves this empty.
    pub fallback: Option<Arc<Keel>>,
}

impl RemoteVerifier {
    /// Queue a tool body and return its hash.
    pub fn spool_tool(&self, body: &serde_json::Value) -> Result<String, KeelError> {
        std::fs::create_dir_all(&self.spool).map_err(|err| KeelError::Store(err.to_string()))?;
        let bytes = serde_json::to_vec(body).map_err(|err| KeelError::Store(err.to_string()))?;
        let hash = crate::hashutil::sha256_hex(&bytes);
        let path = self.spool.join(format!("{hash}.json"));
        std::fs::write(path, bytes).map_err(|err| KeelError::Store(err.to_string()))?;
        Ok(hash)
    }
}

impl Keel {
    /// Export a verified receipt as a signed portable [`HandoffEnvelope`].
    pub async fn export_handoff(
        &self,
        id: &VerificationId,
    ) -> Result<SignedEnvelope<HandoffEnvelope>, KeelError> {
        let Some(signer) = &self.engine.receipt_signer else {
            return Err(KeelError::Blocked {
                code: ReasonCode::Unsupported,
                detail: "no receipt signing key configured".to_string(),
            });
        };
        let Some(case) = self.engine.store.get_case(id.as_str()).await? else {
            return Err(KeelError::Blocked {
                code: ReasonCode::SourceInvalid,
                detail: format!("unknown receipt {id}"),
            });
        };
        if case.receipt.status != Status::Verified {
            return Err(KeelError::Blocked {
                code: ReasonCode::Ungrounded,
                detail: "receipt is not verified".to_string(),
            });
        }
        let floor_tier = case
            .receipt
            .claims
            .iter()
            .flat_map(|claim| claim.evidence.iter().map(|ev| ev.floor_tier))
            .reduce(TrustTier::min)
            .map(|tier| tier.min(TrustTier::Verified))
            .unwrap_or(TrustTier::Verified);
        let evidence_hashes: Vec<String> = case
            .receipt
            .claims
            .iter()
            .flat_map(|claim| claim.evidence.iter().map(|ev| ev.source_hash.clone()))
            .collect();
        let parent_digests = case.receipt.provenance.parent_receipt_hashes.clone();
        let handoff = HandoffEnvelope {
            protocol_version: PROTOCOL_VERSION.to_string(),
            receipt: case.receipt,
            evidence_hashes,
            floor_tier,
            parent_digests,
            issuer_key_id: self.engine.receipt_key_id.clone(),
        };
        Ok(SignedEnvelope::sign(
            HANDOFF_DOMAIN,
            handoff,
            signer,
            self.engine.receipt_key_id.clone(),
        )?)
    }
}

/// Walk the ledger and report the first broken link.
pub fn audit_chain(rows: &[crate::record::StoredLedger]) -> Result<(), String> {
    let mut prev = "0".repeat(64);
    for row in rows {
        if row.prev_hash != prev {
            return Err(format!("seq {} prev mismatch", row.seq));
        }
        let hash =
            crate::hashutil::sha256_hex(format!("{}\n{}", row.prev_hash, row.body).as_bytes());
        if hash != row.hash {
            return Err(format!("seq {} hash mismatch", row.seq));
        }
        prev = row.hash.clone();
    }
    Ok(())
}

/// Markdown with a link on each citation run.
pub fn citation_markdown(doc: &keel_protocol::RenderDocument) -> String {
    let mut out = String::new();
    for run in &doc.runs {
        match run {
            keel_protocol::RenderRun::Text { text } => out.push_str(text),
            keel_protocol::RenderRun::Citation {
                text,
                source_id,
                span,
                ..
            } => {
                out.push_str(&format!(
                    "[{text}](keel://source/{source_id}#{}-{})",
                    span.start, span.end
                ));
            }
            _ => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::reply_draft;
    use crate::engine::TurnClose;
    use keel_protocol::{AgentId, SessionId};

    #[test]
    fn a_list_marker_that_appears_twice_stays_covered() {
        let turn = TurnClose {
            session_id: match SessionId::new("session") {
                Ok(id) => id,
                Err(_) => panic!("session id"),
            },
            agent_id: match AgentId::new("agent") {
                Ok(id) => id,
                Err(_) => panic!("agent id"),
            },
            assistant_text: "Use resolver 2. Members follow.\n\n2. Run the server.\n".to_string(),
            inputs: Vec::new(),
        };
        let draft = match reply_draft(&turn) {
            Ok(draft) => draft,
            Err(_) => panic!("draft"),
        };
        assert!(crate::coverage::cover_draft(&draft).is_ok());
        assert!(
            draft
                .claims
                .iter()
                .any(|claim| claim.text.contains("Run the server"))
        );
    }
}
