//! `Verifier` for the in-process engine, plus the remote client.

use std::path::PathBuf;
use std::sync::Arc;

use async_trait::async_trait;
use keel_protocol::{Feedback, ReasonCode, SourceId, TrustTier, VerificationId};

use crate::engine::{
    CallDecision, ChildReturn, Engine, EvidenceHit, EvidenceQuery, FinishDecision, Keel,
    ProposedCall, ReturnDecision, ToolResult, TurnClose, Verifier,
};
use crate::error::KeelError;
use crate::ingest::{self, RawBody, RawSource};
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
        let receipt = judge::submit(&self.engine, draft, true).await?;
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
        let found = self
            .engine
            .store
            .find_rendered(turn.session_id.as_str(), &turn.assistant_text)
            .await?;
        if found.is_some() {
            return Ok(FinishDecision {
                allowed: true,
                reason: None,
            });
        }
        Ok(FinishDecision {
            allowed: false,
            reason: Some(simple(
                ReasonCode::Ungrounded,
                "no verified receipt for this text",
            )),
        })
    }

    async fn before_subagent_return(
        &self,
        child: ChildReturn,
    ) -> Result<ReturnDecision, KeelError> {
        let Some(receipt_id) = &child.receipt_id else {
            return Ok(ReturnDecision {
                allowed: false,
                reason: Some(simple(ReasonCode::Ungrounded, "subagent has no receipt")),
                notes_source: None,
            });
        };
        let Some(case) = self.engine.store.get_case(receipt_id.as_str()).await? else {
            return Ok(ReturnDecision {
                allowed: false,
                reason: Some(simple(ReasonCode::SourceInvalid, "unknown receipt")),
                notes_source: None,
            });
        };
        if case.status != "verified" {
            return Ok(ReturnDecision {
                allowed: false,
                reason: Some(simple(ReasonCode::Ungrounded, "receipt is not verified")),
                notes_source: None,
            });
        }
        let notes_source = if let Some(notes) = child.notes {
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
                SourceId::new(register(&self.engine, raw).await?.source_id).map_err(|_| {
                    KeelError::Blocked {
                        code: ReasonCode::InvalidDraft,
                        detail: "notes".to_string(),
                    }
                })?,
            )
        } else {
            None
        };
        Ok(ReturnDecision {
            allowed: true,
            reason: None,
            notes_source,
        })
    }
}

async fn register(engine: &Engine, raw: RawSource) -> Result<StoredSource, KeelError> {
    let stored = ingest::ingest(&raw, &engine.policy)?;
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
        }
    }
    out
}
