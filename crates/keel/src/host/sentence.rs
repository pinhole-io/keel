use super::*;

pub(super) async fn register(engine: &Engine, raw: RawSource) -> Result<StoredSource, KeelError> {
    store_source(engine, ingest::ingest(&raw, &engine.policy)?).await
}

pub(super) async fn register_lenient(
    engine: &Engine,
    raw: RawSource,
) -> Result<StoredSource, KeelError> {
    store_source(engine, ingest::ingest_lenient(&raw, &engine.policy)?).await
}

pub(super) async fn store_source(
    engine: &Engine,
    stored: StoredSource,
) -> Result<StoredSource, KeelError> {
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

pub(super) fn reply_draft(turn: &TurnClose) -> Result<Draft, KeelError> {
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

pub(super) fn sentence_feedback(text: &str, receipt: &Receipt) -> Vec<Feedback> {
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

pub(super) fn sentence_of(item: &Feedback, text: &str, sentences: &[(usize, usize)]) -> String {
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
pub(super) fn claim_is_unique(text: &str, start: usize, end: usize) -> bool {
    let sentence = &text[start..end];
    if sentence.trim().is_empty() {
        return false;
    }
    match text.find(sentence) {
        Some(found) if found == start => !text[end..].contains(sentence),
        _ => false,
    }
}

pub(super) fn claim_sentence(id: &str, text: &str, sentences: &[(usize, usize)]) -> Option<String> {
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

pub(super) fn quantity_span(detail: &str) -> Option<(usize, usize)> {
    let rest = detail.strip_prefix("raw quantity at ")?;
    let (start, end) = rest.split_once("..")?;
    Some((start.parse().ok()?, end.parse().ok()?))
}

pub(super) fn invalid(detail: &str) -> KeelError {
    KeelError::Blocked {
        code: ReasonCode::InvalidDraft,
        detail: detail.to_string(),
    }
}

pub(super) fn simple(code: ReasonCode, detail: &str) -> Feedback {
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
