use super::*;

#[tokio::test]
async fn a_swapped_token_is_not_verified() {
    let (keel, _) = engine(Arc::new(CountingExecutor {
        calls: AtomicU64::new(0),
    }));
    let stored = source(&keel).await;
    let token = stored
        .numbers
        .first()
        .map(|number| number.token_id.clone())
        .expect_err_free();
    let (draft_id, agent_id, session_id, intent, claim_id) = ids();
    let text = format!("The total is {}.", format_token(&token));
    let draft = fix_claim(Draft {
        draft_id,
        agent_id,
        session_id,
        parent_agent_id: None,
        intent,
        text: text.clone(),
        claims: vec![Claim {
            claim_id,
            kind: ClaimKind::Number,
            text,
            premises: Vec::new(),
            policy_ref: None,
        }],
        expressions: BTreeMap::new(),
        actions: Vec::new(),
        inputs: vec![must(keel::SourceId::new("src_invoice"))],
        allow_quarantined: Vec::new(),
    });
    let slips = must(keel.red_team(&draft).await);
    assert!(slips.is_empty());
    must(keel.audit().await);
}

#[test]
fn citation_links_name_the_source() {
    let doc = keel::RenderDocument {
        runs: vec![keel::RenderRun::Citation {
            text: "4,201,887".to_string(),
            claim_id: must(keel::ClaimId::new("c_1")),
            source_id: must(keel::SourceId::new("src_invoice")),
            span: keel::Span { start: 0, end: 4 },
        }],
    };
    let markdown = keel::citation_markdown(&doc);
    assert!(markdown.contains("keel://source/src_invoice#0-4"));
}

#[tokio::test]
async fn a_missing_required_field_rejects_the_draft() {
    let key = SigningKey::from_bytes(&[9u8; 32]);
    let mut approved = policy(&key);
    approved
        .intents
        .get_mut("report")
        .expect_err_free()
        .required_fields = vec!["missing".to_string()];
    must(approved.sign(&key));
    let keel = must(
        Keel::builder()
            .store(Arc::new(MemoryStore::default()))
            .decider(Arc::new(ScriptedDecider::permissive()))
            .policy(approved, key.verifying_key())
            .build(),
    );
    let _ = source(&keel).await;
    let (draft_id, agent_id, session_id, intent, claim_id) = ids();
    let text = "The total is ready.".to_string();
    let receipt = must(
        keel.submit_draft(Draft {
            draft_id,
            agent_id,
            session_id,
            parent_agent_id: None,
            intent,
            text: text.clone(),
            claims: vec![Claim {
                claim_id,
                kind: ClaimKind::Fact,
                text,
                premises: Vec::new(),
                policy_ref: None,
            }],
            expressions: BTreeMap::new(),
            actions: Vec::new(),
            inputs: vec![must(keel::SourceId::new("src_invoice"))],
            allow_quarantined: Vec::new(),
        })
        .await,
    );
    assert_eq!(receipt.status, Status::Rejected);
    assert_eq!(
        receipt.feedback.first().map(|item| item.reason_code),
        Some(ReasonCode::CoverageGap)
    );
}

#[tokio::test]
async fn a_raw_number_names_only_that_sentence() {
    let keel = reply_engine();
    let decision = must(
        keel.before_finish(close("The sky is clear. The count is 17."))
            .await,
    );
    assert!(!decision.allowed);
    assert_eq!(decision.feedback.len(), 1);
    let note = &decision.feedback[0];
    assert_eq!(note.reason_code, ReasonCode::RawQuantity);
    assert!(note.detail.contains("17"));
    assert!(note.detail.contains("count"));
    assert!(!note.detail.contains("sky"));
}

#[tokio::test]
async fn a_reply_with_no_quantity_is_verified() {
    let keel = reply_engine();
    let decision = must(keel.before_finish(close("The sky is clear.")).await);
    assert!(decision.allowed);
    assert!(decision.feedback.is_empty());
    let rendered = decision.rendered_text.unwrap_or_default();
    assert!(rendered.contains("The sky is clear."));
    assert!(!rendered.contains("raw_quantity"));
}

#[tokio::test]
async fn tool_prose_ingests_and_a_scalar_stays_strict() {
    let keel = reply_engine();
    let stored = must(
        keel.after_tool(tool_result(json!(
            {"text": "fn harnv2() { let port = 4097; }\n"}
        )))
        .await,
    );
    assert!(stored.text.contains("harnv2"));
    assert!(stored.text.contains("4097"));
    for scalar in ["4.200", "4.2K"] {
        match keel.after_tool(tool_result(json!({"count": scalar}))).await {
            Err(KeelError::Blocked { code, .. }) => assert_eq!(code, ReasonCode::AmbiguousNumber),
            Ok(_) => panic!("{scalar} was stored"),
            Err(err) => panic!("{err}"),
        }
    }
}

#[tokio::test]
async fn a_reply_grounded_in_tool_output_is_verified() {
    let keel = reply_engine();
    let stored = must(
        keel.after_tool(tool_result(json!(
            {"text": "edition 2024\nrust-version 1.95\nlisten 127.0.0.1:4097\n"}
        )))
        .await,
    );
    let mut turn = close(
        "The edition is 2024. The rust-version is 1.95. The server listens on 127.0.0.1:4097.",
    );
    turn.inputs = vec![must(keel::SourceId::new(stored.source_id))];
    let decision = must(keel.before_finish(turn).await);
    assert!(decision.allowed, "{:?}", decision.feedback);
}

#[tokio::test]
async fn one_fabricated_number_names_only_that_sentence() {
    let keel = reply_engine();
    let stored = must(
        keel.after_tool(tool_result(json!({"text": "edition 2024\n"})))
            .await,
    );
    let mut turn = close("The edition is 2024. The count is 17.");
    turn.inputs = vec![must(keel::SourceId::new(stored.source_id))];
    let decision = must(keel.before_finish(turn).await);
    assert!(!decision.allowed);
    assert_eq!(decision.feedback.len(), 1);
    let note = &decision.feedback[0];
    assert!(note.detail.contains("17"));
    assert!(note.detail.contains("count"));
    assert!(!note.detail.contains("edition"));
}

#[tokio::test]
async fn two_fabricated_numbers_name_both_sentences() {
    let keel = reply_engine();
    let decision = must(
        keel.before_finish(close("The count is 17. The port is 9."))
            .await,
    );
    assert!(!decision.allowed);
    assert_eq!(decision.feedback.len(), 2);
    let details = decision
        .feedback
        .iter()
        .map(|item| item.detail.as_str())
        .collect::<Vec<_>>();
    assert!(details.iter().any(|detail| detail.contains("17")));
    assert!(details.iter().any(|detail| detail.contains("9")));
}

#[tokio::test]
async fn an_agent_id_ingests_and_a_strict_scalar_does_not() {
    let keel = reply_engine();
    let stored = must(
        keel.after_tool(tool_result(json!({
            "id": "18ed3a6ea16f5357d",
            "created_at": "2026-12-01T20:14:33.219Z",
            "call": "call-1"
        })))
        .await,
    );
    assert!(stored.text.contains("18ed3a6ea16f5357d"));
    assert!(stored.text.contains("call-1"));
    for scalar in ["4.200", "4.2K", "(100)"] {
        match keel.after_tool(tool_result(json!({"count": scalar}))).await {
            Err(KeelError::Blocked { code, .. }) => assert_eq!(code, ReasonCode::AmbiguousNumber),
            Ok(_) => panic!("{scalar} was stored"),
            Err(err) => panic!("{err}"),
        }
    }
}

#[tokio::test]
async fn a_file_line_citation_uses_the_read_window() {
    let keel = reply_engine();
    let stored = must(
        keel.after_tool(tool_result(json!({
            "ok": true,
            "path": "crates/harn/src/turns/hub.rs",
            "text": "fn hub() {}\n",
            "start": 400,
            "lines": 20
        })))
        .await,
    );
    let hub = must(keel::SourceId::new(stored.source_id));
    let mut cited = close("The handler is in crates/harn/src/turns/hub.rs:405.");
    cited.inputs = vec![hub.clone()];
    let decision = must(keel.before_finish(cited).await);
    assert!(decision.allowed, "{:?}", decision.feedback);

    let routes = must(
        keel.after_tool(tool_result(json!({
            "path": "src/routes.rs",
            "text": "fn routes() {}\n",
            "start": 1,
            "lines": 100
        })))
        .await,
    );
    let mut range = close("The routes are in routes.rs:46-93.");
    range.inputs = vec![must(keel::SourceId::new(routes.source_id))];
    let decision = must(keel.before_finish(range).await);
    assert!(decision.allowed, "{:?}", decision.feedback);

    let mut missing = close("The handler is in hub.rs:9999.");
    missing.inputs = vec![hub.clone()];
    let decision = must(keel.before_finish(missing).await);
    assert!(!decision.allowed);

    let mut prose = close("The count is 17.");
    prose.inputs = vec![hub];
    let decision = must(keel.before_finish(prose).await);
    assert!(!decision.allowed);
}

#[tokio::test]
async fn a_verified_child_receipt_grounds_the_lead() {
    let keel = reply_engine();
    let stored = must(
        keel.after_tool(tool_result(json!({"text": "the port is 4097\n"})))
            .await,
    );
    let mut child = close("The port is 4097.");
    child.inputs = vec![must(keel::SourceId::new(stored.source_id))];
    let decision = must(keel.before_finish(child).await);
    assert!(decision.allowed, "{:?}", decision.feedback);
    let verification_id = match decision.verification_id {
        Some(id) => id,
        None => panic!("verified reply has no receipt"),
    };
    let returned = must(
        keel.before_subagent_return(keel::ChildReturn {
            session_id: must(keel::SessionId::new("sess")),
            parent_agent_id: must(keel::AgentId::new("lead")),
            child_agent_id: must(keel::AgentId::new("child")),
            receipt_id: Some(verification_id),
            handoff: None,
            notes: Some("see hub.rs:405 and call-1".to_string()),
        })
        .await,
    );
    assert!(returned.allowed);
    let receipt_source = match returned.receipt_source {
        Some(id) => id,
        None => panic!("verified child has no receipt source"),
    };
    let mut lead = close("The port is 4097.");
    lead.inputs = vec![receipt_source.clone()];
    let decision = must(keel.before_finish(lead).await);
    assert!(decision.allowed, "{:?}", decision.feedback);
    let mut fabricated = close("The count is 99.");
    fabricated.inputs = vec![receipt_source];
    let decision = must(keel.before_finish(fabricated).await);
    assert!(!decision.allowed);
    let unverified = must(keel.before_finish(close("The count is 17.")).await);
    assert!(!unverified.allowed);
    assert!(unverified.verification_id.is_none());
    let bare = close("The port is 4097.");
    let decision = must(keel.before_finish(bare).await);
    assert!(!decision.allowed);
}

#[test]
fn lean_reports_when_the_binary_is_missing() {
    let checker = keel::LeanChecker {
        proof_dir: std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../proofs"),
        lean_bin: std::path::PathBuf::from("lean-does-not-exist"),
    };
    match checker.check("refund_le_total", &[]) {
        Err(err) => assert_eq!(err, "lean is not available"),
        Ok(()) => panic!("lean ran"),
    }
}
