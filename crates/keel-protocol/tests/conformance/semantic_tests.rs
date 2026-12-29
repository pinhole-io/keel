use super::*;

#[test]
fn v1_schemas_match_checked_in_files() {
    let dir = schemas_dir();
    let expected = v1_schemas();
    let entries = must(fs::read_dir(&dir));
    let mut on_disk = BTreeMap::new();
    for entry in entries {
        let entry = must(entry);
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("json") {
            continue;
        }
        let stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or_default()
            .to_string();
        let raw = must(fs::read_to_string(&path));
        on_disk.insert(stem, raw);
    }

    assert_eq!(
        on_disk.len(),
        expected.len(),
        "schemas/v1 file count differs from v1_schemas()"
    );
    for (stem, schema) in &expected {
        let raw = on_disk
            .get(*stem)
            .unwrap_or_else(|| panic!("missing schema file schemas/v1/{stem}.json"));
        let parsed: Value = must(serde_json::from_str(raw));
        assert_eq!(&parsed, schema, "schema mismatch in schemas/v1/{stem}.json");
        let expected_pretty = format!("{}\n", must(serde_json::to_string_pretty(schema)));
        assert_eq!(
            raw, &expected_pretty,
            "formatting drift in schemas/v1/{stem}.json"
        );
    }
}

#[test]
fn canonical_jcs_golden_vectors() {
    // 1. Key sorting + whitespace removal.
    let val = json!({
        "z": [true, false, null, "ok"],
        "a": { "d": 4, "b": "hi\n\t\"\\" }
    });
    assert_eq!(
        must(canonical_json_value(&val)),
        br#"{"a":{"b":"hi\n\t\"\\","d":4},"z":[true,false,null,"ok"]}"#
    );

    // 2. UTF-16 code unit ordering: U+10000 (surrogate 0xD800) precedes U+E000.
    let mut obj = serde_json::Map::new();
    obj.insert("\u{e000}".to_string(), json!(1));
    obj.insert("\u{10000}".to_string(), json!(2));
    assert_eq!(
        must(canonical_json_value(&Value::Object(obj))),
        "{\"\u{10000}\":2,\"\u{e000}\":1}".as_bytes()
    );

    // 3. ES6 / ECMA-262 number formatting.
    assert_eq!(must(canonical_json_value(&json!(-0.0))), b"0");
    assert_eq!(
        must(canonical_json_value(&json!(1e20))),
        b"100000000000000000000"
    );
    assert_eq!(must(canonical_json_value(&json!(1e21))), b"1e+21");
    assert_eq!(must(canonical_json_value(&json!(1e-7))), b"1e-7");
    assert_eq!(must(canonical_json_value(&json!(0.000001))), b"0.000001");
    assert_eq!(must(canonical_json_value(&json!(1.5))), b"1.5");

    // 4. Non-JSON-serializable values fail closed with ProtocolError::Canonical.
    let mut bad_map = BTreeMap::new();
    bad_map.insert([1u8, 2u8], 1u8);
    assert!(matches!(
        canonical_json_bytes(&bad_map),
        Err(ProtocolError::Canonical(_))
    ));
}

#[test]
fn wire_types_preserve_v1_shapes_and_pinning_semantics() {
    assert_eq!(PROTOCOL_VERSION, "keel/1");

    let token_json = must(serde_json::to_value(ActionParam::Token(must(
        TokenId::new("n:1"),
    ))));
    assert_eq!(token_json, json!({ "type": "token", "value": "n:1" }));

    let literal_json = must(serde_json::to_value(ActionParam::Literal(
        "usd".to_string(),
    )));
    assert_eq!(literal_json, json!({ "type": "literal", "value": "usd" }));

    assert_eq!(
        must(serde_json::to_value(ExecutionState::Unknown)),
        json!("unknown")
    );
    assert_eq!(
        must(serde_json::to_value(ExecutionState::Partial)),
        json!("partial")
    );
    assert_eq!(
        must(serde_json::to_value(ActionAuthorization::RequiresApproval)),
        json!("requires_approval")
    );

    // PinnedContext::params_for merges shared and action-specific values with per-action override.
    let mut by_action = BTreeMap::new();
    by_action.insert(
        "idem_1".to_string(),
        BTreeMap::from([("order_id".to_string(), "ord_specific".to_string())]),
    );
    let pinned = PinnedContext {
        by_action,
        shared: BTreeMap::from([
            ("order_id".to_string(), "ord_shared".to_string()),
            ("customer_id".to_string(), "cust_1".to_string()),
        ]),
    };
    let merged = pinned.params_for("idem_1");
    assert_eq!(
        merged.get("order_id").map(String::as_str),
        Some("ord_specific")
    );
    assert_eq!(
        merged.get("customer_id").map(String::as_str),
        Some("cust_1")
    );

    // Draft with a pinned key present is detectable at the wire boundary before engine execution.
    let injected: Draft = must(serde_json::from_value(json!({
        "draft_id": "d_1",
        "agent_id": "a_1",
        "session_id": "s_1",
        "intent": "refund",
        "text": "Refunding {{n:1}}.",
        "claims": [{
            "claim_id": "c_1",
            "kind": "number",
            "text": "Refunding {{n:1}}."
        }],
        "actions": [{
            "type": "refund",
            "params": {
                "amount": { "type": "token", "value": "n:1" },
                "order_id": { "type": "literal", "value": "evil_override" }
            },
            "idempotency_key": "idem_1"
        }],
        "inputs": ["src_1"]
    })));
    assert!(injected.actions[0].params.contains_key("order_id"));
    assert_eq!(injected.draft_id, must(DraftId::new("d_1")));
    assert_eq!(injected.agent_id, must(AgentId::new("a_1")));
    assert_eq!(injected.session_id, must(SessionId::new("s_1")));
    assert_eq!(injected.intent, must(IntentId::new("refund")));
    assert_eq!(injected.claims[0].claim_id, must(ClaimId::new("c_1")));
    assert_eq!(injected.claims[0].kind, ClaimKind::Number);
    assert_eq!(injected.inputs[0], must(SourceId::new("src_1")));
    let _req = ActionRequest {
        type_name: "refund".to_string(),
        params: BTreeMap::new(),
        idempotency_key: "idem_2".to_string(),
        preconditions: Vec::new(),
    };
    let _claim = Claim {
        claim_id: must(ClaimId::new("c_2")),
        kind: ClaimKind::Fact,
        text: "ok".to_string(),
        premises: Vec::new(),
        policy_ref: None,
    };
    let _verdict = ClaimVerdict {
        claim_id: must(ClaimId::new("c_2")),
        kind: ClaimKind::Fact,
        text: "ok".to_string(),
        verdict: Verdict::Grounded,
        evidence: vec![Evidence {
            source_id: must(SourceId::new("src_1")),
            source_hash: "a".repeat(64),
            trust_tier: TrustTier::Authoritative,
            floor_tier: TrustTier::Authoritative,
            span: Span { start: 0, end: 2 },
            quote: "ok".to_string(),
        }],
        checks: Vec::new(),
        expression: None,
        premises: Vec::new(),
        depends_on: Vec::new(),
        alternatives: Vec::new(),
        attempts: 0,
        policy_refs: Vec::new(),
    };
    let _dec = ActionDecision {
        type_name: "refund".to_string(),
        decision: ActionAuthorization::Authorized,
        execution: ExecutionState::NotRun,
        evidence_hashes: Vec::new(),
        idempotency_key: "idem_2".to_string(),
        approval: None,
        downstream_request_id: None,
        reconciled_at_ms: None,
    };
    let _prov = Provenance {
        depends_on: Vec::new(),
        parent_receipt_hashes: Vec::new(),
    };
    let _rec: Receipt = must(serde_json::from_value(json!({
        "verification_id": "v_1",
        "draft_id": "d_1",
        "status": "verified",
        "rendered_text": "ok",
        "render": null,
        "claims": [],
        "actions": [],
        "feedback": [],
        "provenance": { "depends_on": [] }
    })));
    assert_eq!(_rec.protocol_version, PROTOCOL_VERSION);
    assert_eq!(_rec.verification_id, must(VerificationId::new("v_1")));
    assert_eq!(_rec.status, Status::Verified);
}
