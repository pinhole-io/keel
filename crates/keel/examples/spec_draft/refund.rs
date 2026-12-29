use super::*;

pub(crate) async fn contradicted_fact(policy: &Policy, key: &SigningKey) -> Result<Row, String> {
    let decider = ScriptedDecider::permissive().with("paraphrase", "contradicted");
    let (keel, calls) = open(policy, key, Arc::new(decider), Arc::new(RejectingChecker))?;
    let _ = register(
        &keel,
        "src_fact",
        json!({"total": "4,201,887"}),
        TrustTier::Authoritative,
    )
    .await?;
    let text = "The total is disputed.".to_string();
    let draft = bare(
        "d_fact",
        &text,
        vec![claim("c_fact", ClaimKind::Fact, &text)?],
        true,
    )?;
    finish("fact, decider says contradicted", &keel, draft, &calls).await
}

pub(crate) async fn provisional_action(policy: &Policy, key: &SigningKey) -> Result<Row, String> {
    let (keel, calls) = open(
        policy,
        key,
        Arc::new(ScriptedDecider::permissive()),
        Arc::new(RejectingChecker),
    )?;
    let token = register(
        &keel,
        "src_prov",
        json!({"total": "80"}),
        TrustTier::Provisional,
    )
    .await?;
    let text = format!("The order total is {{{{{token}}}}}.");
    let draft = bare(
        "d_prov",
        &text,
        vec![claim("c_prov", ClaimKind::Number, &text)?],
        true,
    )?;
    finish("provisional source, refund action", &keel, draft, &calls).await
}

pub(crate) fn open(
    policy: &Policy,
    key: &SigningKey,
    decider: Arc<dyn Decider>,
    checker: Arc<dyn InvariantChecker>,
) -> Result<(Keel, Arc<Calls>), String> {
    let calls = Arc::new(Calls(AtomicU64::new(0)));
    let keel = Keel::builder()
        .store(Arc::new(MemoryStore::default()))
        .decider(decider)
        .policy(policy.clone(), key.verifying_key())
        .function("refund_amount", refund_fn())
        .executor("refund", Arc::clone(&calls) as Arc<dyn Executor>)
        .checker(checker)
        .build()
        .map_err(|err| err.to_string())?;
    Ok((keel, calls))
}

pub(crate) async fn register(
    keel: &Keel,
    source_id: &str,
    body: Value,
    tier: TrustTier,
) -> Result<String, String> {
    let stored = keel
        .register_source(source(source_id, body, tier))
        .await
        .map_err(|err| err.to_string())?;
    stored
        .numbers
        .first()
        .map(|number| number.token_id.clone())
        .ok_or_else(|| "no number".to_string())
}

pub(crate) async fn value_of(keel: &Keel, source_id: &str, total: &str) -> Result<String, String> {
    let stored = keel
        .register_source(source(
            source_id,
            json!({"total": total}),
            TrustTier::Authoritative,
        ))
        .await
        .map_err(|err| err.to_string())?;
    let number = stored.numbers.first().ok_or("no number")?;
    Ok(format!("{}/{}", number.numer, number.denom))
}

pub(crate) fn source(source_id: &str, body: Value, tier: TrustTier) -> RawSource {
    RawSource {
        source_id: Some(source_id.to_string()),
        adapter_id: "json".to_string(),
        adapter_version: "1".to_string(),
        trust_tier: tier,
        floor_tier: Some(tier),
        citable: true,
        retrieved_at_ms: Some(1),
        origins: Vec::new(),
        body: RawBody::Json(body),
    }
}

pub(crate) fn refund_draft(
    draft_id: &str,
    text: &str,
    claims: Vec<Claim>,
    token: &str,
    rate: &str,
    policy_ref: &str,
    action: bool,
) -> Result<Draft, String> {
    let mut expressions = BTreeMap::new();
    let key = if policy_ref == "clause_double" {
        "x:big"
    } else {
        "x:01"
    };
    expressions.insert(
        key.to_string(),
        Expression {
            formula: format!("refund_amount({{{{{token}}}}}, rate={rate})"),
            policy_ref: id(PolicyRef::new(policy_ref))?,
            field: id(FieldId::new("currency"))?,
        },
    );
    let mut draft = bare(draft_id, text, claims, action)?;
    draft.expressions = expressions;
    Ok(draft)
}

pub(crate) fn bare(
    draft_id: &str,
    text: &str,
    claims: Vec<Claim>,
    action: bool,
) -> Result<Draft, String> {
    let actions = if action {
        vec![ActionRequest {
            type_name: "refund".to_string(),
            params: BTreeMap::from([(
                "amount".to_string(),
                keel::ActionParam::Token(id(keel::TokenId::new("x:01"))?),
            )]),
            idempotency_key: format!("{draft_id}_refund"),
            preconditions: Vec::new(),
        }]
    } else {
        Vec::new()
    };
    Ok(Draft {
        draft_id: id(keel::DraftId::new(draft_id))?,
        agent_id: id(keel::AgentId::new("support_bot_2"))?,
        session_id: id(keel::SessionId::new("s_9041"))?,
        parent_agent_id: Some(id(keel::AgentId::new("orchestrator_1"))?),
        intent: id(keel::IntentId::new("refund"))?,
        text: text.to_string(),
        claims,
        expressions: BTreeMap::new(),
        actions,
        inputs: vec![id(keel::SourceId::new(match draft_id {
            "d_refund" => "src_total",
            "d_gap" => "src_gap",
            "d_raw" => "src_raw",
            "d_rate" => "src_rate",
            "d_swap" => "src_swap",
            "d_fact" => "src_fact",
            "d_prov" => "src_prov",
            "d_eu" => "src_eu",
            "d_pct" => "src_pct",
            "d_big" => "src_big",
            "d_once" | "d_twice" => "src_replay",
            "d_tax" => "src_tax",
            _ => "src_total",
        }))?],
        allow_quarantined: Vec::new(),
    })
}

pub(crate) fn claim(id_text: &str, kind: ClaimKind, text: &str) -> Result<Claim, String> {
    Ok(Claim {
        claim_id: id(keel::ClaimId::new(id_text))?,
        kind,
        text: text.to_string(),
        premises: Vec::new(),
        policy_ref: None,
    })
}

pub(crate) fn inference(id_text: &str, text: &str) -> Result<Claim, String> {
    Ok(Claim {
        claim_id: id(keel::ClaimId::new(id_text))?,
        kind: ClaimKind::Inference,
        text: text.to_string(),
        premises: vec![
            id(keel::ClaimId::new("c_refund"))?,
            id(keel::ClaimId::new("c_total"))?,
        ],
        policy_ref: Some(id(PolicyRef::new("clause_cap"))?),
    })
}

pub(crate) fn refund_fn() -> keel::RegisteredFunction {
    keel::RegisteredFunction {
        positional: vec!["total".to_string()],
        named: vec!["rate".to_string()],
        call: Arc::new(|args| {
            let total = args.positional.first().ok_or("total")?;
            let rate = args.named.get("rate").ok_or("rate")?;
            Ok(Quantity::new(&total.value * &rate.value, "1"))
        }),
    }
}

pub(crate) fn policy(key: &SigningKey) -> Result<Policy, String> {
    let mut intents = BTreeMap::new();
    intents.insert(
        "refund".to_string(),
        IntentRule {
            required_fields: vec!["total".to_string()],
            required_clauses: Vec::new(),
            allow_empty_evidence: false,
            ban_quantities: false,
            ban_actions: false,
        },
    );
    let mut fields = BTreeMap::new();
    fields.insert("total".to_string(), field(0, "1"));
    fields.insert("currency".to_string(), field(2, "1"));
    fields.insert("rate".to_string(), field(0, "percent"));
    let mut tools = BTreeMap::new();
    tools.insert(
        "refund".to_string(),
        ToolRule {
            tier: "authoritative".to_string(),
            gated: true,
            mode: ActionMode::DraftOnly,
        },
    );
    let mut policy = Policy {
        policy_id: "policy_refunds".to_string(),
        intents,
        formulas: vec![
            FormulaRule {
                policy_ref: "policy_refunds#clause_4".to_string(),
                function: "refund_amount".to_string(),
                field: "currency".to_string(),
                constants: BTreeMap::from([("rate".to_string(), "0.15".to_string())]),
                tests: vec![FormulaTest {
                    positional: vec!["4201887".to_string()],
                    expected: "630283.05".to_string(),
                }],
            },
            FormulaRule {
                policy_ref: "clause_double".to_string(),
                function: "refund_amount".to_string(),
                field: "currency".to_string(),
                constants: BTreeMap::from([("rate".to_string(), "2".to_string())]),
                tests: vec![FormulaTest {
                    positional: vec!["10".to_string()],
                    expected: "20".to_string(),
                }],
            },
        ],
        inferences: vec![InferenceRule {
            policy_ref: "clause_cap".to_string(),
            mode: "formal".to_string(),
            invariant: Some("refund_le_total".to_string()),
        }],
        actions: vec![ActionRule {
            tool: "refund".to_string(),
            mode: ActionMode::DraftOnly,
            lock_scope: vec!["amount".to_string()],
            min_tier: "verified".to_string(),
            required_clauses: Vec::new(),
            ..ActionRule::default()
        }],
        fields,
        tools,
        limits: Limits {
            retry_n: 3,
            quarantine_k: 2,
            circuit_window: 100,
            circuit_reject_rate: 0.9,
            lock_timeout_ms: 1_000,
            agent_fail_rate: 0.9,
            stricter_retry_n: 1,
        },
        approval: None,
    };
    policy.sign(key).map_err(|_| "sign".to_string())?;
    Ok(policy)
}

pub(crate) fn field(precision: u32, unit: &str) -> FieldRule {
    FieldRule {
        precision,
        unit: unit.to_string(),
        volatile: false,
        shelf_life_ms: None,
        locale: None,
        scale_log10: None,
        accounting: false,
    }
}
