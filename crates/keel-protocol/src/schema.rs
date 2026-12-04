//! Machine-readable JSON Schema (Draft 2020-12) definitions for `keel/1` wire types.

use std::collections::BTreeMap;

use serde_json::{Value, json};

const SCHEMA_DIALECT: &str = "https://json-schema.org/draft/2020-12/schema";

/// Return all `keel/1` JSON Schemas keyed by schema filename stem.
pub fn v1_schemas() -> BTreeMap<&'static str, Value> {
    let mut map = BTreeMap::new();
    map.insert("draft", draft_schema());
    map.insert("pinned_context", pinned_context_schema());
    map.insert("receipt", receipt_schema());
    map.insert(
        "signed_receipt",
        signed_envelope_schema("SignedReceipt", "keel-receipt-v1", receipt_schema_body()),
    );
    map.insert("approval_challenge", approval_challenge_schema());
    map.insert("approval_attestation", approval_attestation_schema());
    map.insert(
        "signed_approval_attestation",
        signed_envelope_schema(
            "SignedApprovalAttestation",
            "keel-approval-v1",
            approval_attestation_body(),
        ),
    );
    map.insert("execution_report", execution_report_schema());
    map.insert("handoff_envelope", handoff_envelope_schema());
    map.insert(
        "signed_handoff_envelope",
        signed_envelope_schema(
            "SignedHandoffEnvelope",
            "keel-handoff-v1",
            handoff_envelope_body(),
        ),
    );
    map.insert("trust_policy", trust_policy_schema());
    map.insert("hooks", hooks_schema());
    map
}

fn id_string_schema() -> Value {
    json!({
        "type": "string",
        "minLength": 1,
        "maxLength": 128,
        "pattern": "^\\S+$"
    })
}

fn trust_tier_schema() -> Value {
    json!({
        "type": "string",
        "enum": ["provisional", "verified", "authoritative"]
    })
}

fn signature_algorithm_schema() -> Value {
    json!({
        "type": "string",
        "enum": ["ed25519", "ed25519_ml_dsa_65"]
    })
}

fn execution_state_schema() -> Value {
    json!({
        "type": "string",
        "enum": ["not_run", "started", "executed", "failed", "unknown", "partial"]
    })
}

fn action_authorization_schema() -> Value {
    json!({
        "type": "string",
        "enum": ["authorized", "requires_approval", "blocked"]
    })
}

fn status_schema() -> Value {
    json!({
        "type": "string",
        "enum": ["verified", "rejected", "needs_review"]
    })
}

fn claim_kind_schema() -> Value {
    json!({
        "type": "string",
        "enum": [
            "fact",
            "number",
            "identifier",
            "date",
            "ordinal",
            "version",
            "computed",
            "inference"
        ]
    })
}

fn verdict_schema() -> Value {
    json!({
        "type": "string",
        "enum": ["grounded", "contradicted", "ungrounded", "source_invalid", "needs_review"]
    })
}

fn reason_code_schema() -> Value {
    json!({
        "type": "string",
        "enum": [
            "bounds",
            "unknown_intent",
            "coverage_gap",
            "raw_quantity",
            "unknown_token",
            "ambiguous_number",
            "ungrounded",
            "contradicted",
            "source_invalid",
            "below_threshold",
            "policy_literal",
            "wrong_formula",
            "rounding",
            "provisional_only",
            "quarantined_action",
            "lock_held",
            "idempotent_in_flight",
            "paused",
            "attempt_limit",
            "volatile_changed",
            "unsupported",
            "draft_conflict",
            "vague_clause",
            "invalid_draft",
            "approval_required",
            "approval_invalid",
            "approval_expired",
            "pinned_param_violation",
            "execution_unknown"
        ]
    })
}

fn span_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["start", "end"],
        "properties": {
            "start": { "type": "integer", "minimum": 0 },
            "end": { "type": "integer", "minimum": 0 }
        }
    })
}

fn action_param_schema() -> Value {
    json!({
        "oneOf": [
            {
                "type": "object",
                "additionalProperties": false,
                "required": ["type", "value"],
                "properties": {
                    "type": { "const": "token" },
                    "value": id_string_schema()
                }
            },
            {
                "type": "object",
                "additionalProperties": false,
                "required": ["type", "value"],
                "properties": {
                    "type": { "const": "literal" },
                    "value": { "type": "string" }
                }
            }
        ]
    })
}

fn action_request_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["type", "params", "idempotency_key"],
        "properties": {
            "type": { "type": "string", "minLength": 1 },
            "params": {
                "type": "object",
                "additionalProperties": action_param_schema()
            },
            "idempotency_key": { "type": "string", "minLength": 1 },
            "preconditions": {
                "type": "array",
                "items": id_string_schema()
            }
        }
    })
}

fn draft_schema_body() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["draft_id", "agent_id", "session_id", "intent", "text", "claims", "inputs"],
        "properties": {
            "draft_id": id_string_schema(),
            "agent_id": id_string_schema(),
            "session_id": id_string_schema(),
            "parent_agent_id": { "type": ["string", "null"] },
            "intent": id_string_schema(),
            "text": { "type": "string" },
            "claims": {
                "type": "array",
                "items": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["claim_id", "kind", "text"],
                    "properties": {
                        "claim_id": id_string_schema(),
                        "kind": claim_kind_schema(),
                        "text": { "type": "string" },
                        "premises": { "type": "array", "items": id_string_schema() },
                        "policy_ref": { "type": ["string", "null"] }
                    }
                }
            },
            "expressions": {
                "type": "object",
                "additionalProperties": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["formula", "policy_ref", "field"],
                    "properties": {
                        "formula": { "type": "string" },
                        "policy_ref": id_string_schema(),
                        "field": id_string_schema()
                    }
                }
            },
            "actions": {
                "type": "array",
                "items": action_request_schema()
            },
            "inputs": {
                "type": "array",
                "items": id_string_schema()
            },
            "allow_quarantined": {
                "type": "array",
                "items": id_string_schema()
            }
        }
    })
}

fn draft_schema() -> Value {
    with_header("Draft", draft_schema_body())
}

fn pinned_context_schema_body() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "properties": {
            "by_action": {
                "type": "object",
                "additionalProperties": {
                    "type": "object",
                    "additionalProperties": { "type": "string" }
                }
            },
            "shared": {
                "type": "object",
                "additionalProperties": { "type": "string" }
            }
        }
    })
}

fn pinned_context_schema() -> Value {
    with_header("PinnedContext", pinned_context_schema_body())
}

fn approval_challenge_body() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": [
            "escalation_id",
            "action_hash",
            "draft_hash",
            "policy_hash",
            "required_roles",
            "expires_at_ms"
        ],
        "properties": {
            "escalation_id": id_string_schema(),
            "action_hash": { "type": "string" },
            "draft_hash": { "type": "string" },
            "policy_hash": { "type": "string" },
            "required_roles": { "type": "array", "items": { "type": "string" } },
            "expires_at_ms": { "type": "integer" }
        }
    })
}

fn approval_challenge_schema() -> Value {
    with_header("ApprovalChallenge", approval_challenge_body())
}

fn approval_attestation_body() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": [
            "escalation_id",
            "verification_id",
            "draft_hash",
            "action_hash",
            "policy_hash",
            "approver_id",
            "approver_role",
            "decision",
            "issued_at_ms",
            "expires_at_ms"
        ],
        "properties": {
            "escalation_id": id_string_schema(),
            "verification_id": id_string_schema(),
            "draft_hash": { "type": "string" },
            "action_hash": { "type": "string" },
            "policy_hash": { "type": "string" },
            "approver_id": { "type": "string", "minLength": 1 },
            "approver_role": { "type": "string", "minLength": 1 },
            "decision": { "type": "string", "enum": ["approve", "deny"] },
            "issued_at_ms": { "type": "integer" },
            "expires_at_ms": { "type": "integer" }
        }
    })
}

fn approval_attestation_schema() -> Value {
    with_header("ApprovalAttestation", approval_attestation_body())
}

fn feedback_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["claim_id", "reason_code", "detail", "missing"],
        "properties": {
            "claim_id": { "type": ["string", "null"] },
            "reason_code": reason_code_schema(),
            "detail": { "type": "string" },
            "missing": { "type": "array", "items": id_string_schema() }
        }
    })
}

fn render_schema() -> Value {
    json!({
        "oneOf": [
            { "type": "null" },
            {
                "type": "object",
                "additionalProperties": false,
                "required": ["runs"],
                "properties": {
                    "runs": {
                        "type": "array",
                        "items": {
                            "oneOf": [
                                {
                                    "type": "object",
                                    "additionalProperties": false,
                                    "required": ["type", "text"],
                                    "properties": {
                                        "type": { "const": "text" },
                                        "text": { "type": "string" }
                                    }
                                },
                                {
                                    "type": "object",
                                    "additionalProperties": false,
                                    "required": ["type", "text", "claim_id", "source_id", "span"],
                                    "properties": {
                                        "type": { "const": "citation" },
                                        "text": { "type": "string" },
                                        "claim_id": id_string_schema(),
                                        "source_id": id_string_schema(),
                                        "span": span_schema()
                                    }
                                }
                            ]
                        }
                    }
                }
            }
        ]
    })
}

fn claim_verdict_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": [
            "claim_id",
            "kind",
            "text",
            "verdict",
            "evidence",
            "checks",
            "expression",
            "premises",
            "depends_on",
            "alternatives",
            "attempts",
            "policy_refs"
        ],
        "properties": {
            "claim_id": id_string_schema(),
            "kind": claim_kind_schema(),
            "text": { "type": "string" },
            "verdict": verdict_schema(),
            "evidence": {
                "type": "array",
                "items": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["source_id", "source_hash", "trust_tier", "floor_tier", "span", "quote"],
                    "properties": {
                        "source_id": id_string_schema(),
                        "source_hash": { "type": "string" },
                        "trust_tier": trust_tier_schema(),
                        "floor_tier": trust_tier_schema(),
                        "span": span_schema(),
                        "quote": { "type": "string" }
                    }
                }
            },
            "checks": {
                "type": "array",
                "items": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["type", "result"],
                    "properties": {
                        "type": { "type": "string" },
                        "result": { "type": "string" },
                        "confidence": { "type": ["number", "null"] },
                        "model": { "type": ["string", "null"] },
                        "prompt_hash": { "type": ["string", "null"] },
                        "option_order": { "type": "array", "items": { "type": "string" } },
                        "choice": { "type": ["string", "null"] }
                    }
                }
            },
            "expression": { "type": ["string", "null"] },
            "premises": { "type": "array", "items": id_string_schema() },
            "depends_on": { "type": "array", "items": { "type": "string" } },
            "alternatives": {
                "type": "array",
                "items": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["source_id", "value", "preference", "reasons"],
                    "properties": {
                        "source_id": id_string_schema(),
                        "value": { "type": "string" },
                        "preference": { "type": "number" },
                        "reasons": { "type": "array", "items": { "type": "string" } }
                    }
                }
            },
            "attempts": { "type": "integer", "minimum": 0 },
            "policy_refs": { "type": "array", "items": id_string_schema() }
        }
    })
}

fn action_decision_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["type", "decision", "execution", "evidence_hashes", "idempotency_key"],
        "properties": {
            "type": { "type": "string" },
            "decision": action_authorization_schema(),
            "execution": execution_state_schema(),
            "evidence_hashes": { "type": "array", "items": { "type": "string" } },
            "idempotency_key": { "type": "string" },
            "approval": { "oneOf": [{ "type": "null" }, approval_challenge_body()] },
            "downstream_request_id": { "type": ["string", "null"] },
            "reconciled_at_ms": { "type": ["integer", "null"] }
        }
    })
}

fn receipt_schema_body() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": [
            "verification_id",
            "draft_id",
            "status",
            "rendered_text",
            "render",
            "claims",
            "actions",
            "feedback",
            "provenance"
        ],
        "properties": {
            "protocol_version": { "type": "string", "const": "keel/1" },
            "verification_id": id_string_schema(),
            "draft_id": id_string_schema(),
            "policy_id": { "type": "string" },
            "policy_hash": { "type": "string" },
            "draft_hash": { "type": "string" },
            "normalizer_version": { "type": "string" },
            "issued_at_ms": { "type": "integer" },
            "expires_at_ms": { "type": ["integer", "null"] },
            "status": status_schema(),
            "rendered_text": { "type": ["string", "null"] },
            "render": render_schema(),
            "claims": {
                "type": "array",
                "items": claim_verdict_schema()
            },
            "actions": {
                "type": "array",
                "items": action_decision_schema()
            },
            "feedback": {
                "type": "array",
                "items": feedback_schema()
            },
            "provenance": {
                "type": "object",
                "additionalProperties": false,
                "required": ["depends_on"],
                "properties": {
                    "depends_on": { "type": "array", "items": id_string_schema() },
                    "parent_receipt_hashes": { "type": "array", "items": { "type": "string" } }
                }
            }
        }
    })
}

fn receipt_schema() -> Value {
    with_header("Receipt", receipt_schema_body())
}

fn execution_report_schema() -> Value {
    with_header(
        "ExecutionReport",
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["verification_id", "idempotency_key", "state", "reconciled_at_ms"],
            "properties": {
                "verification_id": id_string_schema(),
                "idempotency_key": { "type": "string", "minLength": 1 },
                "state": execution_state_schema(),
                "downstream_request_id": { "type": ["string", "null"] },
                "reconciled_at_ms": { "type": "integer" },
                "note": { "type": "string" }
            }
        }),
    )
}

fn handoff_envelope_body() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["protocol_version", "receipt", "evidence_hashes", "floor_tier"],
        "properties": {
            "protocol_version": { "type": "string", "const": "keel/1" },
            "receipt": receipt_schema_body(),
            "evidence_hashes": { "type": "array", "items": { "type": "string" } },
            "floor_tier": trust_tier_schema(),
            "parent_digests": { "type": "array", "items": { "type": "string" } },
            "issuer_key_id": { "type": ["string", "null"] }
        }
    })
}

fn handoff_envelope_schema() -> Value {
    with_header("HandoffEnvelope", handoff_envelope_body())
}

fn trust_policy_schema() -> Value {
    with_header(
        "TrustPolicy",
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["min_floor_tier"],
            "properties": {
                "accepted_signers": { "type": "array", "items": { "type": "string" } },
                "accepted_policy_hashes": { "type": "array", "items": { "type": "string" } },
                "max_receipt_age_ms": { "type": ["integer", "null"], "minimum": 0 },
                "min_floor_tier": trust_tier_schema(),
                "require_verified": { "type": "boolean" }
            }
        }),
    )
}

fn signed_envelope_schema(title: &str, domain: &str, payload: Value) -> Value {
    with_header(
        title,
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": [
                "protocol_version",
                "domain",
                "algorithm",
                "payload_hash",
                "signer",
                "signature",
                "payload"
            ],
            "properties": {
                "protocol_version": { "type": "string", "const": "keel/1" },
                "domain": { "type": "string", "const": domain },
                "algorithm": signature_algorithm_schema(),
                "payload_hash": { "type": "string", "pattern": "^[0-9a-f]{64}$" },
                "key_id": { "type": ["string", "null"] },
                "signer": { "type": "string", "pattern": "^[0-9a-f]+$" },
                "signature": { "type": "string", "pattern": "^[0-9a-f]+$" },
                "payload": payload
            }
        }),
    )
}

fn hooks_schema() -> Value {
    with_header(
        "KeelHooks",
        json!({
            "type": "object",
            "$defs": {
                "ToolResult": {
                    "type": "object",
                    "required": ["tool", "ok", "body", "session_id", "agent_id"],
                    "properties": {
                        "tool": { "type": "string" },
                        "ok": { "type": "boolean" },
                        "body": {},
                        "session_id": id_string_schema(),
                        "agent_id": id_string_schema()
                    }
                },
                "ProposedCall": {
                    "type": "object",
                    "required": ["tool", "arguments", "session_id", "agent_id", "draft"],
                    "properties": {
                        "tool": { "type": "string" },
                        "arguments": {},
                        "session_id": id_string_schema(),
                        "agent_id": id_string_schema(),
                        "draft": { "oneOf": [{ "type": "null" }, draft_schema_body()] },
                        "pinned": pinned_context_schema_body()
                    }
                },
                "CallDecision": {
                    "type": "object",
                    "required": ["allowed", "reason", "receipt"],
                    "properties": {
                        "allowed": { "type": "boolean" },
                        "reason": { "oneOf": [{ "type": "null" }, feedback_schema()] },
                        "receipt": { "oneOf": [{ "type": "null" }, receipt_schema_body()] }
                    }
                },
                "TurnClose": {
                    "type": "object",
                    "required": ["session_id", "agent_id", "assistant_text"],
                    "properties": {
                        "session_id": id_string_schema(),
                        "agent_id": id_string_schema(),
                        "assistant_text": { "type": "string" },
                        "inputs": { "type": "array", "items": id_string_schema() }
                    }
                },
                "FinishDecision": {
                    "type": "object",
                    "required": ["allowed"],
                    "properties": {
                        "allowed": { "type": "boolean" },
                        "reason": { "oneOf": [{ "type": "null" }, feedback_schema()] },
                        "rendered_text": { "type": ["string", "null"] },
                        "feedback": { "type": "array", "items": feedback_schema() },
                        "verification_id": { "type": ["string", "null"] }
                    }
                },
                "ChildReturn": {
                    "type": "object",
                    "required": ["session_id", "parent_agent_id", "child_agent_id", "receipt_id", "notes"],
                    "properties": {
                        "session_id": id_string_schema(),
                        "parent_agent_id": id_string_schema(),
                        "child_agent_id": id_string_schema(),
                        "receipt_id": { "type": ["string", "null"] },
                        "handoff": { "oneOf": [{ "type": "null" }, signed_envelope_schema("SignedHandoffEnvelope", "keel-handoff-v1", handoff_envelope_body())] },
                        "notes": { "type": ["string", "null"] }
                    }
                },
                "ReturnDecision": {
                    "type": "object",
                    "required": ["allowed", "reason", "notes_source"],
                    "properties": {
                        "allowed": { "type": "boolean" },
                        "reason": { "oneOf": [{ "type": "null" }, feedback_schema()] },
                        "notes_source": { "type": ["string", "null"] },
                        "receipt_source": { "type": ["string", "null"] }
                    }
                },
                "EvidenceQuery": {
                    "type": "object",
                    "required": ["text", "limit"],
                    "properties": {
                        "text": { "type": "string" },
                        "limit": { "type": "integer", "minimum": 0 }
                    }
                },
                "EvidenceHit": {
                    "type": "object",
                    "required": ["source_id", "start", "end", "quote", "score"],
                    "properties": {
                        "source_id": id_string_schema(),
                        "start": { "type": "integer", "minimum": 0 },
                        "end": { "type": "integer", "minimum": 0 },
                        "quote": { "type": "string" },
                        "score": { "type": "integer", "minimum": 0 }
                    }
                }
            }
        }),
    )
}

fn with_header(title: &str, mut body: Value) -> Value {
    if let Some(obj) = body.as_object_mut() {
        obj.insert("$schema".to_string(), json!(SCHEMA_DIALECT));
        obj.insert("title".to_string(), json!(title));
    }
    body
}
