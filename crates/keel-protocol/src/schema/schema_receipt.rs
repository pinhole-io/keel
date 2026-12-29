use super::*;

pub(super) fn feedback_schema() -> Value {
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

pub(super) fn render_schema() -> Value {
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

pub(super) fn claim_verdict_schema() -> Value {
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

pub(super) fn action_decision_schema() -> Value {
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

pub(super) fn receipt_schema_body() -> Value {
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

pub(super) fn receipt_schema() -> Value {
    with_header("Receipt", receipt_schema_body())
}

pub(super) fn execution_report_schema() -> Value {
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

pub(super) fn handoff_envelope_schema() -> Value {
    with_header("HandoffEnvelope", handoff_envelope_body())
}

pub(super) fn trust_policy_schema() -> Value {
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

pub(super) fn signed_envelope_schema(title: &str, domain: &str, payload: Value) -> Value {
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

pub(super) fn hooks_schema() -> Value {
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
