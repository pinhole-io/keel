//! Machine-readable JSON Schema (Draft 2020-12) definitions for `keel/1` wire types.

use std::collections::BTreeMap;

use serde_json::{Value, json};

mod header;
mod schema_receipt;

use header::{handoff_envelope_body, with_header};
use schema_receipt::{
    execution_report_schema, handoff_envelope_schema, hooks_schema, receipt_schema,
    receipt_schema_body, signed_envelope_schema, trust_policy_schema,
};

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
