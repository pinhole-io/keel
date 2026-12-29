use super::*;

pub(super) fn handoff_envelope_body() -> Value {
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

pub(super) fn with_header(title: &str, mut body: Value) -> Value {
    if let Some(obj) = body.as_object_mut() {
        obj.insert("$schema".to_string(), json!(SCHEMA_DIALECT));
        obj.insert("title".to_string(), json!(title));
    }
    body
}
