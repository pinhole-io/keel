//! Adapters turn structured inputs into canonical text and exact numbers.

use std::collections::BTreeMap;

use keel_protocol::{ReasonCode, TrustTier};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::KeelError;
use crate::hashutil::{NORMALIZER_VERSION, number_token_id, sha256_hex, source_hash};
use crate::normalizer::{
    Locale, ParseHints, canonicalize, extract_numbers, extract_numbers_lenient, is_numeric_scalar,
    parse_quantity,
};
use crate::policy::Policy;
use crate::record::{StoredNumber, StoredSource};

type NumberSpan = (
    crate::quantity::Quantity,
    usize,
    usize,
    String,
    Option<String>,
);
type JsonLine = (
    String,
    Option<crate::quantity::Quantity>,
    String,
    Option<String>,
    (),
);

/// What a host registers.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RawSource {
    /// Caller-chosen id. The engine assigns one when this is empty.
    pub source_id: Option<String>,
    /// Adapter name recorded on the source.
    pub adapter_id: String,
    /// Adapter version.
    pub adapter_version: String,
    /// Trust tier for this registration.
    pub trust_tier: TrustTier,
    /// Floor tier. Receipts pass the minimum origin tier.
    pub floor_tier: Option<TrustTier>,
    /// `false` for subagent notes.
    pub citable: bool,
    /// Retrieval time in milliseconds.
    pub retrieved_at_ms: Option<i64>,
    /// Origin ids when this source is itself a receipt.
    pub origins: Vec<String>,
    /// Body.
    pub body: RawBody,
}

/// Structured bodies the core adapters accept.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RawBody {
    /// A JSON object or array.
    Json(Value),
    /// Native text. Empty text is an error.
    Text {
        /// Text.
        text: String,
        /// Optional locale name `us` or `eu`.
        locale: Option<String>,
    },
    /// A human attestation.
    Attestation {
        /// Statement.
        statement: String,
        /// Approver id.
        approver: String,
    },
}

/// Normalize `raw` with the deployment field registry.
pub fn ingest(raw: &RawSource, policy: &Policy) -> Result<StoredSource, KeelError> {
    ingest_inner(raw, policy, false)
}

/// Normalize `raw`, and keep prose when a number inside it is ambiguous.
///
/// A numeric field and a numeric scalar still fail closed.
pub fn ingest_lenient(raw: &RawSource, policy: &Policy) -> Result<StoredSource, KeelError> {
    ingest_inner(raw, policy, true)
}

fn ingest_inner(
    raw: &RawSource,
    policy: &Policy,
    lenient_text: bool,
) -> Result<StoredSource, KeelError> {
    let (text, numbers) = match &raw.body {
        RawBody::Json(value) => json_text(value, policy)?,
        RawBody::Text { text, locale } => {
            if text.trim().is_empty() {
                return Err(blocked(ReasonCode::AmbiguousNumber, "empty extraction"));
            }
            let hints = ParseHints {
                locale: parse_locale(locale.as_deref()),
                ..ParseHints::default()
            };
            let text = canonicalize(text);
            let found = if lenient_text {
                extract_numbers_lenient(&text, &hints, "")
            } else {
                extract_numbers(&text, &hints, "")
                    .map_err(|_| blocked(ReasonCode::AmbiguousNumber, "ambiguous number in text"))?
            };
            (text, found_to_stored_later(found))
        }
        RawBody::Attestation {
            statement,
            approver,
        } => {
            if statement.trim().is_empty() {
                return Err(blocked(ReasonCode::AmbiguousNumber, "empty attestation"));
            }
            let text = canonicalize(&format!("approver {approver}\n{statement}"));
            (text, Vec::new())
        }
    };
    if text.len() > 2 * 1024 * 1024 {
        return Err(blocked(ReasonCode::Bounds, "source too large"));
    }
    let hash = source_hash(&text);
    let mut stored_numbers = Vec::new();
    for (quantity, start, end, label, field) in numbers {
        let canonical = quantity.canonical();
        stored_numbers.push(StoredNumber {
            token_id: number_token_id(&hash, start, end, &canonical),
            numer: quantity.value.numer().to_string(),
            denom: quantity.value.denom().to_string(),
            unit: quantity.unit,
            start,
            end,
            label,
            field,
        });
    }
    let source_id = match &raw.source_id {
        Some(id) => id.clone(),
        None => format!("src_{}", &hash[..16]),
    };
    let tier = tier_name(raw.trust_tier);
    let floor = tier_name(raw.floor_tier.unwrap_or(raw.trust_tier));
    Ok(StoredSource {
        source_id,
        source_hash: hash.clone(),
        normalizer_version: NORMALIZER_VERSION.to_string(),
        trust_tier: tier,
        floor_tier: floor,
        citable: raw.citable,
        quarantined: false,
        invalid: false,
        failure_count: 0,
        text,
        raw_hash: sha256_hex(hash.as_bytes()),
        adapter_id: raw.adapter_id.clone(),
        adapter_version: raw.adapter_version.clone(),
        retrieved_at_ms: raw.retrieved_at_ms,
        locale: None,
        numbers: stored_numbers,
        origins: raw.origins.clone(),
    })
}

fn found_to_stored_later(found: Vec<crate::normalizer::FoundNumber>) -> Vec<NumberSpan> {
    found
        .into_iter()
        .map(|item| (item.quantity, item.start, item.end, item.label, None))
        .collect()
}

fn json_text(value: &Value, policy: &Policy) -> Result<(String, Vec<NumberSpan>), KeelError> {
    let mut lines = Vec::new();
    walk(value, "", &mut lines, policy)?;
    if lines.is_empty() {
        return Err(blocked(ReasonCode::AmbiguousNumber, "empty extraction"));
    }
    let text = canonicalize(
        &lines
            .iter()
            .map(|(line, _, _, _, _)| line.as_str())
            .collect::<Vec<_>>()
            .join("\n"),
    );
    let mut numbers = Vec::new();
    let mut cursor = 0;
    for (line, quantity, label, field, _) in &lines {
        if let Some(quantity) = quantity {
            let start = text[cursor..]
                .find(line)
                .map(|offset| cursor + offset)
                .unwrap_or(cursor);
            let end = start + line.len();
            numbers.push((quantity.clone(), start, end, label.clone(), field.clone()));
            cursor = end;
        }
    }
    for found in extract_numbers_lenient(&text, &ParseHints::default(), "") {
        let inside = numbers
            .iter()
            .any(|(_, start, end, _, _)| found.start >= *start && found.end <= *end);
        if inside {
            continue;
        }
        numbers.push((found.quantity, found.start, found.end, found.label, None));
    }
    Ok((text, numbers))
}

fn walk(
    value: &Value,
    path: &str,
    lines: &mut Vec<JsonLine>,
    policy: &Policy,
) -> Result<(), KeelError> {
    match value {
        Value::Object(map) => {
            for (key, child) in map {
                let next = if path.is_empty() {
                    key.clone()
                } else {
                    format!("{path}.{key}")
                };
                walk(child, &next, lines, policy)?;
            }
        }
        Value::Array(items) => {
            for (index, child) in items.iter().enumerate() {
                walk(child, &format!("{path}[{index}]"), lines, policy)?;
            }
        }
        Value::Number(number) => {
            push_number(lines, path, &number.to_string(), policy)?;
        }
        Value::String(text) => {
            let key = path.rsplit('.').next().unwrap_or(path);
            let hints = hints_for(path, policy);
            let scalar = policy.fields.contains_key(key) || is_numeric_scalar(text);
            if scalar {
                if parse_quantity(text.trim(), &hints).is_ok() {
                    push_number(lines, path, text.trim(), policy)?;
                } else {
                    return Err(blocked(
                        ReasonCode::AmbiguousNumber,
                        "ambiguous number in json",
                    ));
                }
            } else {
                lines.push((format!("{path}: {text}"), None, path.to_string(), None, ()));
            }
        }
        Value::Bool(flag) => {
            lines.push((format!("{path}: {flag}"), None, path.to_string(), None, ()));
        }
        Value::Null => {
            lines.push((format!("{path}: null"), None, path.to_string(), None, ()));
        }
    }
    Ok(())
}

fn push_number(
    lines: &mut Vec<JsonLine>,
    path: &str,
    raw: &str,
    policy: &Policy,
) -> Result<(), KeelError> {
    let hints = hints_for(path, policy);
    let quantity = parse_quantity(raw, &hints)
        .map_err(|_| blocked(ReasonCode::AmbiguousNumber, "ambiguous number"))?;
    let field = path
        .rsplit('.')
        .next()
        .filter(|key| policy.fields.contains_key(*key))
        .map(|key| key.to_string());
    lines.push((
        format!("{path}: {raw}"),
        Some(quantity),
        path.to_string(),
        field,
        (),
    ));
    Ok(())
}

fn hints_for(path: &str, policy: &Policy) -> ParseHints {
    let key = path.rsplit('.').next().unwrap_or(path);
    let Some(field) = policy.fields.get(key) else {
        return ParseHints::default();
    };
    ParseHints {
        locale: parse_locale(field.locale.as_deref()),
        scale_log10: field.scale_log10,
        accounting: field.accounting,
        unit: field.unit.clone(),
    }
}

pub(crate) fn parse_locale(value: Option<&str>) -> Option<Locale> {
    match value {
        Some("us") => Some(Locale::Us),
        Some("eu") => Some(Locale::Eu),
        _ => None,
    }
}

pub(crate) fn tier_name(tier: TrustTier) -> String {
    match tier {
        TrustTier::Provisional => "provisional".to_string(),
        TrustTier::Verified => "verified".to_string(),
        TrustTier::Authoritative => "authoritative".to_string(),
        _ => "provisional".to_string(),
    }
}

pub(crate) fn tier_parse(value: &str) -> TrustTier {
    match value {
        "authoritative" => TrustTier::Authoritative,
        "verified" => TrustTier::Verified,
        _ => TrustTier::Provisional,
    }
}

pub(crate) fn blocked(code: ReasonCode, detail: &str) -> KeelError {
    KeelError::Blocked {
        code,
        detail: detail.to_string(),
    }
}

/// Word overlap score. Used by evidence lookup and paraphrase candidates.
pub fn overlap_score(left: &str, right: &str) -> u32 {
    let mut counts = BTreeMap::new();
    for word in words(left) {
        *counts.entry(word).or_insert(0u32) += 1;
    }
    let mut score = 0;
    for word in words(right) {
        if let Some(count) = counts.get_mut(word)
            && *count > 0
        {
            score += 1;
            *count -= 1;
        }
    }
    score
}

fn words(text: &str) -> Vec<&str> {
    text.split(|ch: char| !ch.is_ascii_alphanumeric())
        .filter(|word| word.len() > 2)
        .collect()
}
