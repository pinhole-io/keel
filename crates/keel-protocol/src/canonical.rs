//! Deterministic RFC 8785 JSON Canonicalization Scheme (JCS) encoding.

use std::cmp::Ordering;

use serde::Serialize;
use serde_json::{Number, Value};

use crate::ProtocolError;

/// Encode any serializable value as canonical RFC 8785 JSON bytes.
pub fn canonical_json_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>, ProtocolError> {
    let json =
        serde_json::to_value(value).map_err(|err| ProtocolError::Canonical(err.to_string()))?;
    canonical_json_value(&json)
}

/// Encode a `serde_json::Value` as canonical RFC 8785 JSON bytes.
pub fn canonical_json_value(value: &Value) -> Result<Vec<u8>, ProtocolError> {
    let mut out = Vec::new();
    write_value(value, &mut out)?;
    Ok(out)
}

/// Compute lowercase hex SHA-256 over canonical RFC 8785 JSON bytes.
#[cfg(feature = "crypto")]
pub fn canonical_sha256_hex<T: Serialize>(value: &T) -> Result<String, ProtocolError> {
    use sha2::{Digest, Sha256};

    let bytes = canonical_json_bytes(value)?;
    Ok(hex::encode(Sha256::digest(&bytes)))
}

fn write_value(value: &Value, out: &mut Vec<u8>) -> Result<(), ProtocolError> {
    match value {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(true) => out.extend_from_slice(b"true"),
        Value::Bool(false) => out.extend_from_slice(b"false"),
        Value::Number(num) => write_number(num, out)?,
        Value::String(text) => write_string(text, out),
        Value::Array(items) => {
            out.push(b'[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(b',');
                }
                write_value(item, out)?;
            }
            out.push(b']');
        }
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|(left, _), (right, _)| cmp_utf16(left, right));
            out.push(b'{');
            for (index, (key, val)) in entries.iter().enumerate() {
                if index > 0 {
                    out.push(b',');
                }
                write_string(key, out);
                out.push(b':');
                write_value(val, out)?;
            }
            out.push(b'}');
        }
    }
    Ok(())
}

/// Compare two strings by UTF-16 code unit order per RFC 8785 Section 3.2.3.
fn cmp_utf16(left: &str, right: &str) -> Ordering {
    left.encode_utf16().cmp(right.encode_utf16())
}

fn write_string(text: &str, out: &mut Vec<u8>) {
    out.push(b'"');
    for ch in text.chars() {
        match ch {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            '\x08' => out.extend_from_slice(b"\\b"),
            '\x0c' => out.extend_from_slice(b"\\f"),
            '\n' => out.extend_from_slice(b"\\n"),
            '\r' => out.extend_from_slice(b"\\r"),
            '\t' => out.extend_from_slice(b"\\t"),
            c if (c as u32) < 0x20 => {
                let code = c as u32;
                let escaped = format!("\\u{code:04x}");
                out.extend_from_slice(escaped.as_bytes());
            }
            c => {
                let mut buf = [0u8; 4];
                let encoded = c.encode_utf8(&mut buf);
                out.extend_from_slice(encoded.as_bytes());
            }
        }
    }
    out.push(b'"');
}

fn write_number(num: &Number, out: &mut Vec<u8>) -> Result<(), ProtocolError> {
    if let Some(v) = num.as_u64() {
        out.extend_from_slice(v.to_string().as_bytes());
        return Ok(());
    }
    if let Some(v) = num.as_i64() {
        out.extend_from_slice(v.to_string().as_bytes());
        return Ok(());
    }
    let Some(f) = num.as_f64() else {
        return Err(ProtocolError::Canonical(
            "number is outside finite JSON range".to_string(),
        ));
    };
    if !f.is_finite() {
        return Err(ProtocolError::Canonical(
            "non-finite float cannot be canonicalized".to_string(),
        ));
    }
    let formatted = format_es6_number(f)?;
    out.extend_from_slice(formatted.as_bytes());
    Ok(())
}

/// Format a finite `f64` per ECMA-262 `Number.prototype.toString(10)` / RFC 8785.
fn format_es6_number(value: f64) -> Result<String, ProtocolError> {
    if value == 0.0 {
        return Ok("0".to_string());
    }
    let negative = value.is_sign_negative();
    let abs = value.abs();
    let raw =
        serde_json::to_string(&abs).map_err(|err| ProtocolError::Canonical(err.to_string()))?;
    let (mantissa_part, exp_part) = match raw.split_once(['e', 'E']) {
        Some((m, e)) => (
            m,
            e.parse::<i32>()
                .map_err(|err| ProtocolError::Canonical(err.to_string()))?,
        ),
        None => (raw.as_str(), 0),
    };
    let (digits_raw, dot_offset) = match mantissa_part.split_once('.') {
        Some((int_part, frac_part)) => {
            let mut combined = String::with_capacity(int_part.len() + frac_part.len());
            combined.push_str(int_part);
            combined.push_str(frac_part);
            let int_len = i32::try_from(int_part.len())
                .map_err(|_| ProtocolError::Canonical("exponent overflow".to_string()))?;
            (combined, int_len)
        }
        None => {
            let int_len = i32::try_from(mantissa_part.len())
                .map_err(|_| ProtocolError::Canonical("exponent overflow".to_string()))?;
            (mantissa_part.to_string(), int_len)
        }
    };

    // Strip leading zeros and adjust decimal exponent `n` so value = 0.<digits> * 10^n.
    let leading_zeros = digits_raw.bytes().take_while(|b| *b == b'0').count();
    let leading_i32 = i32::try_from(leading_zeros)
        .map_err(|_| ProtocolError::Canonical("exponent overflow".to_string()))?;
    let stripped_leading = &digits_raw[leading_zeros..];
    let trimmed = stripped_leading.trim_end_matches('0');
    if trimmed.is_empty() {
        return Ok("0".to_string());
    }

    let n = exp_part + dot_offset - leading_i32;
    let k = i32::try_from(trimmed.len())
        .map_err(|_| ProtocolError::Canonical("mantissa overflow".to_string()))?;

    let mut out = String::new();
    if negative {
        out.push('-');
    }
    if k <= n && n <= 21 {
        out.push_str(trimmed);
        for _ in 0..(n - k) {
            out.push('0');
        }
    } else if 0 < n && n <= 21 {
        let split = usize::try_from(n)
            .map_err(|_| ProtocolError::Canonical("split overflow".to_string()))?;
        out.push_str(&trimmed[..split]);
        out.push('.');
        out.push_str(&trimmed[split..]);
    } else if -6 < n && n <= 0 {
        out.push_str("0.");
        for _ in 0..(-n) {
            out.push('0');
        }
        out.push_str(trimmed);
    } else if k == 1 {
        out.push_str(trimmed);
        push_exponent(&mut out, n - 1);
    } else {
        out.push_str(&trimmed[..1]);
        out.push('.');
        out.push_str(&trimmed[1..]);
        push_exponent(&mut out, n - 1);
    }
    Ok(out)
}

fn push_exponent(out: &mut String, exp: i32) {
    out.push('e');
    if exp >= 0 {
        out.push('+');
        out.push_str(&exp.to_string());
    } else {
        out.push('-');
        out.push_str(&(-exp).to_string());
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn canonical_sorts_keys_and_strips_whitespace() -> Result<(), ProtocolError> {
        let value = json!({
            "b": 2,
            "a": { "d": true, "c": [1, 2, 3] }
        });
        let bytes = canonical_json_value(&value)?;
        assert_eq!(
            String::from_utf8_lossy(&bytes),
            r#"{"a":{"c":[1,2,3],"d":true},"b":2}"#
        );
        Ok(())
    }

    #[test]
    fn canonical_formats_es6_numbers() -> Result<(), ProtocolError> {
        let value = json!({
            "neg_zero": -0.0,
            "one_dot_zero": 1.0,
            "ten20": 1e20,
            "ten21": 1e21,
            "small": 1e-6,
            "smaller": 1e-7
        });
        let bytes = canonical_json_value(&value)?;
        assert_eq!(
            String::from_utf8_lossy(&bytes),
            r#"{"neg_zero":0,"one_dot_zero":1,"small":0.000001,"smaller":1e-7,"ten20":100000000000000000000,"ten21":1e+21}"#
        );
        Ok(())
    }

    #[test]
    fn canonical_sorts_keys_by_utf16_code_units() -> Result<(), ProtocolError> {
        // U+1F600 (surrogate pair 0xD83D 0xDE00) sorts BEFORE U+FF01 (0xFF01) in UTF-16,
        // even though U+1F600 > U+FF01 in Unicode scalar order.
        let value = json!({
            "\u{FF01}": 1,
            "\u{1F600}": 2
        });
        let bytes = canonical_json_value(&value)?;
        assert_eq!(
            String::from_utf8_lossy(&bytes),
            "{\"\u{1F600}\":2,\"\u{FF01}\":1}"
        );
        Ok(())
    }
}
