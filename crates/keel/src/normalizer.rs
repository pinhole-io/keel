//! Turn source text into canonical text and exact quantities.
//!
//! An ambiguous reading fails. The caller never stores a guessed number.

use num_bigint::BigInt;
use num_rational::BigRational;
use num_traits::{One, Zero};

use crate::quantity::{Quantity, parse_decimal};

/// How a structured field tells the parser to read separators.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Locale {
    /// `,` groups and `.` is the decimal mark.
    Us,
    /// `.` groups and `,` is the decimal mark.
    Eu,
}

/// Hints copied from the field registry. They are not guessed from prose.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParseHints {
    /// Separator locale, when the field declares one.
    pub locale: Option<Locale>,
    /// Exact power of ten for a scale word such as `K`.
    pub scale_log10: Option<u32>,
    /// `(100)` is negative only when the field says so.
    pub accounting: bool,
    /// Unit stored with the value.
    pub unit: String,
}

impl Default for ParseHints {
    fn default() -> Self {
        Self {
            locale: None,
            scale_log10: None,
            accounting: false,
            unit: "1".to_string(),
        }
    }
}

/// Why a span is not an exact quantity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ambiguity {
    /// `4.200` without a locale.
    Separator,
    /// `4.2K` or `million` without an exact scale.
    ScaleWord,
    /// Parentheses without an accounting declaration.
    Accounting,
}

/// One exact quantity found in text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FoundNumber {
    /// Byte span in the canonical text.
    pub start: usize,
    /// Exclusive end.
    pub end: usize,
    /// Exact value.
    pub quantity: Quantity,
    /// Label from the surrounding field name, when the adapter has one.
    pub label: String,
}

/// Canonical form used for hashing. Newlines are normalized. Digits stay put.
pub fn canonicalize(text: &str) -> String {
    text.replace("\r\n", "\n").replace('\r', "\n")
}

/// Parse one numeric token. Scale words and ambiguous separators fail closed.
pub fn parse_quantity(raw: &str, hints: &ParseHints) -> Result<Quantity, Ambiguity> {
    let trimmed = raw.trim();
    if let Some(words) = parse_english_words(trimmed) {
        return Ok(Quantity::new(BigRational::from(words), hints.unit.clone()));
    }
    let (body, scale) = split_scale_word(trimmed).map_err(|_| Ambiguity::ScaleWord)?;
    if scale.is_some() && hints.scale_log10 != scale {
        return Err(Ambiguity::ScaleWord);
    }
    let (negative, numeric, unit) = strip_affixes(body, hints)?;
    let value = parse_separators(&numeric, hints.locale)?;
    let mut value = match scale {
        Some(log10) => value * BigRational::from(BigInt::from(10).pow(log10)),
        None => value,
    };
    if negative {
        value = -value;
    }
    Ok(Quantity::new(value, unit))
}

fn split_scale_word(text: &str) -> Result<(&str, Option<u32>), ()> {
    let lower = text.to_ascii_lowercase();
    let suffixes = [
        (" billion", 9u32),
        (" million", 6),
        (" thousand", 3),
        ("billion", 9),
        ("million", 6),
        ("thousand", 3),
        ("k", 3),
        ("m", 6),
    ];
    for (suffix, log10) in suffixes {
        if let Some(prefix) = lower.strip_suffix(suffix) {
            if prefix.is_empty() {
                return Err(());
            }
            let cut = text.len() - suffix.len();
            return Ok((text[..cut].trim(), Some(log10)));
        }
    }
    Ok((text, None))
}

fn strip_affixes(text: &str, hints: &ParseHints) -> Result<(bool, String, String), Ambiguity> {
    let mut body = text.trim().to_string();
    let mut unit = hints.unit.clone();
    let mut negative = false;
    if let Some(code) = body.strip_prefix('$') {
        unit = "USD".to_string();
        body = code.trim().to_string();
    }
    if let Some(stripped) = body.strip_suffix('%') {
        unit = "percent".to_string();
        body = stripped.trim().to_string();
    }
    for code in ["USD", "EUR", "GBP"] {
        if let Some(stripped) = body.strip_suffix(code) {
            unit = code.to_string();
            body = stripped.trim().to_string();
        }
    }
    if body.starts_with('(') && body.ends_with(')') {
        if !hints.accounting {
            return Err(Ambiguity::Accounting);
        }
        negative = true;
        body = body[1..body.len() - 1].trim().to_string();
    }
    if let Some(stripped) = body.strip_prefix('-') {
        negative = !negative;
        body = stripped.trim().to_string();
    }
    Ok((negative, body, unit))
}

fn parse_separators(text: &str, locale: Option<Locale>) -> Result<BigRational, Ambiguity> {
    let has_comma = text.contains(',');
    let has_dot = text.contains('.');
    if has_comma && has_dot {
        let last_comma = text.rfind(',');
        let last_dot = text.rfind('.');
        let decimal_is_comma = match (last_comma, last_dot) {
            (Some(comma), Some(dot)) => comma > dot,
            _ => return Err(Ambiguity::Separator),
        };
        return parse_marked(text, decimal_is_comma);
    }
    if !has_comma && !has_dot {
        let digits = text.chars().filter(|ch| ch.is_ascii_digit()).count();
        if digits == 0 || text.chars().any(|ch| !ch.is_ascii_digit()) {
            return Err(Ambiguity::Separator);
        }
        return parse_decimal(text).ok_or(Ambiguity::Separator);
    }
    let (separator, parts) = if has_comma {
        (',', text.split(',').collect::<Vec<_>>())
    } else {
        ('.', text.split('.').collect::<Vec<_>>())
    };
    if parts.len() > 2 && parts.iter().skip(1).all(|part| part.len() == 3) {
        let joined = text.replace(separator, "");
        return parse_decimal(&joined).ok_or(Ambiguity::Separator);
    }
    if parts.len() == 2 && parts[1].len() == 3 {
        let Some(declared) = locale else {
            return Err(Ambiguity::Separator);
        };
        return match declared {
            Locale::Us if has_comma => parse_decimal(&text.replace(',', "")),
            Locale::Us => parse_decimal(text),
            Locale::Eu if has_dot => parse_decimal(&text.replace('.', "")),
            Locale::Eu => parse_decimal(&text.replace(',', ".")),
        }
        .ok_or(Ambiguity::Separator);
    }
    if has_comma {
        parse_decimal(&text.replace(',', ".")).ok_or(Ambiguity::Separator)
    } else {
        parse_decimal(text).ok_or(Ambiguity::Separator)
    }
}

fn parse_marked(text: &str, decimal_is_comma: bool) -> Result<BigRational, Ambiguity> {
    let normalized = if decimal_is_comma {
        text.replace('.', "").replace(',', ".")
    } else {
        text.replace(',', "")
    };
    parse_decimal(&normalized).ok_or(Ambiguity::Separator)
}

fn parse_english_words(text: &str) -> Option<BigInt> {
    let lower = text.to_ascii_lowercase().replace('-', " ");
    if lower.chars().any(|ch| ch.is_ascii_digit()) {
        return None;
    }
    let words: Vec<&str> = lower
        .split_whitespace()
        .filter(|word| *word != "and")
        .collect();
    if words.is_empty() || words.iter().any(|word| !is_number_word(word)) {
        return None;
    }
    if !words.iter().any(|word| word_value(word).is_some()) {
        return None;
    }
    let mut total = BigInt::zero();
    let mut current = BigInt::zero();
    for word in words {
        if let Some(value) = word_value(word) {
            current += value;
        } else if word == "hundred" {
            if current.is_zero() {
                current = BigInt::one();
            }
            current *= 100;
        } else if let Some(scale) = scale_of(word) {
            if current.is_zero() {
                current = BigInt::one();
            }
            total += current * scale;
            current = BigInt::zero();
        } else {
            return None;
        }
    }
    total += current;
    Some(total)
}

fn is_number_word(word: &str) -> bool {
    word_value(word).is_some() || scale_of(word).is_some() || word == "hundred"
}

fn word_value(word: &str) -> Option<i64> {
    Some(match word {
        "zero" => 0,
        "one" => 1,
        "two" => 2,
        "three" => 3,
        "four" => 4,
        "five" => 5,
        "six" => 6,
        "seven" => 7,
        "eight" => 8,
        "nine" => 9,
        "ten" => 10,
        "eleven" => 11,
        "twelve" => 12,
        "thirteen" => 13,
        "fourteen" => 14,
        "fifteen" => 15,
        "sixteen" => 16,
        "seventeen" => 17,
        "eighteen" => 18,
        "nineteen" => 19,
        "twenty" => 20,
        "thirty" => 30,
        "forty" => 40,
        "fifty" => 50,
        "sixty" => 60,
        "seventy" => 70,
        "eighty" => 80,
        "ninety" => 90,
        _ => return None,
    })
}

fn scale_of(word: &str) -> Option<BigInt> {
    let exp = match word {
        "thousand" => 3u32,
        "million" => 6,
        "billion" => 9,
        "trillion" => 12,
        _ => return None,
    };
    Some(BigInt::from(10).pow(exp))
}

/// Scan canonical text for exact quantities. The first ambiguity fails the scan.
pub fn extract_numbers(
    text: &str,
    hints: &ParseHints,
    label: &str,
) -> Result<Vec<FoundNumber>, Ambiguity> {
    scan_numbers(text, hints, label, true).map_err(|err| err.unwrap_or(Ambiguity::Separator))
}

/// Scan canonical text and keep every exact quantity.
///
/// An identifier, a version, or an address is skipped. A failed quantity does not
/// fail the rest of the scan.
pub fn extract_numbers_lenient(text: &str, hints: &ParseHints, label: &str) -> Vec<FoundNumber> {
    scan_numbers(text, hints, label, false).unwrap_or_default()
}

/// True when `text` is one numeric token, not a sentence, a path, or an id.
///
/// A true result is parsed strictly. Hex ids, timestamps, and identifiers stay text.
pub(crate) fn is_numeric_scalar(text: &str) -> bool {
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed.contains('\n') {
        return false;
    }
    if parse_english_words(trimmed).is_some() {
        return true;
    }
    let mut body = trimmed;
    if let Some(inner) = body.strip_prefix('(')
        && let Some(inner) = inner.strip_suffix(')')
    {
        body = inner.trim();
    }
    if let Some(inner) = body.strip_prefix('$') {
        body = inner.trim();
    }
    if let Some(inner) = body.strip_prefix('+').or_else(|| body.strip_prefix('-')) {
        body = inner.trim();
    }
    let lower = body.to_ascii_lowercase();
    for suffix in [
        "thousand", "million", "billion", "usd", "eur", "gbp", "k", "m", "b", "%",
    ] {
        if let Some(prefix) = lower.strip_suffix(suffix)
            && !prefix.is_empty()
            && prefix
                .chars()
                .next_back()
                .is_some_and(|ch| ch.is_ascii_digit())
        {
            body = &body[..prefix.len()];
            break;
        }
    }
    digit_core(body.trim())
}

fn digit_core(text: &str) -> bool {
    if text.is_empty() {
        return false;
    }
    let mut digits = 0;
    let mut dots = 0;
    for ch in text.chars() {
        if ch.is_ascii_digit() {
            digits += 1;
        } else if ch == '.' {
            dots += 1;
            if dots > 1 {
                return false;
            }
        } else if ch != ',' {
            return false;
        }
    }
    digits > 0
}

fn scan_numbers(
    text: &str,
    hints: &ParseHints,
    label: &str,
    strict: bool,
) -> Result<Vec<FoundNumber>, Option<Ambiguity>> {
    let mut found = Vec::new();
    let bytes = text.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if is_number_start(text, index) {
            let end = scan_candidate(text, index);
            let slice = &text[index..end];
            if looks_numeric(slice) {
                if slice.matches('.').count() > 1 {
                    index = end;
                    continue;
                }
                match parse_quantity(slice, hints) {
                    Ok(quantity) => {
                        found.push(FoundNumber {
                            start: index,
                            end,
                            quantity,
                            label: label.to_string(),
                        });
                        index = end;
                        continue;
                    }
                    Err(err) if strict => return Err(Some(err)),
                    Err(_) => {
                        index = end;
                        continue;
                    }
                }
            }
        }
        index += text[index..]
            .chars()
            .next()
            .map(|ch| ch.len_utf8())
            .unwrap_or(1);
    }
    Ok(found)
}

fn is_number_start(text: &str, index: usize) -> bool {
    let bytes = text.as_bytes();
    if index >= bytes.len() {
        return false;
    }
    if bytes[index].is_ascii_digit() {
        return index == 0 || !bytes[index - 1].is_ascii_alphanumeric();
    }
    is_word_start(text, index)
}

fn is_word_start(text: &str, index: usize) -> bool {
    if !text.is_char_boundary(index) {
        return false;
    }
    let rest = &text[index..];
    let Some(ch) = rest.chars().next() else {
        return false;
    };
    if !ch.is_ascii_alphabetic() {
        return false;
    }
    if index > 0
        && text[..index]
            .chars()
            .next_back()
            .is_some_and(|ch| ch.is_ascii_alphabetic())
    {
        return false;
    }
    let word = rest
        .split(|ch: char| !ch.is_ascii_alphabetic())
        .next()
        .unwrap_or("");
    is_number_word(&word.to_ascii_lowercase())
}

fn looks_numeric(slice: &str) -> bool {
    slice.chars().any(|ch| ch.is_ascii_digit()) || parse_english_words(slice).is_some()
}

fn scan_candidate(text: &str, start: usize) -> usize {
    let bytes = text.as_bytes();
    let mut end = start;
    while end < bytes.len() {
        let ch = bytes[end] as char;
        if ch == '.' || ch == ',' {
            if bytes.get(end + 1).is_some_and(|byte| byte.is_ascii_digit()) {
                end += 1;
                continue;
            }
            break;
        }
        if ch.is_ascii_alphanumeric() || matches!(ch, '%' | '$' | '-' | '(' | ')') {
            end += 1;
            continue;
        }
        if ch == ' ' {
            let rest = text[end..].trim_start();
            let word = rest.split_whitespace().next().unwrap_or("");
            if word_value(&word.to_ascii_lowercase()).is_some()
                || scale_of(&word.to_ascii_lowercase()).is_some()
                || word.eq_ignore_ascii_case("and")
                || word.eq_ignore_ascii_case("hundred")
            {
                end += 1;
                continue;
            }
        }
        break;
    }
    end
}

#[cfg(test)]
mod tests {
    use super::{Ambiguity, Locale, ParseHints, is_numeric_scalar, parse_quantity};

    fn hints() -> ParseHints {
        ParseHints::default()
    }

    fn must_qty(text: &str, hints: &ParseHints) -> crate::quantity::Quantity {
        match parse_quantity(text, hints) {
            Ok(value) => value,
            Err(err) => panic!("{text} failed: {err:?}"),
        }
    }

    fn must_fail(text: &str, hints: &ParseHints) -> Ambiguity {
        match parse_quantity(text, hints) {
            Err(err) => err,
            Ok(_) => panic!("{text} parsed"),
        }
    }

    #[test]
    fn grouped_and_words_match() {
        let digits = must_qty("4201887", &hints());
        let grouped = must_qty("4,201,887", &hints());
        let words = must_qty(
            "four million two hundred one thousand eight hundred eighty-seven",
            &hints(),
        );
        assert_eq!(digits.value, grouped.value);
        assert_eq!(digits.value, words.value);
    }

    #[test]
    fn a_scalar_is_a_number_and_an_id_is_not() {
        assert!(is_numeric_scalar("4.200"));
        assert!(is_numeric_scalar("4.2K"));
        assert!(is_numeric_scalar("(100)"));
        assert!(is_numeric_scalar("four thousand"));
        assert!(!is_numeric_scalar("18ed3a6ea16f5357d"));
        assert!(!is_numeric_scalar("2026-12-01T20:14:33.219Z"));
        assert!(!is_numeric_scalar("call-1"));
        assert!(!is_numeric_scalar("harnv2"));
        assert!(!is_numeric_scalar("sha256"));
        assert!(!is_numeric_scalar("v1"));
    }

    #[test]
    fn ambiguous_separator_fails() {
        let error = must_fail("4.200", &hints());
        assert_eq!(error, Ambiguity::Separator);
        let mut declared = hints();
        declared.locale = Some(Locale::Eu);
        let value = must_qty("4.200", &declared);
        assert_eq!(value.value.to_string(), "4200");
    }

    #[test]
    fn scale_word_fails_without_a_declaration() {
        assert_eq!(must_fail("4.2K", &hints()), Ambiguity::ScaleWord);
    }

    #[test]
    fn rendered_refund_text_parses() {
        let text = "Your order total was 4,201,887, so a refund of 630,283.05 applies.";
        let found =
            super::extract_numbers(text, &hints(), "").unwrap_or_else(|err| panic!("{err:?}"));
        assert_eq!(found.len(), 2);
    }

    #[test]
    fn percent_is_not_a_fraction() {
        let percent = must_qty("15%", &hints());
        let fraction = must_qty("0.15", &hints());
        assert_eq!(percent.unit, "percent");
        assert_ne!(percent.unit, fraction.unit);
    }
}
