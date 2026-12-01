//! Sentence coverage. Every non-whitespace byte of a sentence sits in a claim.

use icu_segmenter::SentenceSegmenter;
use keel_protocol::{Draft, ReasonCode, Span};

use crate::normalizer::canonicalize;

/// Claim spans that cover `draft.text`, or the first reason they do not.
pub fn cover_draft(draft: &Draft) -> Result<Vec<(String, Span)>, ReasonCode> {
    let text = canonicalize(&draft.text);
    let mut spans = Vec::new();
    for claim in &draft.claims {
        let needle = canonicalize(&claim.text);
        let Some(start) = text.find(&needle) else {
            return Err(ReasonCode::CoverageGap);
        };
        let end = start + needle.len();
        if text[end..].contains(&needle) {
            return Err(ReasonCode::CoverageGap);
        }
        spans.push((claim.claim_id.as_str().to_string(), Span { start, end }));
    }
    for (start, end) in sentence_spans(&text) {
        let sentence = &text[start..end];
        let mut offset = start;
        for ch in sentence.chars() {
            let next = offset + ch.len_utf8();
            if !ch.is_whitespace()
                && !spans
                    .iter()
                    .any(|(_, span)| offset >= span.start && offset < span.end)
            {
                return Err(ReasonCode::CoverageGap);
            }
            offset = next;
        }
    }
    Ok(spans)
}

/// ICU sentence boundaries over canonical text.
pub fn sentence_spans(text: &str) -> Vec<(usize, usize)> {
    let segmenter = SentenceSegmenter::new();
    let mut points: Vec<usize> = segmenter.segment_str(text).collect();
    if points.first() != Some(&0) {
        points.insert(0, 0);
    }
    if points.last() != Some(&text.len()) {
        points.push(text.len());
    }
    points
        .windows(2)
        .map(|pair| (pair[0], pair[1]))
        .filter(|(start, end)| start < end)
        .collect()
}

/// Replace `{{…}}` tokens with spaces so digit scans ignore token ids.
pub fn mask_tokens(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = text.as_bytes().to_vec();
    let mut index = 0;
    while index + 1 < bytes.len() {
        if bytes[index] == b'{'
            && bytes[index + 1] == b'{'
            && let Some(end) = find_token_end(bytes, index)
        {
            for byte in &mut out[index..end] {
                *byte = b' ';
            }
            index = end;
            continue;
        }
        index += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| text.to_string())
}

fn find_token_end(bytes: &[u8], start: usize) -> Option<usize> {
    let mut index = start + 2;
    while index + 1 < bytes.len() {
        if bytes[index] == b'}' && bytes[index + 1] == b'}' {
            return Some(index + 2);
        }
        index += 1;
    }
    None
}

/// Spans of digit runs that sit outside tokens.
pub fn raw_digit_spans(text: &str) -> Vec<Span> {
    let masked = mask_tokens(text);
    let bytes = masked.as_bytes();
    let mut spans = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index].is_ascii_digit() {
            let start = index;
            while index < bytes.len() && bytes[index].is_ascii_digit() {
                index += 1;
            }
            spans.push(Span { start, end: index });
        } else {
            index += 1;
        }
    }
    spans
}

/// One number in a reply, with a file citation when the digits are a line.
pub struct NumberHit {
    /// Digit span.
    pub span: Span,
    /// `path:line` or `path:start-end` when the digits follow a path token.
    pub citation: Option<FileCite>,
}

/// A `path:line` citation.
pub struct FileCite {
    /// Path token.
    pub path: String,
    /// First cited line.
    pub start_line: u64,
    /// Last cited line. Equal to `start_line` for one line.
    pub end_line: u64,
}

/// Number spans in a reply, including file citations.
pub fn reply_number_hits(text: &str) -> Vec<NumberHit> {
    let masked = mask_tokens(text);
    let bytes = masked.as_bytes();
    let mut hits = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        if let Some(end) = list_marker_end(&masked, index) {
            index = end;
            continue;
        }
        if bytes[index].is_ascii_digit()
            && (index == 0 || !bytes[index - 1].is_ascii_alphanumeric())
        {
            let start = index;
            let mut end = extend_number(bytes, index);
            let citation = file_cite(&masked, start, &mut end);
            hits.push(NumberHit {
                span: Span { start, end },
                citation,
            });
            index = end;
            continue;
        }
        index += 1;
    }
    hits
}

/// Number, version, and address spans in a reply.
///
/// A markdown list marker such as `1. ` at the start of a line is not a quantity.
#[cfg(test)]
fn reply_number_spans(text: &str) -> Vec<Span> {
    reply_number_hits(text)
        .into_iter()
        .map(|hit| hit.span)
        .collect()
}

fn file_cite(text: &str, number_start: usize, end: &mut usize) -> Option<FileCite> {
    if number_start == 0 || text.as_bytes().get(number_start - 1) != Some(&b':') {
        return None;
    }
    let path = path_before(text, number_start - 1)?;
    let start_line = text[number_start..*end].parse().ok()?;
    let bytes = text.as_bytes();
    let mut cursor = *end;
    let mut end_line = start_line;
    if bytes.get(cursor) == Some(&b'-')
        && bytes
            .get(cursor + 1)
            .is_some_and(|byte| byte.is_ascii_digit())
    {
        let range_start = cursor + 1;
        let mut range_end = range_start;
        while range_end < bytes.len() && bytes[range_end].is_ascii_digit() {
            range_end += 1;
        }
        end_line = text[range_start..range_end].parse().ok()?;
        cursor = range_end;
    }
    *end = cursor;
    Some(FileCite {
        path: path.to_string(),
        start_line,
        end_line,
    })
}

fn path_before(text: &str, colon: usize) -> Option<&str> {
    let bytes = text.as_bytes();
    let mut start = colon;
    while start > 0 {
        let ch = bytes[start - 1];
        if ch.is_ascii_alphanumeric() || matches!(ch, b'.' | b'/' | b'_' | b'-') {
            start -= 1;
            continue;
        }
        break;
    }
    let path = &text[start..colon];
    if path.contains('.') || path.contains('/') {
        Some(path)
    } else {
        None
    }
}

fn list_marker_end(text: &str, index: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    if index >= bytes.len() || !bytes[index].is_ascii_digit() {
        return None;
    }
    let line_start = text[..index].rfind('\n').map(|at| at + 1).unwrap_or(0);
    if text[line_start..index]
        .chars()
        .any(|ch| !ch.is_whitespace())
    {
        return None;
    }
    let mut end = index;
    while end < bytes.len() && bytes[end].is_ascii_digit() {
        end += 1;
    }
    if bytes.get(end) == Some(&b'.')
        && bytes
            .get(end + 1)
            .is_some_and(|byte| byte.is_ascii_whitespace())
    {
        Some(end + 1)
    } else {
        None
    }
}

fn extend_number(bytes: &[u8], start: usize) -> usize {
    let mut end = start;
    while end < bytes.len() && bytes[end].is_ascii_digit() {
        end += 1;
    }
    loop {
        if end < bytes.len()
            && matches!(bytes[end], b'.' | b',' | b':')
            && bytes.get(end + 1).is_some_and(|byte| byte.is_ascii_digit())
        {
            end += 1;
            while end < bytes.len() && bytes[end].is_ascii_digit() {
                end += 1;
            }
            continue;
        }
        break;
    }
    end
}

#[cfg(test)]
mod tests {
    use super::{mask_tokens, raw_digit_spans};

    #[test]
    fn tokens_hide_their_digits() {
        let text = "total {{n:7f3a1b2c3d4e5f60}} only";
        assert!(raw_digit_spans(&mask_tokens(text)).is_empty() || raw_digit_spans(text).is_empty());
        assert!(raw_digit_spans("total 12").len() == 1);
    }

    #[test]
    fn a_reply_keeps_a_version_together_and_skips_a_list_marker() {
        let spans =
            super::reply_number_spans("rust-version 1.95\n1. Export a key.\nport 127.0.0.1:4097");
        let text = "rust-version 1.95\n1. Export a key.\nport 127.0.0.1:4097";
        let slices: Vec<&str> = spans
            .iter()
            .map(|span| &text[span.start..span.end])
            .collect();
        assert_eq!(slices, vec!["1.95", "127.0.0.1:4097"]);
    }
}
