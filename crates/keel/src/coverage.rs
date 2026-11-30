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

#[cfg(test)]
mod tests {
    use super::{mask_tokens, raw_digit_spans};

    #[test]
    fn tokens_hide_their_digits() {
        let text = "total {{n:7f3a1b2c3d4e5f60}} only";
        assert!(raw_digit_spans(&mask_tokens(text)).is_empty() || raw_digit_spans(text).is_empty());
        assert!(raw_digit_spans("total 12").len() == 1);
    }
}
