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
    let found = super::extract_numbers(text, &hints(), "").unwrap_or_else(|err| panic!("{err:?}"));
    assert_eq!(found.len(), 2);
}

#[test]
fn percent_is_not_a_fraction() {
    let percent = must_qty("15%", &hints());
    let fraction = must_qty("0.15", &hints());
    assert_eq!(percent.unit, "percent");
    assert_ne!(percent.unit, fraction.unit);
}
