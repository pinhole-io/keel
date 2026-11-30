//! Exact rationals. Rounding happens only through a field rule.

use std::fmt;

use num_bigint::BigInt;
use num_integer::Integer;
use num_rational::BigRational;
use num_traits::{One, Signed, Zero};

/// A magnitude and a unit. `10 USD` is not `10 EUR`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Quantity {
    /// Exact value.
    pub value: BigRational,
    /// Unit code such as `1`, `percent`, or `USD`.
    pub unit: String,
}

impl Quantity {
    /// Build a quantity and reduce the rational.
    pub fn new(value: BigRational, unit: impl Into<String>) -> Self {
        Self {
            value: value.reduced(),
            unit: unit.into(),
        }
    }

    /// `numer/denom unit`, reduced.
    pub fn canonical(&self) -> String {
        format!("{} {}", self.value, self.unit)
    }
}

impl fmt::Display for Quantity {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.canonical())
    }
}

/// Parse a decimal literal such as `0.15` or `-2`. No exponents.
pub fn parse_decimal(text: &str) -> Option<BigRational> {
    let text = text.trim();
    if text.is_empty() || text.contains(['e', 'E', '+']) {
        return None;
    }
    let (sign, rest) = if let Some(stripped) = text.strip_prefix('-') {
        (-1, stripped)
    } else {
        (1, text)
    };
    if rest.is_empty() || !rest.chars().all(|ch| ch.is_ascii_digit() || ch == '.') {
        return None;
    }
    let (whole, frac) = match rest.split_once('.') {
        Some((whole, frac)) => (whole, frac),
        None => (rest, ""),
    };
    if whole.is_empty() && frac.is_empty() {
        return None;
    }
    if frac.chars().any(|ch| !ch.is_ascii_digit()) || whole.chars().any(|ch| !ch.is_ascii_digit()) {
        return None;
    }
    let digits = format!("{}{}", if whole.is_empty() { "0" } else { whole }, frac);
    let numer = BigInt::parse_bytes(digits.as_bytes(), 10)?;
    let denom = BigInt::from(10).pow(u32::try_from(frac.len()).ok()?);
    let mut value = BigRational::new(numer, denom);
    if sign < 0 {
        value = -value;
    }
    Some(value.reduced())
}

/// Parse `n/d` or a decimal.
pub fn parse_canonical_rational(text: &str) -> Option<BigRational> {
    if let Some((numer, denom)) = text.split_once('/') {
        let numer = BigInt::parse_bytes(numer.trim().as_bytes(), 10)?;
        let denom = BigInt::parse_bytes(denom.trim().as_bytes(), 10)?;
        if denom.is_zero() {
            return None;
        }
        return Some(BigRational::new(numer, denom).reduced());
    }
    parse_decimal(text)
}

/// Half-even rounding to `scale` decimal places.
pub fn round_half_even(value: &BigRational, scale: u32) -> BigRational {
    let factor = BigInt::from(10).pow(scale);
    let scaled = value * BigRational::from(factor.clone());
    let numer = scaled.numer();
    let denom = scaled.denom();
    let quot = numer / denom;
    let rem = numer % denom;
    let abs_rem = rem.abs();
    let twice = &abs_rem * 2;
    let next = if twice < *denom {
        quot.clone()
    } else if twice > *denom {
        step_away(quot.clone(), numer.is_negative())
    } else if quot.is_even() {
        quot.clone()
    } else {
        step_away(quot.clone(), numer.is_negative())
    };
    BigRational::new(next, BigInt::one()).reduced() / BigRational::from(factor)
}

fn step_away(quot: BigInt, negative: bool) -> BigInt {
    if negative { quot - 1 } else { quot + 1 }
}

/// Render a rounded rational with a fixed number of decimal places.
pub fn format_fixed(value: &BigRational, scale: u32) -> String {
    let rounded = round_half_even(value, scale);
    let factor = BigInt::from(10).pow(scale);
    let scaled = &rounded * BigRational::from(factor);
    let numer = scaled.numer().abs();
    let digits = numer.to_string();
    let text = if scale == 0 {
        digits
    } else if digits.len() <= scale as usize {
        format!("0.{}{}", "0".repeat(scale as usize - digits.len()), digits)
    } else {
        let split = digits.len() - scale as usize;
        format!("{}.{}", &digits[..split], &digits[split..])
    };
    if rounded.is_negative() && !rounded.is_zero() {
        format!("-{text}")
    } else {
        text
    }
}

/// Insert grouping commas into the integer part of a fixed decimal.
pub fn format_grouped(fixed: &str) -> String {
    let (sign, rest) = match fixed.strip_prefix('-') {
        Some(rest) => ("-", rest),
        None => ("", fixed),
    };
    let (whole, frac) = match rest.split_once('.') {
        Some((whole, frac)) => (whole, Some(frac)),
        None => (rest, None),
    };
    let mut grouped = String::new();
    for (index, ch) in whole.chars().rev().enumerate() {
        if index > 0 && index % 3 == 0 {
            grouped.push(',');
        }
        grouped.push(ch);
    }
    let whole: String = grouped.chars().rev().collect();
    match frac {
        Some(frac) => format!("{sign}{whole}.{frac}"),
        None => format!("{sign}{whole}"),
    }
}

#[cfg(test)]
mod tests {
    use super::{format_fixed, parse_decimal, round_half_even};

    fn some_rational(text: &str) -> num_rational::BigRational {
        match parse_decimal(text) {
            Some(value) => value,
            None => panic!("parsed {text}"),
        }
    }

    #[test]
    fn decimal_literal_is_exact() {
        let value = some_rational("0.15");
        assert_eq!(value.numer().to_string(), "3");
        assert_eq!(value.denom().to_string(), "20");
    }

    #[test]
    fn half_even_ties_to_even() {
        let one = some_rational("1.005");
        assert_eq!(format_fixed(&round_half_even(&one, 2), 2), "1.00");
        let two = some_rational("1.015");
        assert_eq!(format_fixed(&round_half_even(&two, 2), 2), "1.02");
    }
}
