//! Formula grammar: one call, tokens, and literals. No operators.

use std::collections::BTreeMap;

use num_rational::BigRational;

use crate::quantity::{Quantity, parse_decimal};

/// A parsed formula. The root is a call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Formula {
    /// Function name.
    pub name: String,
    /// Positional arguments.
    pub positional: Vec<Arg>,
    /// Named arguments.
    pub named: BTreeMap<String, Arg>,
}

/// An argument is a token or a literal rational.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Arg {
    /// `{{n:…}}` or `{{x:…}}`.
    Token(String),
    /// Exact decimal literal.
    Literal(BigRational),
}

/// The formula is not in the closed grammar.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FormulaError {
    /// The text is not a single call.
    Syntax,
    /// The tree is deeper than the bound.
    Depth,
}

/// Parse a formula. Depth counts nested calls. This grammar allows one call.
pub fn parse_formula(text: &str, max_depth: usize) -> Result<Formula, FormulaError> {
    if max_depth == 0 {
        return Err(FormulaError::Depth);
    }
    let mut parser = Parser { text, index: 0 };
    parser.skip();
    let name = parser.ident().ok_or(FormulaError::Syntax)?;
    parser.skip();
    if !parser.eat('(') {
        return Err(FormulaError::Syntax);
    }
    let mut positional = Vec::new();
    let mut named = BTreeMap::new();
    parser.skip();
    if !parser.eat(')') {
        loop {
            parser.skip();
            let checkpoint = parser.index;
            if let Some(key) = parser.ident() {
                parser.skip();
                if parser.eat('=') {
                    parser.skip();
                    let arg = parser.arg().ok_or(FormulaError::Syntax)?;
                    named.insert(key, arg);
                } else {
                    parser.index = checkpoint;
                    positional.push(parser.arg().ok_or(FormulaError::Syntax)?);
                }
            } else {
                positional.push(parser.arg().ok_or(FormulaError::Syntax)?);
            }
            parser.skip();
            if parser.eat(',') {
                continue;
            }
            if parser.eat(')') {
                break;
            }
            return Err(FormulaError::Syntax);
        }
    }
    parser.skip();
    if parser.index != parser.text.len() {
        return Err(FormulaError::Syntax);
    }
    Ok(Formula {
        name,
        positional,
        named,
    })
}

struct Parser<'a> {
    text: &'a str,
    index: usize,
}

impl<'a> Parser<'a> {
    fn skip(&mut self) {
        while self.text[self.index..]
            .chars()
            .next()
            .is_some_and(|ch| ch.is_whitespace())
        {
            self.index += self.text[self.index..]
                .chars()
                .next()
                .map(|ch| ch.len_utf8())
                .unwrap_or(0);
        }
    }

    fn eat(&mut self, expected: char) -> bool {
        if self.text[self.index..].starts_with(expected) {
            self.index += expected.len_utf8();
            true
        } else {
            false
        }
    }

    fn ident(&mut self) -> Option<String> {
        let rest = &self.text[self.index..];
        let mut end = 0;
        for (offset, ch) in rest.char_indices() {
            if ch.is_ascii_alphanumeric() || ch == '_' {
                end = offset + ch.len_utf8();
            } else {
                break;
            }
        }
        if end == 0
            || !rest
                .chars()
                .next()
                .is_some_and(|ch| ch.is_ascii_alphabetic() || ch == '_')
        {
            return None;
        }
        self.index += end;
        Some(rest[..end].to_string())
    }

    fn arg(&mut self) -> Option<Arg> {
        self.skip();
        if self.text[self.index..].starts_with("{{") {
            let rest = &self.text[self.index..];
            let end = rest.find("}}")?;
            let body = &rest[2..end];
            if !(body.starts_with("n:") || body.starts_with("x:")) {
                return None;
            }
            if !body[2..]
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '-')
            {
                return None;
            }
            self.index += end + 2;
            return Some(Arg::Token(body.to_string()));
        }
        let rest = &self.text[self.index..];
        let mut end = 0;
        for (offset, ch) in rest.char_indices() {
            if ch.is_ascii_digit() || ch == '.' || (ch == '-' && offset == 0) {
                end = offset + ch.len_utf8();
            } else {
                break;
            }
        }
        if end == 0 {
            return None;
        }
        let literal = parse_decimal(&rest[..end])?;
        self.index += end;
        Some(Arg::Literal(literal))
    }
}

/// Named literals must match the clause constants exactly.
pub fn literals_match(formula: &Formula, constants: &BTreeMap<String, BigRational>) -> bool {
    if formula.named.len() != constants.len() {
        return false;
    }
    formula.named.iter().all(|(name, arg)| match arg {
        Arg::Literal(value) => constants
            .get(name)
            .is_some_and(|expected| expected == value),
        Arg::Token(_) => false,
    })
}

/// A value passed into a registered function.
#[derive(Clone, Debug)]
pub struct FunctionArgs {
    /// Positional quantities.
    pub positional: Vec<Quantity>,
    /// Named quantities.
    pub named: BTreeMap<String, Quantity>,
}

/// A pure function body. It must not touch the outside world.
pub type FunctionBody =
    std::sync::Arc<dyn Fn(&FunctionArgs) -> Result<Quantity, String> + Send + Sync>;

/// A pure function registered by a deployment.
pub struct RegisteredFunction {
    /// Positional parameter names, in order.
    pub positional: Vec<String>,
    /// Named parameter names.
    pub named: Vec<String>,
    /// Implementation.
    pub call: FunctionBody,
}

/// The deployment's function library.
#[derive(Default)]
pub struct FunctionLibrary {
    functions: BTreeMap<String, RegisteredFunction>,
}

impl FunctionLibrary {
    /// Register one function. A second registration of the same name replaces it.
    pub fn insert(&mut self, name: impl Into<String>, function: RegisteredFunction) {
        self.functions.insert(name.into(), function);
    }

    /// Borrow a function.
    pub fn get(&self, name: &str) -> Option<&RegisteredFunction> {
        self.functions.get(name)
    }
}

#[cfg(test)]
mod tests {
    use super::parse_formula;

    #[test]
    fn parses_a_call_with_a_literal() {
        let formula = match parse_formula("refund_amount({{n:7f3a}}, rate=0.15)", 16) {
            Ok(formula) => formula,
            Err(err) => panic!("parse: {err:?}"),
        };
        assert_eq!(formula.name, "refund_amount");
        assert_eq!(formula.positional.len(), 1);
        assert!(formula.named.contains_key("rate"));
    }

    #[test]
    fn rejects_operators() {
        assert!(parse_formula("1 + 2", 16).is_err());
    }
}
