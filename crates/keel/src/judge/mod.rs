//! Draft pipeline. One lane per claim, then an atomic join.

use std::collections::{BTreeMap, BTreeSet};

use keel_protocol::{
    ActionAuthorization, ActionDecision, Alternative, CheckRecord, Claim, ClaimKind, ClaimVerdict,
    Draft, ExecutionState, Feedback, PROTOCOL_VERSION, PinnedContext, Provenance, RECEIPT_DOMAIN,
    ReasonCode, Receipt, RenderDocument, RenderRun, SignedEnvelope, Span, Status, TrustTier,
    Verdict, VerificationId, canonical_sha256_hex,
};
use num_bigint::BigInt;
use num_rational::BigRational;
use num_traits::Zero;

use crate::coverage::{FileCite, cover_draft, raw_digit_spans, reply_number_hits, sentence_spans};
use crate::decide::{ChoiceAnswer, ChoiceCall, ChoiceOption, Decider};
use crate::engine::Engine;
use crate::error::{KeelError, StoreError};
use crate::formula::{Arg, FunctionArgs, literals_match, parse_formula};
use crate::hashutil::{NORMALIZER_VERSION, sha256_hex};
use crate::ingest::{overlap_score, tier_parse};
use crate::normalizer::{ParseHints, canonicalize, parse_quantity};
use crate::policy::Policy;
use crate::quantity::{
    Quantity, format_fixed, format_grouped, parse_canonical_rational, round_half_even,
};
use crate::record::{ResolvedActionSnapshot, StoredCase, StoredNumber, StoredSource};
use crate::store::AttemptKey;

mod ask_counter;
mod inference;
mod math;
mod rejected_number;
mod render;
mod source;
mod submit;
mod views;

pub(crate) use render::finalize_verified_render;
#[cfg(test)]
use source::preference_votes;
pub(crate) use source::register_receipt_source;
pub(crate) use submit::submit_with_context;

struct Transcripts {
    keys: Vec<String>,
    answers: Vec<ChoiceAnswer>,
}

pub(crate) async fn submit(
    engine: &Engine,
    draft: Draft,
    persist: bool,
) -> Result<Receipt, KeelError> {
    submit_with_context(
        engine,
        draft,
        PinnedContext::default(),
        persist,
        &engine.policy,
        engine.decider.as_ref(),
    )
    .await
}

pub(crate) async fn submit_with(
    engine: &Engine,
    draft: Draft,
    persist: bool,
    policy: &Policy,
    decider: &dyn Decider,
) -> Result<Receipt, KeelError> {
    submit_with_context(
        engine,
        draft,
        PinnedContext::default(),
        persist,
        policy,
        decider,
    )
    .await
}

#[cfg(test)]
mod tests;
