use super::*;

pub(super) struct ClaimView<'a> {
    pub(super) draft: &'a Draft,
    pub(super) claim: &'a Claim,
    pub(super) sources: &'a [StoredSource],
    pub(super) intent: &'a crate::policy::IntentRule,
}

pub(super) struct InferenceView<'a> {
    pub(super) draft: &'a Draft,
    pub(super) claim: &'a Claim,
    pub(super) sources: &'a [StoredSource],
    pub(super) prior: &'a [ClaimVerdict],
}
