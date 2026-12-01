//! Limits that untrusted drafts and sources cannot exceed.

/// Hard caps for one verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bounds {
    /// Maximum draft text length in bytes.
    pub max_draft_bytes: usize,
    /// Maximum claim count.
    pub max_claims: usize,
    /// Maximum declared inputs.
    pub max_sources: usize,
    /// Maximum normalized source text in bytes.
    pub max_source_bytes: usize,
    /// Maximum formula tree depth.
    pub max_formula_depth: usize,
    /// Maximum decider calls for one draft.
    pub max_decider_calls: usize,
    /// Maximum candidate spans sent to the decider for one claim.
    pub max_candidates: usize,
}

impl Default for Bounds {
    fn default() -> Self {
        Self {
            max_draft_bytes: 64 * 1024,
            max_claims: 512,
            max_sources: 128,
            max_source_bytes: 2 * 1024 * 1024,
            max_formula_depth: 16,
            max_decider_calls: 512,
            max_candidates: 5,
        }
    }
}
