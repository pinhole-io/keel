//! Render document. The plain string is a join of these runs.

use serde::{Deserialize, Serialize};

use crate::{ClaimId, SourceId, Span};

/// One piece of verified output.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RenderRun {
    /// Uncited text.
    Text {
        /// Visible text.
        text: String,
    },
    /// Text that cites one claim and one source span.
    Citation {
        /// Visible text.
        text: String,
        /// Claim that covers this run.
        claim_id: ClaimId,
        /// Source the claim used.
        source_id: SourceId,
        /// Span inside that source.
        span: Span,
    },
}

/// Structured render. Present only on a verified receipt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenderDocument {
    /// Ordered runs.
    pub runs: Vec<RenderRun>,
}

impl RenderDocument {
    /// Join the visible text.
    pub fn plain(&self) -> String {
        self.runs
            .iter()
            .map(|run| match run {
                RenderRun::Text { text } | RenderRun::Citation { text, .. } => text.as_str(),
            })
            .collect()
    }
}
