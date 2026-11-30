//! Opaque identifiers. Each newtype is a non-empty string without whitespace.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::IdError;

macro_rules! id_type {
    ($name:ident, $doc:literal) => {
        #[doc = $doc]
        #[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name(String);

        impl $name {
            /// Reject an empty value, whitespace, or a value longer than 128 bytes.
            pub fn new(value: impl Into<String>) -> Result<Self, IdError> {
                let value = value.into();
                if value.is_empty()
                    || value.len() > 128
                    || value
                        .chars()
                        .any(|ch| ch.is_whitespace() || ch.is_control())
                {
                    return Err(IdError::Invalid);
                }
                Ok(Self(value))
            }

            /// Borrow the inner string.
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str(&self.0)
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                &self.0
            }
        }
    };
}

id_type!(
    DraftId,
    "Caller-supplied draft id. The same id and body replay one receipt."
);
id_type!(AgentId, "Agent that submitted the draft.");
id_type!(
    SessionId,
    "Session that groups drafts for retry counts and provenance."
);
id_type!(ClaimId, "Id of one claim inside a draft.");
id_type!(SourceId, "Registered source id.");
id_type!(VerificationId, "Receipt id. Later drafts may cite it.");
id_type!(
    IntentId,
    "Policy intent id. An unknown intent fails closed."
);
id_type!(FieldId, "Field-registry id.");
id_type!(FunctionId, "Registered pure function name.");
id_type!(PolicyRef, "Clause id inside an approved policy.");
id_type!(TokenId, "Registry id for a sourced or computed number.");
id_type!(InvariantId, "Policy invariant checked by code or Lean.");
id_type!(EscalationId, "Case file id for a human review.");

/// A sourced or computed token as it appears in prose: `n:…` or `x:…`.
pub fn token_marker(token: &TokenId) -> String {
    format!("{{{{{}}}}}", token.as_str())
}
