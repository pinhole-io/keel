//! Pluggable choice model. The engine accepts only an option id it already sent.

use std::collections::BTreeMap;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

/// One option in a choice call.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChoiceOption {
    /// Stable id. The answer must copy one of these.
    pub id: String,
    /// Text shown to the model.
    pub label: String,
}

/// A fixed template plus a delimited data block.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChoiceCall {
    /// Template id such as `token_label`.
    pub template_id: String,
    /// Fixed instructions. Source text is not placed here.
    pub prompt: String,
    /// Options in the order sent. The engine shuffles this first.
    pub options: Vec<ChoiceOption>,
    /// Untrusted source or claim text, delimited.
    pub data: String,
}

/// The model's choice.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ChoiceAnswer {
    /// An id from `ChoiceCall::options`.
    pub option_id: String,
    /// Confidence in the range 0 to 1.
    pub confidence: f64,
    /// Pinned model id.
    pub model_id: String,
    /// Short reasons. Do not include source bodies.
    pub reasons: Vec<String>,
}

/// The decider failed closed.
#[derive(Debug, thiserror::Error)]
pub enum DecideError {
    /// The option id was not in the call.
    #[error("decider returned an unknown option")]
    UnknownOption,
    /// The model call failed.
    #[error("decider failed")]
    Failed,
}

/// System 1 choice API. Jev, another model, or a script implements this.
#[async_trait]
pub trait Decider: Send + Sync {
    /// Pick one of `call.options`.
    async fn choose(&self, call: &ChoiceCall) -> Result<ChoiceAnswer, DecideError>;
}

/// Answers keyed by template id. Tests and golden fixtures use this.
#[derive(Clone, Debug)]
pub struct ScriptedDecider {
    /// Template id to option id.
    pub choices: BTreeMap<String, String>,
    /// Confidence written on every answer.
    pub confidence: f64,
    /// Model id recorded on checks.
    pub model_id: String,
}

impl ScriptedDecider {
    /// A decider that picks `supported` or `yes` when that option exists.
    pub fn permissive() -> Self {
        Self {
            choices: BTreeMap::new(),
            confidence: 0.99,
            model_id: "scripted".to_string(),
        }
    }

    /// Force one template to one option id.
    pub fn with(mut self, template: &str, option: &str) -> Self {
        self.choices
            .insert(template.to_string(), option.to_string());
        self
    }
}

#[async_trait]
impl Decider for ScriptedDecider {
    async fn choose(&self, call: &ChoiceCall) -> Result<ChoiceAnswer, DecideError> {
        let wanted = self.choices.get(&call.template_id).cloned();
        let option_id = if let Some(wanted) = wanted {
            wanted
        } else if let Some(preferred) = call.options.iter().find(|option| {
            option.id == "supported" || option.id == "yes" || option.id == "quantity"
        }) {
            preferred.id.clone()
        } else {
            call.options
                .first()
                .map(|option| option.id.clone())
                .ok_or(DecideError::UnknownOption)?
        };
        if !call.options.iter().any(|option| option.id == option_id) {
            return Err(DecideError::UnknownOption);
        }
        Ok(ChoiceAnswer {
            option_id,
            confidence: self.confidence,
            model_id: self.model_id.clone(),
            reasons: Vec::new(),
        })
    }
}

/// Replay stored choices. A missing transcript fails closed.
pub struct ReplayDecider {
    /// Keyed by `template_id` then a data hash fragment stored by the engine.
    pub answers: BTreeMap<String, ChoiceAnswer>,
}

#[async_trait]
impl Decider for ReplayDecider {
    async fn choose(&self, call: &ChoiceCall) -> Result<ChoiceAnswer, DecideError> {
        let key = format!(
            "{}:{}",
            call.template_id,
            crate::hashutil::sha256_hex(call.data.as_bytes())
        );
        let Some(answer) = self.answers.get(&key).cloned() else {
            return Err(DecideError::Failed);
        };
        if !call
            .options
            .iter()
            .any(|option| option.id == answer.option_id)
        {
            return Err(DecideError::UnknownOption);
        }
        Ok(answer)
    }
}

/// Confidence floors keyed by check type, locked to one model id.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Thresholds {
    /// Model id these floors belong to.
    pub model_id: String,
    /// Check type to minimum confidence.
    pub by_check: BTreeMap<String, f64>,
}

impl Thresholds {
    /// Floors for the scripted model used in tests.
    pub fn scripted() -> Self {
        let mut by_check = BTreeMap::new();
        by_check.insert("paraphrase".to_string(), 0.8);
        by_check.insert("token_label".to_string(), 0.8);
        by_check.insert("numeral_class".to_string(), 0.5);
        by_check.insert("inference".to_string(), 0.8);
        by_check.insert("preference".to_string(), 0.8);
        by_check.insert("action_coverage".to_string(), 0.8);
        Self {
            model_id: "scripted".to_string(),
            by_check,
        }
    }

    /// Same floors as [`Self::scripted`] for a named model.
    pub fn for_model(model_id: impl Into<String>) -> Self {
        let mut thresholds = Self::scripted();
        thresholds.model_id = model_id.into();
        thresholds
    }

    /// Floor for a check. An unknown check uses 1.0 so it fails closed.
    pub fn floor(&self, check: &str) -> f64 {
        self.by_check.get(check).copied().unwrap_or(1.0)
    }
}
