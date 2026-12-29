//! Compiled policy. Runtime loads an approved document and nothing else.

use std::collections::BTreeMap;

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use keel_protocol::{ED25519_SIG_LEN, ReasonCode, canonical_json_bytes, canonical_sha256_hex};
pub use keel_protocol::{HybridSigningKey, HybridVerifyingKey, SignatureAlgorithm};
use serde::{Deserialize, Serialize};

use crate::error::KeelError;
use crate::hashutil::sha256_hex;
use crate::quantity::parse_canonical_rational;

/// How an action is gated.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionMode {
    /// The action runs only inside a verified draft.
    #[default]
    DraftOnly,
    /// The action is judged at the before-tool hook.
    PerCall,
}

/// Field rule. Rounding lives here, not in the agent formula.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldRule {
    /// Decimal places applied by the engine.
    pub precision: u32,
    /// Unit code.
    pub unit: String,
    /// Re-read this field before an action.
    pub volatile: bool,
    /// Optional age limit in milliseconds.
    pub shelf_life_ms: Option<u64>,
    /// `us` or `eu`. Absent means an ambiguous separator fails.
    pub locale: Option<String>,
    /// Exact scale for a suffix such as `K`. `3` means one thousand.
    pub scale_log10: Option<u32>,
    /// `(100)` is a negative number.
    pub accounting: bool,
}

/// What an intent must include.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntentRule {
    /// Field ids the draft must reference.
    pub required_fields: Vec<String>,
    /// Clause ids the draft must cite.
    pub required_clauses: Vec<String>,
    /// Fact claims may pass with no source when this is true.
    pub allow_empty_evidence: bool,
    /// Quantity tokens are rejected.
    pub ban_quantities: bool,
    /// Actions are rejected.
    pub ban_actions: bool,
}

/// One approved formula binding.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FormulaRule {
    /// Clause id.
    pub policy_ref: String,
    /// Library function name.
    pub function: String,
    /// Field that rounds the result.
    pub field: String,
    /// Named literals, as canonical rationals (`3/20` or `0.15`).
    pub constants: BTreeMap<String, String>,
    /// Vectors the function must still satisfy.
    pub tests: Vec<FormulaTest>,
}

/// One vector for a formula clause.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FormulaTest {
    /// Positional rationals.
    pub positional: Vec<String>,
    /// Expected rational before field rounding.
    pub expected: String,
}

/// A derived-statement rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InferenceRule {
    /// Clause id.
    pub policy_ref: String,
    /// `formal` or `decider`.
    pub mode: String,
    /// Invariant id when `mode` is `formal`.
    pub invariant: Option<String>,
}

/// An action gate.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionRule {
    /// Tool or action type.
    pub tool: String,
    /// When the action may run.
    pub mode: ActionMode,
    /// Parameter names whose values form the lock key.
    #[serde(default)]
    pub lock_scope: Vec<String>,
    /// `verified` or `authoritative`.
    pub min_tier: String,
    /// Clauses the precondition claims must cite.
    #[serde(default)]
    pub required_clauses: Vec<String>,
    /// Parameter name holding the quantity token checked against amount thresholds.
    #[serde(default)]
    pub amount_param: Option<String>,
    /// Maximum canonical rational value allowed without human approval.
    #[serde(default)]
    pub auto_limit: Option<String>,
    /// Maximum canonical rational value allowed with first-tier approver role.
    #[serde(default)]
    pub approval_limit: Option<String>,
    /// Hard canonical rational cap above which the action is always blocked.
    #[serde(default)]
    pub hard_limit: Option<String>,
    /// Role required for approvals above `auto_limit` or when `never_autonomous` is set.
    #[serde(default)]
    pub approver_role: Option<String>,
    /// Role required above `approval_limit` when `hard_limit` is not exceeded.
    #[serde(default)]
    pub escalation_role: Option<String>,
    /// Require human approval for every invocation regardless of amount.
    #[serde(default)]
    pub never_autonomous: bool,
    /// Optional approval challenge TTL override in milliseconds.
    #[serde(default)]
    pub approval_ttl_ms: Option<u64>,
    /// Parameter names that must be supplied by host `PinnedContext`, never by the draft.
    #[serde(default)]
    pub pinned_params: Vec<String>,
    /// Parameter names that must use `ActionParam::Token`, never raw literals.
    #[serde(default)]
    pub token_params: Vec<String>,
}

/// Trust and gate for a tool result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolRule {
    /// `authoritative`, `verified`, or `provisional`.
    pub tier: String,
    /// `true` when the before-tool hook must judge the call.
    pub gated: bool,
    /// Used when `gated` is true.
    pub mode: ActionMode,
}

/// Limits that policy sets.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Limits {
    /// Retry count before escalation.
    pub retry_n: u32,
    /// Source failures before quarantine.
    pub quarantine_k: u32,
    /// Minimum samples before the circuit breaker trips.
    pub circuit_window: u64,
    /// Rejection rate that pauses a part.
    pub circuit_reject_rate: f64,
    /// Lease length.
    pub lock_timeout_ms: u64,
    /// Agent failure rate that tightens settings.
    pub agent_fail_rate: f64,
    /// Retry count used after a weak track record.
    pub stricter_retry_n: u32,
}

fn default_algorithm() -> SignatureAlgorithm {
    SignatureAlgorithm::Ed25519
}

const HYBRID_DOMAIN_PREFIX: &[u8] = b"keel-policy-v2:";

/// Verifying key accepted when loading or previewing a signed policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PolicyVerifyingKey {
    /// Legacy `Ed25519` verifying key.
    Ed25519(VerifyingKey),
    /// Hybrid `Ed25519 + ML-DSA-65` verifying key.
    Hybrid(Box<HybridVerifyingKey>),
}

/// Signature over the canonical policy body.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Approval {
    /// Signature algorithm version.
    #[serde(default = "default_algorithm")]
    pub algorithm: SignatureAlgorithm,
    /// Hex SHA-256 of the unsigned document.
    pub hash: String,
    /// Hex verifying key.
    pub signer: String,
    /// Hex signature.
    pub signature: String,
}

/// Approved policy document.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Policy {
    /// Policy id.
    pub policy_id: String,
    /// Intents.
    pub intents: BTreeMap<String, IntentRule>,
    /// Formula clauses.
    pub formulas: Vec<FormulaRule>,
    /// Inference clauses.
    pub inferences: Vec<InferenceRule>,
    /// Action gates.
    pub actions: Vec<ActionRule>,
    /// Field registry.
    pub fields: BTreeMap<String, FieldRule>,
    /// Tool tiers and gates.
    pub tools: BTreeMap<String, ToolRule>,
    /// Numeric limits.
    pub limits: Limits,
    /// Human approval. Absent until `sign`.
    pub approval: Option<Approval>,
}

/// One clause a compiler can accept. The body is a closed schema, not code.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ClauseDraft {
    /// Clause id.
    pub id: String,
    /// Human prose. Stored beside the compiled check.
    pub prose: String,
    /// Structured body. Absent means the clause is vague.
    pub body: Option<serde_json::Value>,
}

/// Authoring input for the compiler.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PolicyDraft {
    /// Policy id.
    pub policy_id: String,
    /// Clauses.
    pub clauses: Vec<ClauseDraft>,
    /// Shared limits.
    pub limits: Limits,
}

impl Policy {
    /// Canonical RFC 8785 JSON bytes that the signature covers. The approval field is not included.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, KeelError> {
        let mut copy = self.clone();
        copy.approval = None;
        canonical_json_bytes(&copy).map_err(|err| KeelError::Store(err.to_string()))
    }

    /// Canonical SHA-256 hex digest of the unsigned policy document.
    pub fn policy_hash(&self) -> Result<String, KeelError> {
        let mut copy = self.clone();
        copy.approval = None;
        canonical_sha256_hex(&copy).map_err(|err| KeelError::Store(err.to_string()))
    }

    /// Sign the canonical document.
    pub fn sign(&mut self, key: &SigningKey) -> Result<(), KeelError> {
        let bytes = self.canonical_bytes()?;
        let hash = sha256_hex(&bytes);
        let signature = key.sign(&bytes);
        self.approval = Some(Approval {
            algorithm: SignatureAlgorithm::Ed25519,
            hash,
            signer: hex::encode(key.verifying_key().to_bytes()),
            signature: hex::encode(signature.to_bytes()),
        });
        Ok(())
    }

    /// Sign the canonical document using hybrid `Ed25519 + ML-DSA-65`.
    pub fn sign_hybrid(&mut self, key: &HybridSigningKey) -> Result<(), KeelError> {
        let bytes = self.canonical_bytes()?;
        let hash = sha256_hex(&bytes);
        let verifying_key = key.verifying_key()?;
        let mut signed_msg = Vec::with_capacity(HYBRID_DOMAIN_PREFIX.len() + bytes.len());
        signed_msg.extend_from_slice(HYBRID_DOMAIN_PREFIX);
        signed_msg.extend_from_slice(&bytes);

        let bundle = key.sign_domain_bytes(&signed_msg)?;

        self.approval = Some(Approval {
            algorithm: SignatureAlgorithm::Ed25519MlDsa65,
            hash,
            signer: verifying_key.to_hex(),
            signature: hex::encode(bundle),
        });
        Ok(())
    }

    /// Check the approval against `key`.
    pub fn verify_approval(&self, key: &VerifyingKey) -> Result<(), KeelError> {
        let Some(approval) = &self.approval else {
            return Err(KeelError::Signature);
        };
        let bytes = self.canonical_bytes()?;
        if approval.hash != sha256_hex(&bytes) {
            return Err(KeelError::Signature);
        }
        if approval.signer != hex::encode(key.to_bytes()) {
            return Err(KeelError::Signature);
        }
        match approval.algorithm {
            SignatureAlgorithm::Ed25519 => {
                let mut sig_bytes = [0u8; ED25519_SIG_LEN];
                let decoded = hex::decode(&approval.signature).map_err(|_| KeelError::Signature)?;
                if decoded.len() != ED25519_SIG_LEN {
                    return Err(KeelError::Signature);
                }
                sig_bytes.copy_from_slice(&decoded);
                let signature = Signature::from_bytes(&sig_bytes);
                key.verify(&bytes, &signature)
                    .map_err(|_| KeelError::Signature)
            }
            SignatureAlgorithm::Ed25519MlDsa65 => Err(KeelError::Signature),
            _ => Err(KeelError::Signature),
        }
    }

    /// Check a hybrid `Ed25519 + ML-DSA-65` approval against `key`.
    pub fn verify_hybrid_approval(&self, key: &HybridVerifyingKey) -> Result<(), KeelError> {
        let Some(approval) = &self.approval else {
            return Err(KeelError::Signature);
        };
        if approval.algorithm != SignatureAlgorithm::Ed25519MlDsa65 {
            return Err(KeelError::Signature);
        }
        let bytes = self.canonical_bytes()?;
        if approval.hash != sha256_hex(&bytes) {
            return Err(KeelError::Signature);
        }
        if approval.signer != key.to_hex() {
            return Err(KeelError::Signature);
        }
        let decoded = hex::decode(&approval.signature).map_err(|_| KeelError::Signature)?;
        let mut signed_msg = Vec::with_capacity(HYBRID_DOMAIN_PREFIX.len() + bytes.len());
        signed_msg.extend_from_slice(HYBRID_DOMAIN_PREFIX);
        signed_msg.extend_from_slice(&bytes);

        key.verify_domain_bytes(&signed_msg, &decoded)?;
        Ok(())
    }

    /// Find a formula clause.
    pub fn formula(&self, policy_ref: &str) -> Option<&FormulaRule> {
        self.formulas
            .iter()
            .find(|rule| rule.policy_ref == policy_ref)
    }

    /// Find an inference clause.
    pub fn inference(&self, policy_ref: &str) -> Option<&InferenceRule> {
        self.inferences
            .iter()
            .find(|rule| rule.policy_ref == policy_ref)
    }

    /// Find an action gate.
    pub fn action(&self, tool: &str) -> Option<&ActionRule> {
        self.actions.iter().find(|rule| rule.tool == tool)
    }
}

/// Compile structured clauses. A missing body is vague and has no effect.
pub fn compile_policy(draft: &PolicyDraft) -> Result<Policy, (ReasonCode, String)> {
    let mut policy = Policy {
        policy_id: draft.policy_id.clone(),
        intents: BTreeMap::new(),
        formulas: Vec::new(),
        inferences: Vec::new(),
        actions: Vec::new(),
        fields: BTreeMap::new(),
        tools: BTreeMap::new(),
        limits: draft.limits.clone(),
        approval: None,
    };
    for clause in &draft.clauses {
        if clause.prose.trim().is_empty() {
            return Err((ReasonCode::VagueClause, clause.id.clone()));
        }
        let Some(body) = clause.body.as_ref() else {
            return Err((ReasonCode::VagueClause, clause.id.clone()));
        };
        let kind = body
            .get("kind")
            .and_then(|value| value.as_str())
            .ok_or_else(|| (ReasonCode::VagueClause, clause.id.clone()))?;
        match kind {
            "intent" => {
                let rule: IntentRule = serde_json::from_value(body.clone())
                    .map_err(|_| (ReasonCode::VagueClause, clause.id.clone()))?;
                policy.intents.insert(clause.id.clone(), rule);
            }
            "formula" => {
                let rule: FormulaRule = serde_json::from_value(body.clone())
                    .map_err(|_| (ReasonCode::VagueClause, clause.id.clone()))?;
                for constant in rule.constants.values() {
                    if parse_canonical_rational(constant).is_none() {
                        return Err((ReasonCode::VagueClause, clause.id.clone()));
                    }
                }
                policy.formulas.push(rule);
            }
            "inference" => {
                let rule: InferenceRule = serde_json::from_value(body.clone())
                    .map_err(|_| (ReasonCode::VagueClause, clause.id.clone()))?;
                policy.inferences.push(rule);
            }
            "action" => {
                let rule: ActionRule = serde_json::from_value(body.clone())
                    .map_err(|_| (ReasonCode::VagueClause, clause.id.clone()))?;
                validate_action_rule(&rule, &clause.id)?;
                policy.actions.push(rule);
            }
            "field" => {
                let rule: FieldRule = serde_json::from_value(body.clone())
                    .map_err(|_| (ReasonCode::VagueClause, clause.id.clone()))?;
                policy.fields.insert(clause.id.clone(), rule);
            }
            "tool" => {
                let rule: ToolRule = serde_json::from_value(body.clone())
                    .map_err(|_| (ReasonCode::VagueClause, clause.id.clone()))?;
                policy.tools.insert(clause.id.clone(), rule);
            }
            _ => return Err((ReasonCode::VagueClause, clause.id.clone())),
        }
    }
    Ok(policy)
}

fn validate_action_rule(rule: &ActionRule, clause_id: &str) -> Result<(), (ReasonCode, String)> {
    let parse_opt =
        |raw: Option<&String>| -> Result<Option<num_rational::BigRational>, (ReasonCode, String)> {
            match raw {
                Some(text) => parse_canonical_rational(text)
                    .map(Some)
                    .ok_or_else(|| (ReasonCode::VagueClause, clause_id.to_string())),
                None => Ok(None),
            }
        };
    let auto = parse_opt(rule.auto_limit.as_ref())?;
    let approval = parse_opt(rule.approval_limit.as_ref())?;
    let hard = parse_opt(rule.hard_limit.as_ref())?;
    if let (Some(a), Some(b)) = (&auto, &approval)
        && a > b
    {
        return Err((ReasonCode::VagueClause, clause_id.to_string()));
    }
    if let (Some(b), Some(c)) = (&approval, &hard)
        && b > c
    {
        return Err((ReasonCode::VagueClause, clause_id.to_string()));
    }
    if let (Some(a), Some(c)) = (&auto, &hard)
        && a > c
    {
        return Err((ReasonCode::VagueClause, clause_id.to_string()));
    }
    Ok(())
}

/// A change preview row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreviewRow {
    /// Draft id.
    pub draft_id: String,
    /// Status under the current policy.
    pub before: String,
    /// Status under the candidate policy.
    pub after: String,
}

#[cfg(test)]
mod tests;
