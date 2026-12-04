//! Compiled policy. Runtime loads an approved document and nothing else.

use std::collections::BTreeMap;

use aws_lc_rs::rand as aws_rand;
use aws_lc_rs::signature::{
    KeyPair, ML_DSA_65, ML_DSA_65_SIGNING, PqdsaKeyPair, UnparsedPublicKey,
};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use keel_protocol::ReasonCode;
use serde::{Deserialize, Serialize};

use crate::error::KeelError;
use crate::hashutil::sha256_hex;
use crate::quantity::parse_canonical_rational;

/// How an action is gated.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionMode {
    /// The action runs only inside a verified draft.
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
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionRule {
    /// Tool or action type.
    pub tool: String,
    /// When the action may run.
    pub mode: ActionMode,
    /// Parameter names whose values form the lock key.
    pub lock_scope: Vec<String>,
    /// `verified` or `authoritative`.
    pub min_tier: String,
    /// Clauses the precondition claims must cite.
    pub required_clauses: Vec<String>,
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

/// Signature algorithm used for a policy approval.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureAlgorithm {
    /// Ed25519 over canonical policy bytes.
    #[default]
    Ed25519,
    /// Hybrid Ed25519 + ML-DSA-65 over domain-separated canonical policy bytes.
    #[serde(rename = "ed25519_ml_dsa_65")]
    Ed25519MlDsa65,
}

fn default_algorithm() -> SignatureAlgorithm {
    SignatureAlgorithm::Ed25519
}

const HYBRID_PUBKEY_MAGIC: &[u8; 5] = b"KHPK1";
const HYBRID_SIG_MAGIC: &[u8; 5] = b"KHSG1";
const HYBRID_DOMAIN_PREFIX: &[u8] = b"keel-policy-v2:";
const ED25519_PUBKEY_LEN: usize = 32;
const MLDSA65_PUBKEY_LEN: usize = 1952;
const HYBRID_PUBKEY_LEN: usize =
    HYBRID_PUBKEY_MAGIC.len() + ED25519_PUBKEY_LEN + MLDSA65_PUBKEY_LEN;
const ED25519_SIG_LEN: usize = 64;
const MLDSA65_SIG_LEN: usize = 3309;
const HYBRID_SIG_LEN: usize = HYBRID_SIG_MAGIC.len() + ED25519_SIG_LEN + MLDSA65_SIG_LEN;

/// Hybrid `Ed25519 + ML-DSA-65` signing keypair for policy approvals.
pub struct HybridSigningKey {
    ed25519: SigningKey,
    mldsa65: PqdsaKeyPair,
}

impl HybridSigningKey {
    /// Generate a fresh hybrid signing keypair.
    pub fn generate() -> Result<Self, KeelError> {
        let mut ed_seed = [0u8; 32];
        aws_rand::fill(&mut ed_seed).map_err(|_| KeelError::Signature)?;
        let ed25519 = SigningKey::from_bytes(&ed_seed);
        let mldsa65 =
            PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).map_err(|_| KeelError::Signature)?;
        Ok(Self { ed25519, mldsa65 })
    }

    /// Construct a hybrid signing keypair from an Ed25519 key and an `ML-DSA-65` keypair.
    pub fn from_parts(ed25519: SigningKey, mldsa65: PqdsaKeyPair) -> Result<Self, KeelError> {
        if mldsa65.algorithm() != &ML_DSA_65_SIGNING {
            return Err(KeelError::Signature);
        }
        Ok(Self { ed25519, mldsa65 })
    }

    /// Derive the corresponding hybrid verifying key.
    pub fn verifying_key(&self) -> Result<HybridVerifyingKey, KeelError> {
        let raw_pq = self.mldsa65.public_key().as_ref();
        if raw_pq.len() != MLDSA65_PUBKEY_LEN {
            return Err(KeelError::Signature);
        }
        let mut mldsa65 = [0u8; MLDSA65_PUBKEY_LEN];
        mldsa65.copy_from_slice(raw_pq);
        Ok(HybridVerifyingKey {
            ed25519: self.ed25519.verifying_key(),
            mldsa65,
        })
    }
}

/// Hybrid `Ed25519 + ML-DSA-65` verifying key for policy approvals.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HybridVerifyingKey {
    ed25519: VerifyingKey,
    mldsa65: [u8; MLDSA65_PUBKEY_LEN],
}

impl HybridVerifyingKey {
    /// Parse a versioned binary key bundle (`KHPK1 || ed25519(32) || mldsa65(1952)`).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, KeelError> {
        if bytes.len() != HYBRID_PUBKEY_LEN || !bytes.starts_with(HYBRID_PUBKEY_MAGIC) {
            return Err(KeelError::Signature);
        }
        let ed_start = HYBRID_PUBKEY_MAGIC.len();
        let pq_start = ed_start + ED25519_PUBKEY_LEN;
        let mut ed_bytes = [0u8; ED25519_PUBKEY_LEN];
        ed_bytes.copy_from_slice(&bytes[ed_start..pq_start]);
        let ed25519 = VerifyingKey::from_bytes(&ed_bytes).map_err(|_| KeelError::Signature)?;
        let mut mldsa65 = [0u8; MLDSA65_PUBKEY_LEN];
        mldsa65.copy_from_slice(&bytes[pq_start..]);
        Ok(Self { ed25519, mldsa65 })
    }

    /// Encode as a versioned binary bundle (`KHPK1 || ed25519(32) || mldsa65(1952)`).
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HYBRID_PUBKEY_LEN);
        out.extend_from_slice(HYBRID_PUBKEY_MAGIC);
        out.extend_from_slice(self.ed25519.as_bytes());
        out.extend_from_slice(&self.mldsa65);
        out
    }

    /// Encode as lowercase hex matching `Approval.signer`.
    #[must_use]
    pub fn to_hex(&self) -> String {
        hex::encode(self.to_bytes())
    }

    /// Decode a hex-encoded `HybridVerifyingKey`.
    pub fn from_hex(hex_str: &str) -> Result<Self, KeelError> {
        let bytes = hex::decode(hex_str.trim()).map_err(|_| KeelError::Signature)?;
        Self::from_bytes(&bytes)
    }
}

/// Verifying key accepted when loading or previewing a signed policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PolicyVerifyingKey {
    /// Legacy `Ed25519` verifying key.
    Ed25519(VerifyingKey),
    /// Hybrid `Ed25519 + ML-DSA-65` verifying key.
    Hybrid(HybridVerifyingKey),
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
    /// Bytes that the signature covers. The approval field is not included.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, KeelError> {
        let mut copy = self.clone();
        copy.approval = None;
        serde_json::to_vec(&copy).map_err(|err| KeelError::Store(err.to_string()))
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

        let ed_sig = key.ed25519.sign(&signed_msg);
        let mut pq_sig = [0u8; MLDSA65_SIG_LEN];
        let pq_len = key
            .mldsa65
            .sign(&signed_msg, &mut pq_sig)
            .map_err(|_| KeelError::Signature)?;
        if pq_len != MLDSA65_SIG_LEN {
            return Err(KeelError::Signature);
        }

        let mut bundle = Vec::with_capacity(HYBRID_SIG_LEN);
        bundle.extend_from_slice(HYBRID_SIG_MAGIC);
        bundle.extend_from_slice(&ed_sig.to_bytes());
        bundle.extend_from_slice(&pq_sig);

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
                let mut sig_bytes = [0u8; 64];
                let decoded = hex::decode(&approval.signature).map_err(|_| KeelError::Signature)?;
                if decoded.len() != 64 {
                    return Err(KeelError::Signature);
                }
                sig_bytes.copy_from_slice(&decoded);
                let signature = Signature::from_bytes(&sig_bytes);
                key.verify(&bytes, &signature)
                    .map_err(|_| KeelError::Signature)
            }
            SignatureAlgorithm::Ed25519MlDsa65 => Err(KeelError::Signature),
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
        if decoded.len() != HYBRID_SIG_LEN || !decoded.starts_with(HYBRID_SIG_MAGIC) {
            return Err(KeelError::Signature);
        }
        let ed_start = HYBRID_SIG_MAGIC.len();
        let pq_start = ed_start + ED25519_SIG_LEN;
        let mut ed_sig_bytes = [0u8; ED25519_SIG_LEN];
        ed_sig_bytes.copy_from_slice(&decoded[ed_start..pq_start]);
        let ed_sig = Signature::from_bytes(&ed_sig_bytes);
        let pq_sig = &decoded[pq_start..];

        let mut signed_msg = Vec::with_capacity(HYBRID_DOMAIN_PREFIX.len() + bytes.len());
        signed_msg.extend_from_slice(HYBRID_DOMAIN_PREFIX);
        signed_msg.extend_from_slice(&bytes);

        key.ed25519
            .verify(&signed_msg, &ed_sig)
            .map_err(|_| KeelError::Signature)?;
        UnparsedPublicKey::new(&ML_DSA_65, &key.mldsa65)
            .verify(&signed_msg, pq_sig)
            .map_err(|_| KeelError::Signature)?;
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
mod tests {
    use super::*;

    fn sample_policy() -> Policy {
        Policy {
            policy_id: "test-policy".to_string(),
            intents: BTreeMap::new(),
            formulas: Vec::new(),
            inferences: Vec::new(),
            actions: Vec::new(),
            fields: BTreeMap::new(),
            tools: BTreeMap::new(),
            limits: Limits {
                retry_n: 2,
                quarantine_k: 3,
                circuit_window: 10,
                circuit_reject_rate: 0.5,
                lock_timeout_ms: 5000,
                agent_fail_rate: 0.3,
                stricter_retry_n: 1,
            },
            approval: None,
        }
    }

    fn signing_key() -> SigningKey {
        SigningKey::from_bytes(&[7u8; 32])
    }

    #[test]
    fn sign_sets_and_serializes_ed25519_algorithm() -> Result<(), Box<dyn std::error::Error>> {
        let key = signing_key();
        let mut policy = sample_policy();
        policy.sign(&key)?;
        let Some(approval) = &policy.approval else {
            return Err("expected approval".into());
        };
        assert_eq!(approval.algorithm, SignatureAlgorithm::Ed25519);
        let json: serde_json::Value = serde_json::to_value(&policy)?;
        assert_eq!(json["approval"]["algorithm"], "ed25519");
        policy.verify_approval(&key.verifying_key())?;
        Ok(())
    }

    #[test]
    fn legacy_approval_without_algorithm_defaults_to_ed25519_and_verifies()
    -> Result<(), Box<dyn std::error::Error>> {
        let key = signing_key();
        let mut policy = sample_policy();
        policy.sign(&key)?;
        let mut json: serde_json::Value = serde_json::to_value(&policy)?;
        let Some(obj) = json["approval"].as_object_mut() else {
            return Err("expected approval object".into());
        };
        obj.remove("algorithm");

        let deserialized: Policy = serde_json::from_value(json)?;
        let Some(approval) = &deserialized.approval else {
            return Err("expected deserialized approval".into());
        };
        assert_eq!(approval.algorithm, SignatureAlgorithm::Ed25519);
        deserialized.verify_approval(&key.verifying_key())?;
        Ok(())
    }

    #[test]
    fn unknown_algorithm_fails_deserialization() -> Result<(), Box<dyn std::error::Error>> {
        let key = signing_key();
        let mut policy = sample_policy();
        policy.sign(&key)?;
        let mut json: serde_json::Value = serde_json::to_value(&policy)?;
        json["approval"]["algorithm"] = serde_json::json!("unknown_algo");

        assert!(serde_json::from_value::<Policy>(json).is_err());
        Ok(())
    }

    #[test]
    fn hybrid_sign_and_verify_roundtrip() -> Result<(), Box<dyn std::error::Error>> {
        let key = HybridSigningKey::generate()?;
        let verifying = key.verifying_key()?;
        let mut policy = sample_policy();
        policy.sign_hybrid(&key)?;

        let Some(approval) = &policy.approval else {
            return Err("expected hybrid approval".into());
        };
        assert_eq!(approval.algorithm, SignatureAlgorithm::Ed25519MlDsa65);
        let json: serde_json::Value = serde_json::to_value(&policy)?;
        assert_eq!(json["approval"]["algorithm"], "ed25519_ml_dsa_65");

        let parsed_vk = HybridVerifyingKey::from_hex(&verifying.to_hex())?;
        policy.verify_hybrid_approval(&parsed_vk)?;
        Ok(())
    }

    #[test]
    fn hybrid_tamper_in_either_half_fails_verification() -> Result<(), Box<dyn std::error::Error>> {
        let key = HybridSigningKey::generate()?;
        let verifying = key.verifying_key()?;
        let mut policy = sample_policy();
        policy.sign_hybrid(&key)?;

        let Some(approval) = policy.approval.as_ref() else {
            return Err("expected hybrid approval".into());
        };
        let original_sig = hex::decode(&approval.signature)?;

        // Corrupt a byte inside the Ed25519 half.
        let mut bad_ed = original_sig.clone();
        bad_ed[HYBRID_SIG_MAGIC.len() + 3] ^= 0x01;
        let mut p_ed = policy.clone();
        if let Some(a) = p_ed.approval.as_mut() {
            a.signature = hex::encode(bad_ed);
        }
        assert!(p_ed.verify_hybrid_approval(&verifying).is_err());

        // Corrupt a byte inside the ML-DSA-65 half.
        let mut bad_pq = original_sig;
        bad_pq[HYBRID_SIG_MAGIC.len() + ED25519_SIG_LEN + 10] ^= 0x01;
        let mut p_pq = policy;
        if let Some(a) = p_pq.approval.as_mut() {
            a.signature = hex::encode(bad_pq);
        }
        assert!(p_pq.verify_hybrid_approval(&verifying).is_err());
        Ok(())
    }

    #[test]
    fn hybrid_rejects_ed25519_downgrade_and_malformed_bundles()
    -> Result<(), Box<dyn std::error::Error>> {
        let ed_key = signing_key();
        let hybrid_key = HybridSigningKey::generate()?;
        let hybrid_vk = hybrid_key.verifying_key()?;

        let mut legacy = sample_policy();
        legacy.sign(&ed_key)?;
        assert!(legacy.verify_hybrid_approval(&hybrid_vk).is_err());

        let mut hybrid = sample_policy();
        hybrid.sign_hybrid(&hybrid_key)?;
        assert!(hybrid.verify_approval(&ed_key.verifying_key()).is_err());

        assert!(HybridVerifyingKey::from_bytes(b"short").is_err());
        let mut bad_bundle = hybrid_vk.to_bytes();
        bad_bundle[0] = b'X';
        assert!(HybridVerifyingKey::from_bytes(&bad_bundle).is_err());

        if let Some(a) = hybrid.approval.as_mut() {
            a.signature = "deadbeef".to_string();
        }
        assert!(hybrid.verify_hybrid_approval(&hybrid_vk).is_err());
        Ok(())
    }
}
