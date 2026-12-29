use keel_protocol::HYBRID_SIG_MAGIC;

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
fn hybrid_rejects_ed25519_downgrade_and_malformed_bundles() -> Result<(), Box<dyn std::error::Error>>
{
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
