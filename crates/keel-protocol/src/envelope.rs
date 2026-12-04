//! Signed protocol envelopes for receipts, approvals, and cross-agent handoffs.

use serde::{Deserialize, Serialize};

/// Domain separation string for signed verification receipts.
pub const RECEIPT_DOMAIN: &str = "keel-receipt-v1";
/// Domain separation string for signed human approval attestations.
pub const APPROVAL_DOMAIN: &str = "keel-approval-v1";
/// Domain separation string for signed multi-agent handoff envelopes.
pub const HANDOFF_DOMAIN: &str = "keel-handoff-v1";

/// Signature algorithm used for policies and signed envelopes.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureAlgorithm {
    /// Ed25519 over canonical bytes.
    #[default]
    Ed25519,
    /// Hybrid Ed25519 + ML-DSA-65 over domain-separated canonical bytes.
    #[serde(rename = "ed25519_ml_dsa_65")]
    Ed25519MlDsa65,
}

/// Cryptographically signed wire envelope wrapping a typed payload.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedEnvelope<T> {
    /// Protocol version, e.g. `"keel/1"`.
    pub protocol_version: String,
    /// Domain separation tag (`RECEIPT_DOMAIN`, `APPROVAL_DOMAIN`, `HANDOFF_DOMAIN`).
    pub domain: String,
    /// Signature algorithm.
    pub algorithm: SignatureAlgorithm,
    /// Lowercase hex SHA-256 of canonical JCS bytes of `payload`.
    pub payload_hash: String,
    /// Optional key identifier for rotation and multi-key lookup.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
    /// Lowercase hex verifying key (32-byte Ed25519 or `KHPK1` hybrid bundle).
    pub signer: String,
    /// Lowercase hex signature (64-byte Ed25519 or `KHSG1` hybrid bundle).
    pub signature: String,
    /// Signed payload.
    pub payload: T,
}

#[cfg(feature = "crypto")]
mod crypto_impl {
    use aws_lc_rs::rand as aws_rand;
    use aws_lc_rs::signature::{
        KeyPair, ML_DSA_65, ML_DSA_65_SIGNING, PqdsaKeyPair, UnparsedPublicKey,
    };
    use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};

    use super::{SignatureAlgorithm, SignedEnvelope};
    use crate::canonical::{canonical_json_bytes, canonical_sha256_hex};
    use crate::{PROTOCOL_VERSION, ProtocolError};

    /// Binary prefix for serialized hybrid verifying keys (`KHPK1 || ed25519(32) || mldsa65(1952)`).
    pub const HYBRID_PUBKEY_MAGIC: &[u8; 5] = b"KHPK1";
    /// Binary prefix for serialized hybrid signatures (`KHSG1 || ed25519(64) || mldsa65(3309)`).
    pub const HYBRID_SIG_MAGIC: &[u8; 5] = b"KHSG1";
    /// Ed25519 verifying key byte length.
    pub const ED25519_PUBKEY_LEN: usize = 32;
    /// ML-DSA-65 verifying key byte length.
    pub const MLDSA65_PUBKEY_LEN: usize = 1952;
    /// Hybrid verifying key bundle length.
    pub const HYBRID_PUBKEY_LEN: usize =
        HYBRID_PUBKEY_MAGIC.len() + ED25519_PUBKEY_LEN + MLDSA65_PUBKEY_LEN;
    /// Ed25519 signature byte length.
    pub const ED25519_SIG_LEN: usize = 64;
    /// ML-DSA-65 signature byte length.
    pub const MLDSA65_SIG_LEN: usize = 3309;
    /// Hybrid signature bundle length.
    pub const HYBRID_SIG_LEN: usize = HYBRID_SIG_MAGIC.len() + ED25519_SIG_LEN + MLDSA65_SIG_LEN;

    /// Hybrid `Ed25519 + ML-DSA-65` signing keypair.
    pub struct HybridSigningKey {
        ed25519: SigningKey,
        mldsa65: PqdsaKeyPair,
    }

    impl HybridSigningKey {
        /// Generate a fresh hybrid signing keypair.
        pub fn generate() -> Result<Self, ProtocolError> {
            let mut ed_seed = [0u8; 32];
            aws_rand::fill(&mut ed_seed).map_err(|_| ProtocolError::Signature)?;
            let ed25519 = SigningKey::from_bytes(&ed_seed);
            let mldsa65 =
                PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).map_err(|_| ProtocolError::Signature)?;
            Ok(Self { ed25519, mldsa65 })
        }

        /// Construct a hybrid signing keypair from an Ed25519 key and an `ML-DSA-65` keypair.
        pub fn from_parts(
            ed25519: SigningKey,
            mldsa65: PqdsaKeyPair,
        ) -> Result<Self, ProtocolError> {
            if mldsa65.algorithm() != &ML_DSA_65_SIGNING {
                return Err(ProtocolError::Signature);
            }
            Ok(Self { ed25519, mldsa65 })
        }

        /// Derive the corresponding hybrid verifying key.
        pub fn verifying_key(&self) -> Result<HybridVerifyingKey, ProtocolError> {
            let raw_pq = self.mldsa65.public_key().as_ref();
            if raw_pq.len() != MLDSA65_PUBKEY_LEN {
                return Err(ProtocolError::Signature);
            }
            let mut mldsa65 = [0u8; MLDSA65_PUBKEY_LEN];
            mldsa65.copy_from_slice(raw_pq);
            Ok(HybridVerifyingKey {
                ed25519: self.ed25519.verifying_key(),
                mldsa65,
            })
        }

        /// Sign domain-separated bytes with both Ed25519 and ML-DSA-65 into a `KHSG1` bundle.
        pub fn sign_domain_bytes(&self, signed_msg: &[u8]) -> Result<Vec<u8>, ProtocolError> {
            let ed_sig = self.ed25519.sign(signed_msg);
            let mut pq_sig = [0u8; MLDSA65_SIG_LEN];
            let pq_len = self
                .mldsa65
                .sign(signed_msg, &mut pq_sig)
                .map_err(|_| ProtocolError::Signature)?;
            if pq_len != MLDSA65_SIG_LEN {
                return Err(ProtocolError::Signature);
            }
            let mut bundle = Vec::with_capacity(HYBRID_SIG_LEN);
            bundle.extend_from_slice(HYBRID_SIG_MAGIC);
            bundle.extend_from_slice(&ed_sig.to_bytes());
            bundle.extend_from_slice(&pq_sig);
            Ok(bundle)
        }
    }

    /// Hybrid `Ed25519 + ML-DSA-65` verifying key.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct HybridVerifyingKey {
        ed25519: VerifyingKey,
        mldsa65: [u8; MLDSA65_PUBKEY_LEN],
    }

    impl HybridVerifyingKey {
        /// Parse a versioned binary key bundle (`KHPK1 || ed25519(32) || mldsa65(1952)`).
        pub fn from_bytes(bytes: &[u8]) -> Result<Self, ProtocolError> {
            if bytes.len() != HYBRID_PUBKEY_LEN || !bytes.starts_with(HYBRID_PUBKEY_MAGIC) {
                return Err(ProtocolError::Signature);
            }
            let ed_start = HYBRID_PUBKEY_MAGIC.len();
            let pq_start = ed_start + ED25519_PUBKEY_LEN;
            let mut ed_bytes = [0u8; ED25519_PUBKEY_LEN];
            ed_bytes.copy_from_slice(&bytes[ed_start..pq_start]);
            let ed25519 =
                VerifyingKey::from_bytes(&ed_bytes).map_err(|_| ProtocolError::Signature)?;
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

        /// Encode as lowercase hex.
        #[must_use]
        pub fn to_hex(&self) -> String {
            hex::encode(self.to_bytes())
        }

        /// Decode a hex-encoded `HybridVerifyingKey`.
        pub fn from_hex(hex_str: &str) -> Result<Self, ProtocolError> {
            let bytes = hex::decode(hex_str.trim()).map_err(|_| ProtocolError::Signature)?;
            Self::from_bytes(&bytes)
        }

        /// Verify a `KHSG1` hybrid signature bundle over domain-separated bytes.
        pub fn verify_domain_bytes(
            &self,
            signed_msg: &[u8],
            sig_bytes: &[u8],
        ) -> Result<(), ProtocolError> {
            if sig_bytes.len() != HYBRID_SIG_LEN || !sig_bytes.starts_with(HYBRID_SIG_MAGIC) {
                return Err(ProtocolError::Signature);
            }
            let ed_start = HYBRID_SIG_MAGIC.len();
            let pq_start = ed_start + ED25519_SIG_LEN;
            let mut ed_sig_bytes = [0u8; ED25519_SIG_LEN];
            ed_sig_bytes.copy_from_slice(&sig_bytes[ed_start..pq_start]);
            let ed_sig = Signature::from_bytes(&ed_sig_bytes);
            let pq_sig = &sig_bytes[pq_start..];
            self.ed25519
                .verify(signed_msg, &ed_sig)
                .map_err(|_| ProtocolError::Signature)?;
            UnparsedPublicKey::new(&ML_DSA_65, &self.mldsa65)
                .verify(signed_msg, pq_sig)
                .map_err(|_| ProtocolError::Signature)?;
            Ok(())
        }
    }

    /// Signing key for protocol envelopes.
    pub enum EnvelopeSigningKey {
        /// Ed25519 signing key.
        Ed25519(SigningKey),
        /// Hybrid `Ed25519 + ML-DSA-65` signing key.
        Hybrid(HybridSigningKey),
    }

    impl EnvelopeSigningKey {
        /// Corresponding verifying key.
        pub fn verifying_key(&self) -> Result<EnvelopeVerifyingKey, ProtocolError> {
            match self {
                Self::Ed25519(key) => Ok(EnvelopeVerifyingKey::Ed25519(key.verifying_key())),
                Self::Hybrid(key) => {
                    Ok(EnvelopeVerifyingKey::Hybrid(Box::new(key.verifying_key()?)))
                }
            }
        }
    }

    /// Verifying key accepted for protocol envelopes and policies.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum EnvelopeVerifyingKey {
        /// Ed25519 verifying key.
        Ed25519(VerifyingKey),
        /// Hybrid `Ed25519 + ML-DSA-65` verifying key.
        Hybrid(Box<HybridVerifyingKey>),
    }

    impl EnvelopeVerifyingKey {
        /// Encode as lowercase hex matching `SignedEnvelope::signer`.
        #[must_use]
        pub fn to_hex(&self) -> String {
            match self {
                Self::Ed25519(key) => hex::encode(key.to_bytes()),
                Self::Hybrid(key) => key.to_hex(),
            }
        }

        /// Parse a hex-encoded Ed25519 (32 bytes) or `KHPK1` hybrid verifying key.
        pub fn from_hex(hex_str: &str) -> Result<Self, ProtocolError> {
            let bytes = hex::decode(hex_str.trim()).map_err(|_| ProtocolError::Signature)?;
            if bytes.len() == ED25519_PUBKEY_LEN {
                let mut raw = [0u8; ED25519_PUBKEY_LEN];
                raw.copy_from_slice(&bytes);
                let key = VerifyingKey::from_bytes(&raw).map_err(|_| ProtocolError::Signature)?;
                return Ok(Self::Ed25519(key));
            }
            if bytes.len() == HYBRID_PUBKEY_LEN {
                return Ok(Self::Hybrid(Box::new(HybridVerifyingKey::from_bytes(
                    &bytes,
                )?)));
            }
            Err(ProtocolError::Signature)
        }
    }

    fn domain_signing_input(
        protocol_version: &str,
        domain: &str,
        canonical_payload: &[u8],
    ) -> Vec<u8> {
        let mut msg = Vec::with_capacity(
            protocol_version.len() + 1 + domain.len() + 1 + canonical_payload.len(),
        );
        msg.extend_from_slice(protocol_version.as_bytes());
        msg.push(b':');
        msg.extend_from_slice(domain.as_bytes());
        msg.push(b':');
        msg.extend_from_slice(canonical_payload);
        msg
    }

    impl<T: serde::Serialize> SignedEnvelope<T> {
        /// Sign `payload` under `domain` using canonical RFC 8785 JCS encoding.
        pub fn sign(
            domain: impl Into<String>,
            payload: T,
            key: &EnvelopeSigningKey,
            key_id: Option<String>,
        ) -> Result<Self, ProtocolError> {
            let domain = domain.into();
            let canonical = canonical_json_bytes(&payload)?;
            let payload_hash = canonical_sha256_hex(&payload)?;
            let signed_msg = domain_signing_input(PROTOCOL_VERSION, &domain, &canonical);
            let verifying = key.verifying_key()?;
            let (algorithm, signature) = match key {
                EnvelopeSigningKey::Ed25519(ed) => {
                    let sig = ed.sign(&signed_msg);
                    (SignatureAlgorithm::Ed25519, hex::encode(sig.to_bytes()))
                }
                EnvelopeSigningKey::Hybrid(hybrid) => {
                    let bundle = hybrid.sign_domain_bytes(&signed_msg)?;
                    (SignatureAlgorithm::Ed25519MlDsa65, hex::encode(bundle))
                }
            };
            Ok(Self {
                protocol_version: PROTOCOL_VERSION.to_string(),
                domain,
                algorithm,
                payload_hash,
                key_id,
                signer: verifying.to_hex(),
                signature,
                payload,
            })
        }
    }

    /// Verify a `SignedEnvelope` offline against an expected domain and verifying key.
    ///
    /// Rejects protocol version mismatches, domain mismatches, canonical hash mismatches,
    /// key mismatches, algorithm downgrades, and invalid signatures.
    pub fn verify_envelope<T: serde::Serialize>(
        envelope: &SignedEnvelope<T>,
        expected_domain: &str,
        key: &EnvelopeVerifyingKey,
    ) -> Result<(), ProtocolError> {
        if envelope.protocol_version != PROTOCOL_VERSION {
            return Err(ProtocolError::UnsupportedVersion);
        }
        if envelope.domain != expected_domain {
            return Err(ProtocolError::DomainMismatch);
        }
        let canonical = canonical_json_bytes(&envelope.payload)?;
        let expected_hash = canonical_sha256_hex(&envelope.payload)?;
        if envelope.payload_hash != expected_hash {
            return Err(ProtocolError::Signature);
        }
        if envelope.signer != key.to_hex() {
            return Err(ProtocolError::Signature);
        }
        let signed_msg =
            domain_signing_input(&envelope.protocol_version, &envelope.domain, &canonical);
        let sig_bytes =
            hex::decode(envelope.signature.trim()).map_err(|_| ProtocolError::Signature)?;
        match (envelope.algorithm, key) {
            (SignatureAlgorithm::Ed25519, EnvelopeVerifyingKey::Ed25519(ed)) => {
                if sig_bytes.len() != ED25519_SIG_LEN {
                    return Err(ProtocolError::Signature);
                }
                let mut raw = [0u8; ED25519_SIG_LEN];
                raw.copy_from_slice(&sig_bytes);
                let signature = Signature::from_bytes(&raw);
                ed.verify(&signed_msg, &signature)
                    .map_err(|_| ProtocolError::Signature)
            }
            (SignatureAlgorithm::Ed25519MlDsa65, EnvelopeVerifyingKey::Hybrid(hybrid)) => {
                hybrid.verify_domain_bytes(&signed_msg, &sig_bytes)
            }
            _ => Err(ProtocolError::Signature),
        }
    }
}

#[cfg(feature = "crypto")]
pub use crypto_impl::{
    ED25519_PUBKEY_LEN, ED25519_SIG_LEN, EnvelopeSigningKey, EnvelopeVerifyingKey,
    HYBRID_PUBKEY_LEN, HYBRID_PUBKEY_MAGIC, HYBRID_SIG_LEN, HYBRID_SIG_MAGIC, HybridSigningKey,
    HybridVerifyingKey, MLDSA65_PUBKEY_LEN, MLDSA65_SIG_LEN, verify_envelope,
};
