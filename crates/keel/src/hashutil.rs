//! Content hashes. The normalizer version is part of every source hash.

use sha2::{Digest, Sha256};

/// Normalizer version mixed into `source_hash`.
pub const NORMALIZER_VERSION: &str = "keel-normalizer-1";

/// Lower-hex SHA-256.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    hex::encode(digest)
}

/// Hash of canonical text under this normalizer version.
pub fn source_hash(canonical_text: &str) -> String {
    sha256_hex(format!("{NORMALIZER_VERSION}\n{canonical_text}").as_bytes())
}

/// Registry token id from the source hash, span, and exact value.
pub fn number_token_id(
    source_hash: &str,
    start: usize,
    end: usize,
    canonical_value: &str,
) -> String {
    let full = sha256_hex(format!("{source_hash}|{start}|{end}|{canonical_value}").as_bytes());
    format!("n:{}", &full[..16])
}
