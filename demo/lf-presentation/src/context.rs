// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

//! Hashes the redemption context and challenge text, and converts credential
//! issuer keys to coordinates
//! for `ProveRequest` and `VerifyRequest`.

use crate::Result;
use p256::ecdsa::VerifyingKey;

/// Canonicalizes the URL-form `raw_redemption_context` and hashes it via
/// `lf_credential`'s legacy domain-separation framing. The proof uses only the hash.
pub fn canonicalize_and_hash_redemption_context(
    raw_redemption_context: &str,
) -> Result<(String, [u8; 32])> {
    let canonical = lf_credential::origin::canonicalize(raw_redemption_context)?;
    let hash = lf_credential::hashes::redemption_context_hash(&canonical);
    Ok((canonical, hash))
}

/// `--challenge` text is SHA-256 hashed and included in the proof transcript.
pub fn hash_challenge_text(text: &str) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(text.as_bytes()).into()
}

/// Splits a credential issuer P-256 key into big-endian (X, Y) affine coordinates (from its
/// uncompressed SEC1 encoding `0x04 || X || Y`).
pub fn credential_issuer_pubkey_xy(key: &VerifyingKey) -> ([u8; 32], [u8; 32]) {
    let point = key.to_sec1_point(false);
    let xy = &point.as_bytes()[1..];
    debug_assert_eq!(xy.len(), 64);
    let mut x = [0u8; 32];
    let mut y = [0u8; 32];
    x.copy_from_slice(&xy[..32]);
    y.copy_from_slice(&xy[32..]);
    (x, y)
}

/// Formats `t` as `YYYY-MM-DDTHH:MM:SSZ`, the timestamp format used by
/// `verification_time`, `validFrom`, and `validUntil`.
pub fn verification_time_bytes(
    t: lf_credential::time::UnixSeconds,
) -> [u8; mole_zk_runtime::K_TIMESTAMP_LEN] {
    let s = lf_credential::time::format_rfc3339_utc(t);
    let bytes = s.as_bytes();
    debug_assert_eq!(bytes.len(), mole_zk_runtime::K_TIMESTAMP_LEN);
    let mut out = [0u8; mole_zk_runtime::K_TIMESTAMP_LEN];
    out.copy_from_slice(bytes);
    out
}

/// Sorts the accepted Anchor set into a fixed order and splits it into the
/// parallel (X, Y) vectors `ProveRequest`/`VerifyRequest` want. Does not
/// itself validate count or reject malformed points.
#[must_use]
pub fn anchor_set_xy(anchor_set: &[VerifyingKey]) -> (Vec<[u8; 32]>, Vec<[u8; 32]>) {
    let canonical = crate::anchor_set::canonicalize(anchor_set.to_vec());
    let mut issuer_pk_x = Vec::with_capacity(canonical.len());
    let mut issuer_pk_y = Vec::with_capacity(canonical.len());
    for key in &canonical {
        let (x, y) = credential_issuer_pubkey_xy(key);
        issuer_pk_x.push(x);
        issuer_pk_y.push(y);
    }
    (issuer_pk_x, issuer_pk_y)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fresh_key() -> VerifyingKey {
        let signing_key = lf_credential::keys::generate_issuer_key().expect("generate test key");
        VerifyingKey::from(&signing_key)
    }

    #[test]
    fn empty_anchor_set_produces_empty_vectors() {
        let (x, y) = anchor_set_xy(&[]);
        assert!(x.is_empty());
        assert!(y.is_empty());
    }

    #[test]
    fn single_entry_anchor_set_round_trips() {
        let key = fresh_key();
        let (x, y) = anchor_set_xy(&[key]);
        assert_eq!((x.len(), y.len()), (1, 1));
        assert_eq!((x[0], y[0]), credential_issuer_pubkey_xy(&key));
    }

    #[test]
    fn equivalent_anchor_sets_in_different_order_produce_identical_vectors() {
        let a = fresh_key();
        let b = fresh_key();
        let c = fresh_key();

        let (x1, y1) = anchor_set_xy(&[a, b, c]);
        let (x2, y2) = anchor_set_xy(&[c, a, b]);

        assert_eq!(x1, x2);
        assert_eq!(y1, y2);
    }
}
