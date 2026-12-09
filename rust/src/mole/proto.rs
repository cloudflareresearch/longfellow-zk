// SPDX-License-Identifier: Apache-2.0

//! Constants, hash formulas and the public statement, shared by both
//! signature schemes.

use sha2::{Digest, Sha256};

use crate::mdoc::proto::hash::constants::{K_MSO_PREIMAGE_LEN, K_TIMESTAMP_DIGITS};

/// The required `docType`.
pub const DOC_TYPE: &[u8] = b"org.example.mole.cred";
/// Namespace of the `secret_com` item.
pub const NAMESPACE: &[u8] = b"org.example.mole.1";
/// Claim identifier of the commitment.
pub const SECRET_COM_ID: &[u8] = b"secret_com";

pub const COMMIT_DOMAIN_TAG: &[u8] = b"LF-COMMIT-v1";
pub const NULLIFIER_DOMAIN_TAG: &[u8] = b"LF-NULLIFIER-v1";
pub const COMMIT_PREIMAGE_LEN: usize = 1 + 12 + 32 + 32;
pub const NULLIFIER_PREIMAGE_LEN: usize = 1 + 15 + 32 + 32 + 4;
/// SHA-256 messages of 56--119 bytes require two blocks.
pub const SHA_BLOCKS: usize = 2;
/// Padded bytes of the `secret_com` item.
pub const ITEM_BYTES: usize = SHA_BLOCKS * 64;
const _: () = assert!(COMMIT_PREIMAGE_LEN > 55 && COMMIT_PREIMAGE_LEN + 9 <= 128);
const _: () = assert!(NULLIFIER_PREIMAGE_LEN > 55 && NULLIFIER_PREIMAGE_LEN + 9 <= 128);

/// Bit-width shared by `nf_idx` and `rate_limit`.
pub const RATE_BITS: usize = 5;
pub const RATE_MAX: u32 = (1 << RATE_BITS) - 1;

/// Fixed size of the public Anchor set. Smaller sets are padded.
pub const ANCHORS: usize = 64;
pub const ANCHOR_INDEX_BITS: usize = 6;
const _: () = assert!(ANCHORS == 1 << ANCHOR_INDEX_BITS);

/// Maximum length of the signed message, as in mdoc.
pub const SIGNED_MAX: usize = K_MSO_PREIMAGE_LEN;

/// Fixed-width `YYYY-MM-DDTHH:MM:SSZ` timestamp.
pub const TIMESTAMP_LEN: usize = 20;

/// The COSE_Sign1 `Sig_structure` of an MSO, which the issuer signs.
/// `prefix` runs up to the payload length.
pub fn signed_message(prefix: &[u8], mso: &[u8]) -> Result<Vec<u8>, String> {
    let outer = mso.len() + 5;
    if mso.len() < 256 || outer > usize::from(u16::MAX) {
        return Err("MSO length outside the two-byte length encoding".into());
    }
    let mut out = prefix.to_vec();
    out.extend((outer as u16).to_be_bytes());
    out.extend([0xd8, 0x18, 0x59]);
    out.extend((mso.len() as u16).to_be_bytes());
    out.extend_from_slice(mso);
    if out.len() > SIGNED_MAX {
        return Err(format!(
            "signed MSO is {} bytes, more than the circuit's {SIGNED_MAX}",
            out.len()
        ));
    }
    Ok(out)
}

fn domain(tag: &[u8], fields: &[&[u8]]) -> Vec<u8> {
    let mut out = vec![tag.len() as u8];
    out.extend_from_slice(tag);
    for f in fields {
        out.extend_from_slice(f);
    }
    out
}

pub fn commitment_preimage(secret: &[u8; 32], opening: &[u8; 32]) -> Vec<u8> {
    domain(COMMIT_DOMAIN_TAG, &[secret, opening])
}

/// `SHA256(domain("LF-COMMIT-v1", secret, opening))`.
pub fn commitment(secret: &[u8; 32], opening: &[u8; 32]) -> [u8; 32] {
    Sha256::digest(commitment_preimage(secret, opening)).into()
}

pub fn nullifier_preimage(secret: &[u8; 32], context_hash: &[u8; 32], nf_idx: u32) -> Vec<u8> {
    domain(
        NULLIFIER_DOMAIN_TAG,
        &[secret, context_hash, &nf_idx.to_be_bytes()],
    )
}

/// `SHA256(domain("LF-NULLIFIER-v1", secret, context_hash, u32_be(nf_idx)))`.
pub fn nullifier(secret: &[u8; 32], context_hash: &[u8; 32], nf_idx: u32) -> [u8; 32] {
    Sha256::digest(nullifier_preimage(secret, context_hash, nf_idx)).into()
}

/// Public inputs of a proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Statement {
    /// Accepted Anchor public keys, with 1..=64 distinct entries: ML-DSA
    /// public keys, or uncompressed SEC1 P-256 points.
    pub anchors: Vec<Vec<u8>>,
    pub context_hash: [u8; 32],
    pub rate_limit: u32,
    pub nullifier: [u8; 32],
    pub now: [u8; TIMESTAMP_LEN],
    /// Moderator challenge, written to the proof transcript.
    pub challenge: [u8; 32],
}

impl Statement {
    /// Checks the Anchor count, key lengths, rate limit and timestamp.
    #[cfg(any(test, feature = "_role"))]
    pub(crate) fn validate(&self, key_bytes: usize) -> Result<(), String> {
        if self.anchors.is_empty() || self.anchors.len() > ANCHORS {
            return Err(format!("Anchor set must hold 1 to {ANCHORS} entries"));
        }
        if self.anchors.iter().any(|a| a.len() != key_bytes) {
            return Err("Anchor public key length does not match the scheme".into());
        }
        for (i, a) in self.anchors.iter().enumerate() {
            if self.anchors[..i].contains(a) {
                return Err("duplicate Anchor".into());
            }
        }
        if self.rate_limit == 0 || self.rate_limit > RATE_MAX {
            return Err(format!("rate limit must be 1 to {RATE_MAX}"));
        }
        validate_timestamp(&self.now)
    }

    /// The Anchor set, padded to 64 entries with the last public key.
    pub fn padded_anchors(&self) -> Vec<Vec<u8>> {
        let mut out = self.anchors.clone();
        out.resize(ANCHORS, self.anchors.last().unwrap().clone());
        out
    }

    /// All public inputs and the challenge, written to the transcript before
    /// the commitment. `label` names the scheme.
    #[cfg(any(test, feature = "_role"))]
    pub(crate) fn context(&self, label: &[u8]) -> Vec<u8> {
        let mut out = label.to_vec();
        for a in self.padded_anchors() {
            out.extend(a);
        }
        out.extend(self.context_hash);
        out.extend(self.rate_limit.to_be_bytes());
        out.extend(self.nullifier);
        out.extend(self.now);
        out.extend(self.challenge);
        out
    }
}

pub fn validate_timestamp(t: &[u8; TIMESTAMP_LEN]) -> Result<(), String> {
    if K_TIMESTAMP_DIGITS.iter().any(|&p| !t[p].is_ascii_digit())
        || t[4] != b'-'
        || t[7] != b'-'
        || t[10] != b'T'
        || t[13] != b':'
        || t[16] != b':'
        || t[19] != b'Z'
    {
        return Err("timestamp is not YYYY-MM-DDTHH:MM:SSZ".into());
    }
    Ok(())
}
