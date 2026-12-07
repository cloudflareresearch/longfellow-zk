// SPDX-License-Identifier: Apache-2.0

//! Constants, hash formulas and the public statement, shared by the circuit,
//! prover and verifier.

use sha2::{Digest, Sha256};

use crate::{
    mdoc::proto::hash::constants::{K_MSO_PREIMAGE_LEN, K_TIMESTAMP_DIGITS},
    mldsa::{proto::MlDsaParams, runtime::reference::shake256_witness},
};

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
/// Length of `tr = SHAKE256(pk, 64)`.
pub const TR_BYTES: usize = 64;
/// Bytes per field element of an Anchor entry.
pub const CHUNK_BYTES: usize = 16;

/// Field elements per Anchor entry `pk || tr`.
pub fn anchor_chunks<P: MlDsaParams>() -> usize {
    (P::public_key_bytes() + TR_BYTES) / CHUNK_BYTES
}
const _: () = assert!(TR_BYTES % CHUNK_BYTES == 0);

/// COSE_Sign1 `Sig_structure` prefix with protected header `{1: alg}`, up
/// to the payload length.
const COSE_PREFIX_LEN: usize = 19;
/// Offset of the MSO map in the signed message.
pub const MSO_OFFSET: usize = COSE_PREFIX_LEN + 7;

/// Bytes before `M` in the `mu` input `tr || 0x00 || 0x00 || M`.
pub const MU_PREFIX: usize = TR_BYTES + 2;
pub const SHAKE256_RATE: usize = 136;
/// Maximum length of the signed message, as in mdoc.
pub const SIGNED_MAX: usize = K_MSO_PREIMAGE_LEN;
/// SHAKE256 blocks for `mu`.
pub const MU_BLOCKS: usize = (MU_PREFIX + SIGNED_MAX + 1).div_ceil(SHAKE256_RATE);
/// Private bytes of the `mu` input after `MU_PREFIX`.
pub const MU_WITNESS_BYTES: usize = MU_BLOCKS * SHAKE256_RATE - MU_PREFIX;

/// Fixed-width `YYYY-MM-DDTHH:MM:SSZ` timestamp.
pub const TIMESTAMP_LEN: usize = 20;

/// Second byte of the COSE algorithm identifier (ML-DSA-44: -48,
/// ML-DSA-65: -49, ML-DSA-87: -50).
pub fn cose_alg_argument<P: MlDsaParams>() -> u8 {
    // -1 - n is encoded as 0x38 n.
    0x2f + ((P::K - 4) / 2) as u8
}

pub fn cose_prefix<P: MlDsaParams>() -> [u8; COSE_PREFIX_LEN] {
    let mut out = [0u8; COSE_PREFIX_LEN];
    out[..12].copy_from_slice(&[
        0x84, 0x6a, b'S', b'i', b'g', b'n', b'a', b't', b'u', b'r', b'e', b'1',
    ]);
    out[12..].copy_from_slice(&[0x44, 0xa1, 0x01, 0x38, cose_alg_argument::<P>(), 0x40, 0x59]);
    out
}

/// The COSE_Sign1 `Sig_structure` of an MSO, which the issuer signs.
pub fn signed_message<P: MlDsaParams>(mso: &[u8]) -> Result<Vec<u8>, String> {
    let outer = mso.len() + 5;
    if mso.len() < 256 || outer > usize::from(u16::MAX) {
        return Err("MSO length outside the two-byte length encoding".into());
    }
    let mut out = cose_prefix::<P>().to_vec();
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

/// `tr = SHAKE256(pk, 64)`.
pub fn public_key_hash(public_key: &[u8]) -> [u8; TR_BYTES] {
    shake256_witness(public_key, TR_BYTES).0.try_into().unwrap()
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
    /// Accepted Anchor public keys, with 1..=64 distinct entries.
    pub anchors: Vec<Vec<u8>>,
    pub context_hash: [u8; 32],
    pub rate_limit: u32,
    pub nullifier: [u8; 32],
    pub now: [u8; TIMESTAMP_LEN],
    /// Moderator challenge, written to the proof transcript.
    pub challenge: [u8; 32],
}

impl Statement {
    pub fn validate<P: MlDsaParams>(&self) -> Result<(), String> {
        if self.anchors.is_empty() || self.anchors.len() > ANCHORS {
            return Err(format!("Anchor set must hold 1 to {ANCHORS} entries"));
        }
        if self
            .anchors
            .iter()
            .any(|a| a.len() != P::public_key_bytes())
        {
            return Err("Anchor public key length does not match the parameter set".into());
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

    /// Padded Anchor entries `pk || tr`.
    pub fn anchor_entries(&self) -> Vec<Vec<u8>> {
        self.padded_anchors()
            .into_iter()
            .map(|mut pk| {
                let tr = public_key_hash(&pk);
                pk.extend(tr);
                pk
            })
            .collect()
    }

    /// All public inputs and the challenge, written to the transcript before
    /// the commitment.
    pub fn context<P: MlDsaParams>(&self) -> Vec<u8> {
        let mut out = b"MOLE-MLDSA-HIDDEN-v1".to_vec();
        out.extend([P::K as u8, P::L as u8]);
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
