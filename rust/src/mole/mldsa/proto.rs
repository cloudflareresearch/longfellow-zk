// SPDX-License-Identifier: Apache-2.0

//! ML-DSA constants and formats.

use crate::{mldsa::proto::MlDsaParams, mole::proto::SIGNED_MAX};

/// Length of `tr = SHAKE256(pk, 64)`.
pub const TR_BYTES: usize = 64;
/// Bytes per field element of an Anchor entry.
pub const CHUNK_BYTES: usize = 16;
const _: () = assert!(TR_BYTES % CHUNK_BYTES == 0);

/// Field elements per Anchor entry `pk || tr`.
pub fn anchor_chunks<P: MlDsaParams>() -> usize {
    (P::public_key_bytes() + TR_BYTES) / CHUNK_BYTES
}

/// COSE_Sign1 `Sig_structure` prefix with protected header `{1: alg}`, up
/// to the payload length.
pub const COSE_PREFIX_LEN: usize = 19;
/// Offset of the MSO map in the signed message.
pub const MSO_OFFSET: usize = COSE_PREFIX_LEN + 7;

/// Bytes before `M` in the `mu` input `tr || 0x00 || 0x00 || M`.
pub const MU_PREFIX: usize = TR_BYTES + 2;
pub const SHAKE256_RATE: usize = 136;
/// SHAKE256 blocks for `mu`.
pub const MU_BLOCKS: usize = (MU_PREFIX + SIGNED_MAX + 1).div_ceil(SHAKE256_RATE);
/// Private bytes of the `mu` input after `MU_PREFIX`.
pub const MU_WITNESS_BYTES: usize = MU_BLOCKS * SHAKE256_RATE - MU_PREFIX;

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
    crate::mole::proto::signed_message(&cose_prefix::<P>(), mso)
}

cfg_role! {
    use crate::mole::proto::Statement;

    /// `tr = SHAKE256(pk, 64)`.
    pub fn public_key_hash(public_key: &[u8]) -> [u8; TR_BYTES] {
        crate::mldsa::runtime::reference::shake256_witness(public_key, TR_BYTES)
            .0
            .try_into()
            .unwrap()
    }

    /// Padded Anchor entries `pk || tr`.
    pub fn anchor_entries(statement: &Statement) -> Vec<Vec<u8>> {
        statement
            .padded_anchors()
            .into_iter()
            .map(|mut pk| {
                let tr = public_key_hash(&pk);
                pk.extend(tr);
                pk
            })
            .collect()
    }

    pub(crate) fn validate<P: MlDsaParams>(statement: &Statement) -> Result<(), String> {
        statement.validate(P::public_key_bytes())
    }

    /// All public inputs and the challenge, written to the transcript.
    pub(crate) fn context<P: MlDsaParams>(statement: &Statement) -> Vec<u8> {
        let mut label = b"MOLE-MLDSA-HIDDEN-v1".to_vec();
        label.extend([P::K as u8, P::L as u8]);
        statement.context(&label)
    }
}
