// SPDX-License-Identifier: Apache-2.0

//! ECDSA constants, formats and the input layout of both circuits.

use core::ops::Range;

use crate::{
    mdoc::proto::hash::constants::{K_COSE1_PREFIX, K_MSO_OFFSET},
    mole::proto::ANCHOR_INDEX_BITS,
};

/// Uncompressed SEC1 P-256 point `0x04 || x || y`.
pub const PUBLIC_KEY_BYTES: usize = 65;
/// `r || s`, big-endian.
pub const SIGNATURE_BYTES: usize = 64;

/// COSE_Sign1 `Sig_structure` prefix for ES256, up to the payload length.
pub const COSE_PREFIX: [u8; 18] = K_COSE1_PREFIX;
/// Offset of the MSO map in the signed message.
pub const MSO_OFFSET: usize = K_MSO_OFFSET;

/// The COSE_Sign1 `Sig_structure` of an MSO, which the issuer signs.
pub fn signed_message(mso: &[u8]) -> Result<Vec<u8>, String> {
    crate::mole::proto::signed_message(&COSE_PREFIX, mso)
}

/// Big-endian coordinates of an uncompressed SEC1 point.
pub fn coordinates(point: &[u8]) -> Result<([u8; 32], [u8; 32]), String> {
    if point.len() != PUBLIC_KEY_BYTES || point[0] != 0x04 {
        return Err("P-256 public key is not an uncompressed SEC1 point".into());
    }
    Ok((
        point[1..33].try_into().unwrap(),
        point[33..].try_into().unwrap(),
    ))
}

cfg_role! {
    /// All public inputs and the challenge, written to the transcript.
    pub(crate) fn context(statement: &crate::mole::proto::Statement) -> Vec<u8> {
        statement.context(b"MOLE-ECDSA-P256-v1")
    }
}

/// Private inputs of the signature circuit, after its public Anchor
/// coordinates, in allocation order.
pub mod signature {
    use super::{Range, ANCHOR_INDEX_BITS};
    /// SHA-256 of the signed message, as an integer, least significant bit
    /// first. Stored as bits of the hash circuit's witness.
    pub const DIGEST: Range<usize> = 0..256;
    /// Index of the issuer in the Anchor set.
    pub const ANCHOR_INDEX: Range<usize> = DIGEST.end..DIGEST.end + ANCHOR_INDEX_BITS;
}

/// Private inputs of the hash circuit that the signature circuit reads.
pub mod hash {
    use super::Range;
    pub const DIGEST: Range<usize> = 0..256;
}
