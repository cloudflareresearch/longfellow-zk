// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

// Proof byte layout for native Rust MOLE/secret_com:
//
//   mac_tag[0]        16 bytes, little-endian u128
//   mac_tag[1]        16 bytes, little-endian u128
//   predicate proof   runtime_proto::ZkProof<2, Gf2_128Field>, LFC2-geometry-framed
//   signature proof   runtime_proto::ZkProof<4, P256Field>, LFC2-geometry-framed
//
// The prover and verifier both derive `mac_av` from the transcript, so the
// proof does not include it.

use core_algebra::SerializableField;
use runtime_algebra::{ElementOf, RuntimeField, Subfield};
use runtime_proto::{ZkProof, ZkProofGeometry};

/// Serializes `mac_tag` and both circuits' proofs into one byte string.
#[allow(clippy::too_many_arguments)]
pub fn write_proof<
    F1: RuntimeField<2> + SerializableField,
    SF1: Subfield<E = ElementOf<F1>>,
    F2: RuntimeField<4> + SerializableField,
    SF2: Subfield<E = ElementOf<F2>>,
>(
    mac_tag: &[u128; 2],
    proof_predicate: &ZkProof<2, F1>,
    geom_predicate: &ZkProofGeometry,
    proof_signature: &ZkProof<4, F2>,
    geom_signature: &ZkProofGeometry,
    f1: &F1,
    sf1: &SF1,
    f2: &F2,
    sf2: &SF2,
) -> std::io::Result<Vec<u8>> {
    let mut buf = Vec::new();
    buf.extend_from_slice(&mac_tag[0].to_le_bytes());
    buf.extend_from_slice(&mac_tag[1].to_le_bytes());
    proof_predicate.write_to_buf(&mut buf, geom_predicate, f1, sf1)?;
    proof_signature.write_to_buf(&mut buf, geom_signature, f2, sf2)?;
    Ok(buf)
}

/// A parsed proof: `mac_tag` plus both circuits' proofs.
pub struct ParsedProof<F1: SerializableField, F2: SerializableField> {
    pub mac_tag: [u128; 2],
    pub proof_predicate: ZkProof<2, F1>,
    pub proof_signature: ZkProof<4, F2>,
}

/// Reads a proof previously written by `write_proof`. Returns any bytes left
/// over after the signature proof so the caller can reject trailing data.
#[allow(clippy::too_many_arguments)]
pub fn read_proof<'a, F1, SF1, F2, SF2>(
    bytes: &'a [u8],
    geom_predicate: &ZkProofGeometry,
    geom_signature: &ZkProofGeometry,
    f1: &F1,
    sf1: &SF1,
    f2: &F2,
    sf2: &SF2,
) -> std::io::Result<(ParsedProof<F1, F2>, &'a [u8])>
where
    F1: RuntimeField<2> + SerializableField,
    SF1: Subfield<E = ElementOf<F1>>,
    F2: RuntimeField<4> + SerializableField,
    SF2: Subfield<E = ElementOf<F2>>,
{
    if bytes.len() < 32 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "proof too short for the mac_tag header",
        ));
    }
    let mac_tag = [
        u128::from_le_bytes(bytes[0..16].try_into().unwrap()),
        u128::from_le_bytes(bytes[16..32].try_into().unwrap()),
    ];
    let mut remaining = &bytes[32..];

    let proof_predicate = ZkProof::read(&mut remaining, geom_predicate, f1, sf1)?;
    let proof_signature = ZkProof::read(&mut remaining, geom_signature, f2, sf2)?;

    Ok((
        ParsedProof {
            mac_tag,
            proof_predicate,
            proof_signature,
        },
        remaining,
    ))
}
