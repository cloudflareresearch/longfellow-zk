// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Runtime support for the statement cost benchmark.

use std::time::{Duration, Instant};

use core_algebra::{AlgebraicField, Curve, Nat};
use mdoc_zk_circuits::{
    cbor::mdoc::ParsedMdoc,
    hash::constants::{
        K_COSE1_PREFIX_LEN, K_HASH_INDEX_BITS, K_MAX_SHA_BLOCKS, K_MSO_PREIMAGE_LEN,
        K_TIMESTAMP_LEN,
    },
};
use runtime_algebra::{
    field::RuntimeField,
    fp2::Fp2Field,
    gf2_128::{Gf2_128, Gf2_128Field},
    lch14_reed_solomon::Lch14InterpolatorFactory,
    p256::{P256Element, P256Field, P256Subfield},
    reed_solomon::FftInterpolatorFactory,
    secp256r1::Secp256r1,
    subfield::BinarySubfield,
    Q256Field, RuntimeNat, SupportsFFT,
};
use runtime_ligero::param::LigeroConfig;
use runtime_proto::ZkProofGeometry;
use runtime_random::{RandomEngine, Transcript};
use runtime_zk::{common::ZkContext, PreparedZkVerifier, ZkProof, ZkProver, ZkVerifier};

use crate::concrete::builder::AssignmentBuilder;

/// MAC tag and Fiat-Shamir challenge.
pub type MacTagAndChallenge = ([u128; 2], u128);

/// Returns a 256-bit integer as little-endian bytes.
pub fn digest_bytes_le<N: Nat<4>>(nat: &N) -> [u8; 32] {
    let bytes = nat.to_bytes_le();
    let mut out = [0u8; 32];
    let len = bytes.len().min(32);
    out[..len].copy_from_slice(&bytes[..len]);
    out
}

/// Builds the hash-circuit witness in allocation order.
pub fn push_witness_hash<N: Nat<4>>(
    gf2: &Gf2_128Field,
    parsed: &ParsedMdoc<N>,
    mac_ap: Option<[u128; 2]>,
) -> Vec<Gf2_128> {
    let mut builder = AssignmentBuilder::new(gf2);

    builder.push_nat256(&parsed.issuer_sig_digest);

    let mso_sha_in = circuits_sha256msg::concrete::given(
        &parsed.cbor_mso,
        &circuits_sha256::constants::INITIAL,
        K_MAX_SHA_BLOCKS,
    )
    .expect("MSO preimage exceeds K_MAX_SHA_BLOCKS");
    let mso_sha_derived = circuits_sha256msg::concrete::derived(&mso_sha_in, K_MAX_SHA_BLOCKS);
    let preimage_arr: [u8; K_MSO_PREIMAGE_LEN] = mso_sha_in
        .padded_preimage
        .as_slice()
        .try_into()
        .expect("padded MSO preimage has the wrong length");

    for &b in &preimage_arr {
        builder.push_v8(b);
    }
    builder.push_bits_len(parsed.cbor_mso.len() as u64, K_HASH_INDEX_BITS);

    builder.push_v8(mso_sha_in.nblocks as u8);

    let preimage_base_offset = K_COSE1_PREFIX_LEN + 7;
    builder.push_bits_len(
        (preimage_base_offset + parsed.valid_from_offset_in_mso) as u64,
        K_HASH_INDEX_BITS,
    );
    builder.push_bits_len(
        (preimage_base_offset + parsed.valid_until_offset_in_mso) as u64,
        K_HASH_INDEX_BITS,
    );

    builder.push_sha256msg_derived(&mso_sha_derived);

    if let Some(ap) = mac_ap {
        builder.push_u128(ap[0]);
        builder.push_u128(ap[1]);
    }

    builder.into_inner()
}

/// Builds the signature-circuit witness in allocation order.
pub fn push_witness_sig<F, Fnf, C>(
    runtime_field: &F,
    q256: &Fnf,
    secp256r1: &C,
    issuer_pk: &(F::E, F::E),
    parsed: &ParsedMdoc<F::N>,
    mac_ap: Option<[u128; 2]>,
) -> Vec<F::E>
where
    F: mdoc_zk_circuits::MdocSigRuntimeField<E = P256Element>,
    Fnf: RuntimeField<4> + core_algebra::SupportsNatConversions<4, N = F::N>,
    C: Curve<4, F = F, N = F::N>,
    F::N: Nat<4>,
{
    let issuer_sig_given = circuits_ecdsa2::concrete::given::<4, F, Fnf, C>(
        secp256r1,
        issuer_pk,
        &parsed.issuer_sig_digest,
        &parsed.issuer_sig_r,
        &parsed.issuer_sig_s,
        runtime_field,
        q256,
    );
    let issuer_sig_derived = circuits_ecdsa2::concrete::derived(
        secp256r1,
        issuer_pk,
        &parsed.issuer_sig_digest,
        &parsed.issuer_sig_r,
        &parsed.issuer_sig_s,
        runtime_field,
        q256,
    );

    let mut builder = AssignmentBuilder::new(runtime_field);

    builder.push_nat_256_bits(&parsed.issuer_sig_digest);

    builder.push_ecdsa_given(&issuer_sig_given);
    builder.push_ecdsa_derived(&issuer_sig_derived);

    if let Some(ap) = mac_ap {
        builder.push_plucked_128(ap[0]);
        builder.push_plucked_128(ap[1]);
    }

    builder.into_inner()
}

/// Builds the hash-circuit public inputs.
#[must_use]
pub fn push_input_hash(
    gf2: &Gf2_128Field,
    now_bytes: &[u8],
    mac: Option<MacTagAndChallenge>,
) -> Vec<Gf2_128> {
    let mut builder = AssignmentBuilder::new(gf2);
    // Wire 0 is the constant one.
    builder.push_elt(&gf2.one());
    for i in 0..K_TIMESTAMP_LEN {
        builder.push_v8(*now_bytes.get(i).unwrap_or(&0));
    }
    if let Some((tag, av)) = mac {
        builder.push_u128(tag[0]);
        builder.push_u128(tag[1]);
        builder.push_u128(av);
    }
    builder.into_inner()
}

/// Builds the signature-circuit public inputs.
#[must_use]
pub fn push_input_sig(
    p256: &P256Field,
    issuer_pk: (P256Element, P256Element),
    mac: Option<MacTagAndChallenge>,
) -> Vec<P256Element> {
    let mut builder = AssignmentBuilder::new(p256);
    // Wire 0 is the constant one.
    builder.push_elt(&p256.one());
    builder.push_elt(&issuer_pk.0);
    builder.push_elt(&issuer_pk.1);
    if let Some((tag, av)) = mac {
        builder.push_plucked_128(tag[0]);
        builder.push_plucked_128(tag[1]);
        builder.push_plucked_128(av);
    }
    builder.into_inner()
}

pub fn deserialize_hash_circuit(
    bytes: &[u8],
    gf2: &Gf2_128Field,
) -> Result<core_proto::circuit::Circuit<Gf2_128Field>, String> {
    let reader = core_proto::reader::CircuitReader::new(gf2, core_proto::FieldID::Gf2_128);
    reader.from_bytes(bytes, false).map(|(c, _)| c)
}

pub fn deserialize_sig_circuit(
    bytes: &[u8],
    p256: &P256Field,
) -> Result<core_proto::circuit::Circuit<P256Field>, String> {
    let reader = core_proto::reader::CircuitReader::new(p256, core_proto::FieldID::P256);
    reader.from_bytes(bytes, false).map(|(c, _)| c)
}

/// Geometry of both proofs.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StatementProofGeometry {
    pub geom_hash: ZkProofGeometry,
    pub geom_sig: ZkProofGeometry,
}

/// Combined MAC-bound hash and signature proof.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StatementProof {
    pub tag: [u128; 2],
    pub proof_hash: ZkProof<2, Gf2_128Field>,
    pub proof_sig: ZkProof<4, P256Field>,
}

/// Serialized proof component sizes.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct StatementProofSizes {
    pub mac_tag_bytes: usize,
    pub hash_commitment_bytes: usize,
    pub hash_transcript_bytes: usize,
    pub hash_ligero_bytes: usize,
    pub sig_commitment_bytes: usize,
    pub sig_transcript_bytes: usize,
    pub sig_ligero_bytes: usize,
}

impl StatementProofSizes {
    #[must_use]
    pub fn total(&self) -> usize {
        self.mac_tag_bytes
            + self.hash_commitment_bytes
            + self.hash_transcript_bytes
            + self.hash_ligero_bytes
            + self.sig_commitment_bytes
            + self.sig_transcript_bytes
            + self.sig_ligero_bytes
    }
}

impl StatementProof {
    /// Serializes the proof and returns its component sizes.
    pub fn write(
        &self,
        geom: &StatementProofGeometry,
        gf2: &Gf2_128Field,
        sf_hash: &BinarySubfield,
        p256: &P256Field,
        sf_sig: &P256Subfield,
    ) -> Result<(Vec<u8>, StatementProofSizes), String> {
        let mut buf = Vec::new();
        for word in &self.tag {
            buf.extend_from_slice(&word.to_le_bytes());
        }
        let mac_tag_bytes = buf.len();

        let hash_start = buf.len();
        buf.extend_from_slice(&self.proof_hash.com.root.data);
        let hash_commitment_end = buf.len();
        self.proof_hash
            .sumcheck_proof
            .write_to_buf(&mut buf, &geom.geom_hash.sc_geom, gf2)
            .map_err(|e| e.to_string())?;
        let hash_transcript_end = buf.len();
        self.proof_hash
            .com_proof
            .write_to_buf(&mut buf, &geom.geom_hash.com_geom, gf2, sf_hash)
            .map_err(|e| e.to_string())?;
        let hash_end = buf.len();

        let sig_start = buf.len();
        buf.extend_from_slice(&self.proof_sig.com.root.data);
        let sig_commitment_end = buf.len();
        self.proof_sig
            .sumcheck_proof
            .write_to_buf(&mut buf, &geom.geom_sig.sc_geom, p256)
            .map_err(|e| e.to_string())?;
        let sig_transcript_end = buf.len();
        self.proof_sig
            .com_proof
            .write_to_buf(&mut buf, &geom.geom_sig.com_geom, p256, sf_sig)
            .map_err(|e| e.to_string())?;
        let sig_end = buf.len();

        let sizes = StatementProofSizes {
            mac_tag_bytes,
            hash_commitment_bytes: hash_commitment_end - hash_start,
            hash_transcript_bytes: hash_transcript_end - hash_commitment_end,
            hash_ligero_bytes: hash_end - hash_transcript_end,
            sig_commitment_bytes: sig_commitment_end - sig_start,
            sig_transcript_bytes: sig_transcript_end - sig_commitment_end,
            sig_ligero_bytes: sig_end - sig_transcript_end,
        };
        assert_eq!(
            sizes.total(),
            buf.len(),
            "proof size breakdown must sum to the serialized proof length"
        );
        Ok((buf, sizes))
    }

    pub fn read<'a>(
        bytes: &'a [u8],
        geom: &StatementProofGeometry,
        gf2: &Gf2_128Field,
        sf_hash: &BinarySubfield,
        p256: &P256Field,
        sf_sig: &P256Subfield,
    ) -> Result<(&'a [u8], Self), String> {
        if bytes.len() < 2 * 16 {
            return Err("proof too small for the MAC tag".to_string());
        }
        let mut remaining = bytes;
        let mut tag = [0u128; 2];
        for word in &mut tag {
            let chunk = &remaining[..16];
            *word = u128::from_le_bytes(chunk.try_into().unwrap());
            remaining = &remaining[16..];
        }

        let proof_hash = ZkProof::read(&mut remaining, &geom.geom_hash, gf2, sf_hash)
            .map_err(|e| format!("failed to read hash proof: {e:?}"))?;
        let proof_sig = ZkProof::read(&mut remaining, &geom.geom_sig, p256, sf_sig)
            .map_err(|e| format!("failed to read signature proof: {e:?}"))?;

        Ok((
            remaining,
            Self {
                tag,
                proof_hash,
                proof_sig,
            },
        ))
    }
}

/// Prover benchmark timings.
#[derive(Clone, Copy, Debug, Default)]
pub struct ProverTiming {
    pub protocol: Duration,
    pub serialize: Duration,
    pub sizes: StatementProofSizes,
}

/// Proves the MAC-bound circuit pair and records timings.
#[allow(clippy::too_many_arguments)]
pub fn run_statement_prover_timed<RNG: RandomEngine>(
    hash_bytes: &[u8],
    hash_config: LigeroConfig,
    sig_bytes: &[u8],
    sig_config: LigeroConfig,
    issuer_pk: (P256Element, P256Element),
    parsed: &ParsedMdoc<RuntimeNat<4>>,
    now: &str,
    transcript: &[u8],
    rng: &mut RNG,
) -> Result<(Vec<u8>, ProverTiming), String> {
    let p256 = P256Field::new();
    let gf2 = Gf2_128Field::new();
    let p256_2 = Fp2Field::new(&p256);
    let sf_hash = BinarySubfield::new(&core_algebra::proto::GF2_16_BASIS_V1);
    let sf_sig = P256Subfield::new(&p256);
    let make_interpolator_hash = Lch14InterpolatorFactory::new(&gf2, &sf_hash);
    let make_interpolator_sig =
        FftInterpolatorFactory::new(&p256, &p256_2, p256_2.omega(), p256_2.omega_order());

    let c_hash = deserialize_hash_circuit(hash_bytes, &gf2)?;
    let c_sig = deserialize_sig_circuit(sig_bytes, &p256)?;

    let mac_ap = crate::generate_mac_ap(rng)[0];

    let witness_hash = push_witness_hash(&gf2, parsed, Some(mac_ap));
    let witness_sig = push_witness_sig(
        &p256,
        &Q256Field::new(),
        &Secp256r1::new(&p256),
        &issuer_pk,
        parsed,
        Some(mac_ap),
    );
    let digest = digest_bytes_le(&parsed.issuer_sig_digest);

    let mut tp = Transcript::new(transcript);

    let ctx_hash = ZkContext {
        f: &gf2,
        make_interpolator: &make_interpolator_hash,
    };
    let ctx_sig = ZkContext {
        f: &p256,
        make_interpolator: &make_interpolator_sig,
    };

    let prover_hash = ZkProver::<2, _>::new(c_hash, hash_config);
    let prover_sig = ZkProver::<4, _>::new(c_sig, sig_config);

    // Exclude setup and witness construction.
    let protocol_start = Instant::now();

    let (commit_hash, geom_hash) = {
        let _label = util::phase_label!("hash/");
        prover_hash.commit(&witness_hash, &ctx_hash, &mut tp, rng, &sf_hash)
    };
    let (commit_sig, geom_sig) = {
        let _label = util::phase_label!("sig/");
        prover_sig.commit(&witness_sig, &ctx_sig, &mut tp, rng, &sf_sig)
    };

    // Derive the challenge after both commitments.
    let av = tp.u128();
    let tag = circuits_mac_gf128::concrete::compute_tag(&digest, av, &mac_ap);

    let hash_pub_inputs = push_input_hash(&gf2, now.as_bytes(), Some((tag, av)));
    let sig_pub_inputs = push_input_sig(&p256, issuer_pk, Some((tag, av)));

    let proof_hash = {
        let _label = util::phase_label!("hash/");
        prover_hash
            .prove(
                hash_pub_inputs,
                witness_hash,
                &commit_hash,
                &mut tp,
                &ctx_hash,
            )
            .map_err(|e| format!("hash prove failed: {e}"))?
    };
    let proof_sig = {
        let _label = util::phase_label!("sig/");
        prover_sig
            .prove(sig_pub_inputs, witness_sig, &commit_sig, &mut tp, &ctx_sig)
            .map_err(|e| format!("sig prove failed: {e}"))?
    };
    let protocol = protocol_start.elapsed();

    let geom = StatementProofGeometry {
        geom_hash,
        geom_sig,
    };
    let serialize_start = Instant::now();
    let (bytes, sizes) = StatementProof {
        tag,
        proof_hash,
        proof_sig,
    }
    .write(&geom, &gf2, &sf_hash, &p256, &sf_sig)?;
    let serialize = serialize_start.elapsed();

    Ok((
        bytes,
        ProverTiming {
            protocol,
            serialize,
            sizes,
        },
    ))
}

/// Proves the MAC-bound circuit pair.
#[allow(clippy::too_many_arguments)]
pub fn run_statement_prover<RNG: RandomEngine>(
    hash_bytes: &[u8],
    hash_config: LigeroConfig,
    sig_bytes: &[u8],
    sig_config: LigeroConfig,
    issuer_pk: (P256Element, P256Element),
    parsed: &ParsedMdoc<RuntimeNat<4>>,
    now: &str,
    transcript: &[u8],
    rng: &mut RNG,
) -> Result<Vec<u8>, String> {
    run_statement_prover_timed(
        hash_bytes,
        hash_config,
        sig_bytes,
        sig_config,
        issuer_pk,
        parsed,
        now,
        transcript,
        rng,
    )
    .map(|(bytes, _timing)| bytes)
}

/// Verifier benchmark timing.
#[derive(Clone, Copy, Debug, Default)]
pub struct VerifierTiming {
    pub prepare: Duration,
    pub protocol: Duration,
}

/// Verifies the MAC-bound circuit pair and records preparation and protocol time.
#[allow(clippy::too_many_arguments)]
pub fn run_statement_verifier_timed(
    hash_bytes: &[u8],
    hash_config: LigeroConfig,
    sig_bytes: &[u8],
    sig_config: LigeroConfig,
    issuer_pk: (P256Element, P256Element),
    now: &str,
    transcript: &[u8],
    proof_bytes: &[u8],
) -> Result<VerifierTiming, String> {
    let p256 = P256Field::new();
    let gf2 = Gf2_128Field::new();
    let p256_2 = Fp2Field::new(&p256);
    let sf_hash = BinarySubfield::new(&core_algebra::proto::GF2_16_BASIS_V1);
    let sf_sig = P256Subfield::new(&p256);
    let make_interpolator_hash = Lch14InterpolatorFactory::new(&gf2, &sf_hash);
    let make_interpolator_sig =
        FftInterpolatorFactory::new(&p256, &p256_2, p256_2.omega(), p256_2.omega_order());

    let c_hash = deserialize_hash_circuit(hash_bytes, &gf2)?;
    let c_sig = deserialize_sig_circuit(sig_bytes, &p256)?;

    let ctx_hash = ZkContext {
        f: &gf2,
        make_interpolator: &make_interpolator_hash,
    };
    let ctx_sig = ZkContext {
        f: &p256,
        make_interpolator: &make_interpolator_sig,
    };

    let verifier_hash = ZkVerifier::<2, _>::new(c_hash, hash_config);
    let verifier_sig = ZkVerifier::<4, _>::new(c_sig, sig_config);

    let prepare_start = Instant::now();
    let prepared_hash = PreparedZkVerifier::new(&verifier_hash, &ctx_hash);
    let prepared_sig = PreparedZkVerifier::new(&verifier_sig, &ctx_sig);
    let prepare = prepare_start.elapsed();

    let geom_hash = prepared_hash.geometry();
    let geom_sig = prepared_sig.geometry();
    let geom = StatementProofGeometry {
        geom_hash,
        geom_sig,
    };

    // Exclude proof parsing.
    let (remaining, proof) =
        StatementProof::read(proof_bytes, &geom, &gf2, &sf_hash, &p256, &sf_sig)?;
    if !remaining.is_empty() {
        return Err("trailing proof bytes".to_string());
    }

    let mut tp = Transcript::new(transcript);

    let protocol_start = Instant::now();

    {
        let _label = util::phase_label!("hash/");
        prepared_hash.recv_commitment(&proof.proof_hash, &mut tp);
    }
    {
        let _label = util::phase_label!("sig/");
        prepared_sig.recv_commitment(&proof.proof_sig, &mut tp);
    }

    // Replay the challenge after both commitments.
    let av = tp.u128();

    let hash_pub_inputs = push_input_hash(&gf2, now.as_bytes(), Some((proof.tag, av)));
    let sig_pub_inputs = push_input_sig(&p256, issuer_pk, Some((proof.tag, av)));

    {
        let _label = util::phase_label!("hash/");
        prepared_hash
            .verify(hash_pub_inputs, &proof.proof_hash, &mut tp)
            .map_err(|e| format!("hash verify failed: {e}"))?;
    }
    {
        let _label = util::phase_label!("sig/");
        prepared_sig
            .verify(sig_pub_inputs, &proof.proof_sig, &mut tp)
            .map_err(|e| format!("sig verify failed: {e}"))?;
    }
    let protocol = protocol_start.elapsed();

    Ok(VerifierTiming { prepare, protocol })
}

/// Verifies a MAC-bound statement proof.
#[allow(clippy::too_many_arguments)]
pub fn run_statement_verifier(
    hash_bytes: &[u8],
    hash_config: LigeroConfig,
    sig_bytes: &[u8],
    sig_config: LigeroConfig,
    issuer_pk: (P256Element, P256Element),
    now: &str,
    transcript: &[u8],
    proof_bytes: &[u8],
) -> Result<(), String> {
    run_statement_verifier_timed(
        hash_bytes,
        hash_config,
        sig_bytes,
        sig_config,
        issuer_pk,
        now,
        transcript,
        proof_bytes,
    )
    .map(|_timing| ())
}

/// Proves one hash circuit and returns its proof, optional MAC tag, and elapsed time.
#[allow(clippy::too_many_arguments)]
pub fn prove_hash_standalone<RNG: RandomEngine>(
    circuit_bytes: &[u8],
    config: LigeroConfig,
    witness: Vec<Gf2_128>,
    now: &str,
    digest: &[u8; 32],
    mac_ap: Option<[u128; 2]>,
    transcript: &[u8],
    rng: &mut RNG,
) -> Result<(ZkProof<2, Gf2_128Field>, Option<[u128; 2]>, Duration), String> {
    let gf2 = Gf2_128Field::new();
    let sf_hash = BinarySubfield::new(&core_algebra::proto::GF2_16_BASIS_V1);
    let make_interpolator = Lch14InterpolatorFactory::new(&gf2, &sf_hash);
    let ctx = ZkContext {
        f: &gf2,
        make_interpolator: &make_interpolator,
    };
    let c = deserialize_hash_circuit(circuit_bytes, &gf2)?;
    let prover = ZkProver::<2, _>::new(c, config);

    let mut tp = Transcript::new(transcript);
    let start = Instant::now();
    let (commit, _geom) = prover.commit(&witness, &ctx, &mut tp, rng, &sf_hash);
    let mac = mac_ap.map(|ap| {
        let av = tp.u128();
        (
            circuits_mac_gf128::concrete::compute_tag(digest, av, &ap),
            av,
        )
    });
    let pub_inputs = push_input_hash(&gf2, now.as_bytes(), mac);
    let proof = prover
        .prove(pub_inputs, witness, &commit, &mut tp, &ctx)
        .map_err(|e| format!("hash prove failed: {e}"))?;
    let elapsed = start.elapsed();

    Ok((proof, mac.map(|(tag, _av)| tag), elapsed))
}

/// Signature variant of [`prove_hash_standalone`].
#[allow(clippy::too_many_arguments)]
pub fn prove_sig_standalone<RNG: RandomEngine>(
    circuit_bytes: &[u8],
    config: LigeroConfig,
    witness: Vec<P256Element>,
    issuer_pk: (P256Element, P256Element),
    digest: &[u8; 32],
    mac_ap: Option<[u128; 2]>,
    transcript: &[u8],
    rng: &mut RNG,
) -> Result<(ZkProof<4, P256Field>, Option<[u128; 2]>, Duration), String> {
    let p256 = P256Field::new();
    let p256_2 = Fp2Field::new(&p256);
    let sf_sig = P256Subfield::new(&p256);
    let make_interpolator =
        FftInterpolatorFactory::new(&p256, &p256_2, p256_2.omega(), p256_2.omega_order());
    let ctx = ZkContext {
        f: &p256,
        make_interpolator: &make_interpolator,
    };
    let c = deserialize_sig_circuit(circuit_bytes, &p256)?;
    let prover = ZkProver::<4, _>::new(c, config);

    let mut tp = Transcript::new(transcript);
    let start = Instant::now();
    let (commit, _geom) = prover.commit(&witness, &ctx, &mut tp, rng, &sf_sig);
    let mac = mac_ap.map(|ap| {
        let av = tp.u128();
        (
            circuits_mac_gf128::concrete::compute_tag(digest, av, &ap),
            av,
        )
    });
    let pub_inputs = push_input_sig(&p256, issuer_pk, mac);
    let proof = prover
        .prove(pub_inputs, witness, &commit, &mut tp, &ctx)
        .map_err(|e| format!("sig prove failed: {e}"))?;
    let elapsed = start.elapsed();

    Ok((proof, mac.map(|(tag, _av)| tag), elapsed))
}

/// Verifies a standalone hash proof.
pub fn verify_hash_standalone(
    circuit_bytes: &[u8],
    config: LigeroConfig,
    proof: &ZkProof<2, Gf2_128Field>,
    now: &str,
    tag: Option<[u128; 2]>,
    transcript: &[u8],
) -> Result<(), String> {
    let gf2 = Gf2_128Field::new();
    let sf_hash = BinarySubfield::new(&core_algebra::proto::GF2_16_BASIS_V1);
    let make_interpolator = Lch14InterpolatorFactory::new(&gf2, &sf_hash);
    let ctx = ZkContext {
        f: &gf2,
        make_interpolator: &make_interpolator,
    };
    let c = deserialize_hash_circuit(circuit_bytes, &gf2)?;
    let verifier = ZkVerifier::<2, _>::new(c, config);

    let mut tv = Transcript::new(transcript);
    verifier.recv_commitment(proof, &mut tv, &ctx);
    let mac = tag.map(|t| (t, tv.u128()));
    let pub_inputs = push_input_hash(&gf2, now.as_bytes(), mac);
    verifier
        .verify(pub_inputs, proof, &mut tv, &ctx)
        .map_err(|e| format!("hash verify failed: {e:?}"))
}

/// Signature variant of [`verify_hash_standalone`].
pub fn verify_sig_standalone(
    circuit_bytes: &[u8],
    config: LigeroConfig,
    proof: &ZkProof<4, P256Field>,
    issuer_pk: (P256Element, P256Element),
    tag: Option<[u128; 2]>,
    transcript: &[u8],
) -> Result<(), String> {
    let p256 = P256Field::new();
    let p256_2 = Fp2Field::new(&p256);
    let make_interpolator =
        FftInterpolatorFactory::new(&p256, &p256_2, p256_2.omega(), p256_2.omega_order());
    let ctx = ZkContext {
        f: &p256,
        make_interpolator: &make_interpolator,
    };
    let c = deserialize_sig_circuit(circuit_bytes, &p256)?;
    let verifier = ZkVerifier::<4, _>::new(c, config);

    let mut tv = Transcript::new(transcript);
    verifier.recv_commitment(proof, &mut tv, &ctx);
    let mac = tag.map(|t| (t, tv.u128()));
    let pub_inputs = push_input_sig(&p256, issuer_pk, mac);
    verifier
        .verify(pub_inputs, proof, &mut tv, &ctx)
        .map_err(|e| format!("sig verify failed: {e:?}"))
}

/// Circuit metadata written to the benchmark JSON.
#[derive(Clone, Debug)]
pub struct CompiledCircuitInfo {
    pub name: &'static str,
    pub bytes: Vec<u8>,
    pub config: LigeroConfig,
    pub id_hex: String,
    pub n_layers: usize,
    pub gkr_terms: usize,
    pub n_witnesses: usize,
    pub ligero_constraints: usize,
    pub block: usize,
    pub dblock: usize,
    pub block_enc: usize,
    pub nrow: usize,
    pub mc_pathlen: usize,
}

/// All four compiled statement-bench circuit variants.
pub struct StatementCircuits {
    pub sig_with_mac: CompiledCircuitInfo,
    pub sig_without_mac: CompiledCircuitInfo,
    pub hash_with_mac: CompiledCircuitInfo,
    pub hash_without_mac: CompiledCircuitInfo,
}

fn hex_id(id: &[u8; 32]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(64);
    for byte in id {
        let _ = write!(&mut s, "{byte:02x}");
    }
    s
}

fn compile_sig_variant(
    p256_compile: &compile_algebra::p256::P256Field,
    name: &'static str,
    with_mac: bool,
) -> CompiledCircuitInfo {
    let (segmented, config) =
        mdoc_zk_compile::generate_statement_sig_circuit(p256_compile, with_mac)
            .expect("compile lean signature circuit");
    let (n_witnesses, ligero_constraints) = runtime_proto::witness_and_constraint_count(&segmented);

    let p256 = P256Field::new();
    let p256_2 = Fp2Field::new(&p256);
    let make_interpolator =
        FftInterpolatorFactory::new(&p256, &p256_2, p256_2.omega(), p256_2.omega_order());
    let ligero = runtime_ligero::param::LigeroParam::new(
        n_witnesses,
        ligero_constraints,
        config,
        &make_interpolator,
    );

    let bytes = core_proto::writer::CircuitWriter::new(p256_compile, core_proto::FieldID::P256)
        .to_bytes_lfc2(&segmented);

    CompiledCircuitInfo {
        name,
        bytes,
        config,
        id_hex: hex_id(&segmented.id),
        n_layers: segmented.raw.layers.len(),
        gkr_terms: segmented
            .raw
            .layers
            .iter()
            .map(core_proto::layer::Layer::num_terms)
            .sum(),
        n_witnesses,
        ligero_constraints,
        block: ligero.geom.block,
        dblock: ligero.geom.dblock,
        block_enc: ligero.geom.block_enc,
        nrow: ligero.geom.nrow,
        mc_pathlen: ligero.geom.mc_pathlen,
    }
}

fn compile_hash_variant(
    f128_compile: &compile_algebra::gf2_128::Gf2_128Field,
    name: &'static str,
    with_mac: bool,
) -> CompiledCircuitInfo {
    let (segmented, config) =
        mdoc_zk_compile::generate_statement_hash_circuit(f128_compile, with_mac)
            .expect("compile lean hash circuit");
    let (n_witnesses, ligero_constraints) = runtime_proto::witness_and_constraint_count(&segmented);

    let gf2 = Gf2_128Field::new();
    let sf_hash = BinarySubfield::new(&core_algebra::proto::GF2_16_BASIS_V1);
    let make_interpolator = Lch14InterpolatorFactory::new(&gf2, &sf_hash);
    let ligero = runtime_ligero::param::LigeroParam::new(
        n_witnesses,
        ligero_constraints,
        config,
        &make_interpolator,
    );

    let bytes = core_proto::writer::CircuitWriter::new(f128_compile, core_proto::FieldID::Gf2_128)
        .to_bytes_lfc2(&segmented);

    CompiledCircuitInfo {
        name,
        bytes,
        config,
        id_hex: hex_id(&segmented.id),
        n_layers: segmented.raw.layers.len(),
        gkr_terms: segmented
            .raw
            .layers
            .iter()
            .map(core_proto::layer::Layer::num_terms)
            .sum(),
        n_witnesses,
        ligero_constraints,
        block: ligero.geom.block,
        dblock: ligero.geom.dblock,
        block_enc: ligero.geom.block_enc,
        nrow: ligero.geom.nrow,
        mc_pathlen: ligero.geom.mc_pathlen,
    }
}

/// Compiles all four benchmark circuit variants.
#[must_use]
pub fn compile_statement_circuits() -> StatementCircuits {
    let p256_compile = compile_algebra::p256::P256Field::new();
    let f128_compile = compile_algebra::gf2_128::Gf2_128Field::new();

    StatementCircuits {
        sig_with_mac: compile_sig_variant(&p256_compile, "signature_with_mac", true),
        sig_without_mac: compile_sig_variant(&p256_compile, "signature_without_mac", false),
        hash_with_mac: compile_hash_variant(&f128_compile, "hash_with_mac", true),
        hash_without_mac: compile_hash_variant(&f128_compile, "hash_without_mac", false),
    }
}
