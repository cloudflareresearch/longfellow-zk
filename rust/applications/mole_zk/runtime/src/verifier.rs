// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

// Reconstructs the predicate and signature circuits' public inputs, then
// verifies both proof parts.

use core_algebra::proto::GF2_16_BASIS_V1;
use runtime_algebra::{
    fp2::Fp2Field, gf2_128::Gf2_128Field, lch14_reed_solomon::Lch14InterpolatorFactory,
    p256::P256Field, reed_solomon::FftInterpolatorFactory, secp256r1::Secp256r1,
    subfield::BinarySubfield, SupportsFFT,
};
use runtime_random::{RandomEngine, Transcript};
use runtime_zk::{common::ZkContext, PreparedZkVerifier, ZkVerifier};
use mole_zk_circuits::predicate::concrete as predicate_concrete;
use mole_zk_circuits::signature::concrete as signature_concrete;

use crate::{
    error::VerifierError,
    prover::K_TIMESTAMP_LEN,
    zk_spec::{validate_artifact, ZkSpec},
};

#[derive(Clone, Debug)]
pub struct VerifyRequest {
    // The hash of the redemption context the nullifier is bound to.
    pub redemption_context_hash: [u8; 32],
    // The digest of the Moderator challenge, written to the proof transcript.
    pub challenge_digest: [u8; 32],
    /// Public rate limit; must satisfy `1 <= rate_limit <= 31`.
    pub rate_limit: u32,
    /// The time the MSO's validity window is checked against. It must equal
    /// the prover's own `verification_time` for an honest proof to verify.
    pub verification_time: [u8; K_TIMESTAMP_LEN],
    /// The nullifier the proof has derived.
    pub nullifier: [u8; 32],
    /// Accepted Anchor-set X coordinates, with 1..=64 entries. The X and Y lists
    /// must have the same length. Their order is arbitrary, but the prover
    /// must use the same order.
    pub anchor_set_x: Vec<[u8; 32]>,
    pub anchor_set_y: Vec<[u8; 32]>,
}

/// Immutable, reusable verifier context built from validated circuits.
pub struct VerifierContext {
    verifier_predicate: ZkVerifier<2, Gf2_128Field>,
    verifier_signature: ZkVerifier<4, P256Field>,
}

impl VerifierContext {
    /// Validates `artifact_bytes` against `spec` and builds a
    /// `VerifierContext` from it.
    pub fn from_artifact(artifact_bytes: &[u8], spec: &ZkSpec) -> Result<Self, VerifierError> {
        let circuits = validate_artifact(artifact_bytes, spec)?;
        Ok(Self {
            verifier_predicate: ZkVerifier::new(circuits.predicate, spec.predicate_ligero_config()),
            verifier_signature: ZkVerifier::new(circuits.signature, spec.signature_ligero_config()),
        })
    }

    /// Verifies `proof_bytes` against `request`, using `transcript_seed` as
    /// the same session/context binding the prover used.
    pub fn verify(
        &self,
        request: &VerifyRequest,
        transcript_seed: &[u8],
        proof_bytes: &[u8],
    ) -> Result<(), VerifierError> {
        predicate_concrete::validate_rate_limit(request.rate_limit)
            .map_err(|_| VerifierError::InvalidRateLimit(request.rate_limit))?;
        predicate_concrete::validate_timestamp_format(&request.verification_time)
            .map_err(VerifierError::TimestampInvalid)?;

        let gf2 = Gf2_128Field::new();
        let p256 = P256Field::new();
        let curve = Secp256r1::new(&p256);
        let anchor_set = signature_concrete::validate_and_pad_anchor_set::<4, _, _>(
            &request.anchor_set_x,
            &request.anchor_set_y,
            &p256,
            &curve,
        )
        .map_err(VerifierError::AnchorSetInvalid)?;

        let p256_2 = Fp2Field::new(&p256);
        let make_interpolator_sig =
            FftInterpolatorFactory::new(&p256, &p256_2, p256_2.omega(), p256_2.omega_order());
        let sf_hash = BinarySubfield::new(&GF2_16_BASIS_V1);
        let make_interpolator_hash = Lch14InterpolatorFactory::new(&gf2, &sf_hash);
        let sf_sig = runtime_algebra::p256::P256Subfield::new(&p256);

        let ctx_predicate = ZkContext { f: &gf2, make_interpolator: &make_interpolator_hash };
        let ctx_signature = ZkContext { f: &p256, make_interpolator: &make_interpolator_sig };

        let prepared_predicate = PreparedZkVerifier::new(&self.verifier_predicate, &ctx_predicate);
        let geom_predicate = prepared_predicate.geometry();

        let prepared_signature = PreparedZkVerifier::new(&self.verifier_signature, &ctx_signature);
        let geom_signature = prepared_signature.geometry();

        let (parsed, remaining) = crate::proof::read_proof(
            proof_bytes,
            &geom_predicate,
            &geom_signature,
            &gf2,
            &sf_hash,
            &p256,
            &sf_sig,
        )
        .map_err(|_| VerifierError::ProofTooShort)?;
        if !remaining.is_empty() {
            return Err(VerifierError::TrailingProofBytes {
                extra: remaining.len(),
            });
        }

        let mut tp = Transcript::new(transcript_seed);
        // Bind the challenge digest into Fiat-Shamir before either commitment.
        tp.write_bytes(&request.challenge_digest);
        prepared_predicate.recv_commitment(&parsed.proof_predicate, &mut tp);
        prepared_signature.recv_commitment(&parsed.proof_signature, &mut tp);

        // mac_av is drawn after both commitments, mirroring the prover.
        let av_buf = tp.bytes(16);
        let mac_av: u128 = u128::from_le_bytes(av_buf.try_into().unwrap());

        let mut predicate_public_inputs = Vec::new();
        predicate_concrete::push_public_inputs(
            &request.redemption_context_hash,
            request.rate_limit,
            &request.nullifier,
            &request.verification_time,
            parsed.mac_tag,
            mac_av,
            &gf2,
            &mut predicate_public_inputs,
        );

        let mut signature_public_inputs = Vec::new();
        signature_concrete::push_public_inputs(
            &anchor_set,
            parsed.mac_tag,
            mac_av,
            &p256,
            &mut signature_public_inputs,
        );

        prepared_predicate
            .verify(predicate_public_inputs, &parsed.proof_predicate, &mut tp)
            .map_err(|e| VerifierError::Verification(e.to_string()))?;
        prepared_signature
            .verify(signature_public_inputs, &parsed.proof_signature, &mut tp)
            .map_err(|e| VerifierError::Verification(e.to_string()))?;

        Ok(())
    }
}
