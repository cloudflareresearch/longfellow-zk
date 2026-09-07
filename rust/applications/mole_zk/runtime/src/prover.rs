// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

// Builds witnesses and proves the secret_com predicate and signature circuits.
// Both witnesses commit before the shared MAC challenge is derived.

use core_algebra::proto::GF2_16_BASIS_V1;
use core_algebra::{Nat, SupportsNatConversions};
use runtime_algebra::{
    fp2::Fp2Field, gf2_128::Gf2_128Field, lch14_reed_solomon::Lch14InterpolatorFactory,
    p256::P256Field, reed_solomon::FftInterpolatorFactory, secp256r1::Secp256r1,
    subfield::BinarySubfield, Q256Field, RuntimeNat, SupportsFFT,
};
use runtime_random::{RandomEngine, SecureRandomEngine, Transcript};
use runtime_zk::{common::ZkContext, ZkProver};
use mole_zk_circuits::predicate::concrete::{self as predicate_concrete, ItemFieldOffsets};
use mole_zk_circuits::signature::concrete as signature_concrete;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{
    error::ProverError,
    zk_spec::{validate_artifact, ZkSpec},
};

/// Fixed-width `YYYY-MM-DDTHH:MM:SSZ` timestamp.
pub const K_TIMESTAMP_LEN: usize = mole_zk_circuits::predicate::K_TIMESTAMP_LEN;

/// This type zeroizes on drop because it contains Client secrets.
#[derive(Clone, Debug, Zeroize, ZeroizeOnDrop)]
pub struct ProveRequest {
    pub secret: [u8; 32],
    pub opening_randomness: [u8; 32],
    /// Private nullifier index; must satisfy `nf_idx < rate_limit`.
    pub nf_idx: u32,
    // The hash of the redemption context from which the nullifier is derived.
    pub redemption_context_hash: [u8; 32],
    /// Digest of the Moderator challenge, written to the proof transcript.
    pub challenge_digest: [u8; 32],
    /// Public rate limit; must satisfy `1 <= rate_limit <= 31`.
    pub rate_limit: u32,
    /// The time the MSO's validity window is checked against.
    pub verification_time: [u8; K_TIMESTAMP_LEN],
    /// CBOR bytes of the MSO map. The prover adds the tag-24 byte-string wrapper
    /// and COSE `Sig_structure` before hashing it for signature verification.
    pub mso_bytes: Vec<u8>,
    /// Byte offset of the `docType` key, relative to `mso_bytes`.
    pub doc_type_offset: usize,
    /// Byte offset of the `validFrom` key, relative to `mso_bytes`.
    pub valid_from_offset: usize,
    /// Byte offset of the `validUntil` key, relative to `mso_bytes`.
    pub valid_until_offset: usize,
    /// Byte offset of the secret_com item's digest entry, relative to
    /// `mso_bytes`.
    pub digest_offset: usize,
    /// Raw bytes of the secret_com `IssuerSignedItem`.
    pub secret_com_item_bytes: Vec<u8>,
    /// Byte offsets/permutation for `secret_com_item_bytes`'s 4-entry CBOR map.
    pub secret_com_item_offsets: ItemFieldOffsets,
    /// Accepted Anchor-set X coordinates, with 1..=64 entries. The X and Y lists
    /// must have the same length. The verifier must use the same order.
    pub anchor_set_x: Vec<[u8; 32]>,
    pub anchor_set_y: Vec<[u8; 32]>,
    /// The actual credential issuer public key. Must be a member of the Anchor set
    /// above; only that membership is revealed, never which entry.
    pub issuer_pk_x: [u8; 32],
    pub issuer_pk_y: [u8; 32],
    pub sig_r: [u8; 32],
    pub sig_s: [u8; 32],
}

/// Prevents deriving the MAC challenge before both circuits commit.
#[derive(Default)]
struct CommitTracker {
    predicate_committed: bool,
    signature_committed: bool,
}

impl CommitTracker {
    fn record_predicate_commit(&mut self) {
        self.predicate_committed = true;
    }

    fn record_signature_commit(&mut self) {
        self.signature_committed = true;
    }

    fn draw_mac_challenge(&self, tp: &mut Transcript) -> u128 {
        assert!(
            self.predicate_committed && self.signature_committed,
            "mac_av challenge must not be derived before both circuits commit"
        );
        tp.u128()
    }
}

/// Holds compiled circuits and private proving randomness.
pub struct Prover {
    prover_predicate: ZkProver<2, Gf2_128Field>,
    prover_signature: ZkProver<4, P256Field>,
    rng: SecureRandomEngine,
}

impl Prover {
    /// Validates `artifact_bytes` against `spec` and builds a `Prover` from it.
    pub fn from_artifact(artifact_bytes: &[u8], spec: &ZkSpec) -> Result<Self, ProverError> {
        let circuits = validate_artifact(artifact_bytes, spec)?;
        Ok(Self {
            prover_predicate: ZkProver::new(circuits.predicate, spec.predicate_ligero_config()),
            prover_signature: ZkProver::new(circuits.signature, spec.signature_ligero_config()),
            rng: SecureRandomEngine::new(),
        })
    }

    /// Proves one secret_com presentation. `transcript_seed` initializes the
    /// shared transcript; the prover and verifier must use the same value.
    /// `challenge_digest` binds the proof to a particular Moderator challenge. Returns the
    /// proof and its public nullifier.
    pub fn prove(
        &mut self,
        request: &ProveRequest,
        transcript_seed: &[u8],
    ) -> Result<(Vec<u8>, [u8; 32]), ProverError> {
        predicate_concrete::validate_rate_limit(request.rate_limit)
            .map_err(|_| ProverError::InvalidRateLimit(request.rate_limit))?;
        predicate_concrete::validate_nf_idx(request.nf_idx)
            .map_err(|_| ProverError::NfIdxOutOfRange(request.nf_idx))?;
        if request.nf_idx >= request.rate_limit {
            return Err(ProverError::NfIdxNotBelowRateLimit {
                nf_idx: request.nf_idx,
                rate_limit: request.rate_limit,
            });
        }
        predicate_concrete::validate_secret_com_item_bytes_len(&request.secret_com_item_bytes)
            .map_err(ProverError::ItemTooLarge)?;
        predicate_concrete::validate_mso_bytes_len(&request.mso_bytes)
            .map_err(ProverError::MsoTooLarge)?;
        predicate_concrete::validate_mso_offsets(
            &request.mso_bytes,
            request.doc_type_offset,
            request.valid_from_offset,
            request.valid_until_offset,
            request.digest_offset,
        )
        .map_err(ProverError::OffsetOutOfRange)?;
        predicate_concrete::validate_timestamp_format(&request.verification_time)
            .map_err(ProverError::TimestampInvalid)?;

        let gf2 = Gf2_128Field::new();
        let p256 = P256Field::new();
        let q256 = Q256Field::new();
        let curve = Secp256r1::new(&p256);
        let p256_2 = Fp2Field::new(&p256);
        let make_interpolator_sig =
            FftInterpolatorFactory::new(&p256, &p256_2, p256_2.omega(), p256_2.omega_order());
        let sf_hash = BinarySubfield::new(&GF2_16_BASIS_V1);
        let make_interpolator_hash = Lch14InterpolatorFactory::new(&gf2, &sf_hash);
        let sf_sig = runtime_algebra::p256::P256Subfield::new(&p256);

        let anchor_set = signature_concrete::validate_and_pad_anchor_set::<4, _, _>(
            &request.anchor_set_x,
            &request.anchor_set_y,
            &p256,
            &curve,
        )
        .map_err(ProverError::AnchorSetInvalid)?;
        let issuer_pk = (request.issuer_pk_x, request.issuer_pk_y);
        signature_concrete::validate_issuer_key::<4, _, _>(&issuer_pk, &p256, &curve)
            .map_err(ProverError::IssuerKeyInvalid)?;
        if !anchor_set.contains(&issuer_pk) {
            return Err(ProverError::IssuerNotInAnchorSet);
        }

        let digest = predicate_concrete::mso_digest(&request.mso_bytes);
        let issuer_pk_elt = (
            p256.reduce_nat(&RuntimeNat::<4>::from_bytes_be(&issuer_pk.0)),
            p256.reduce_nat(&RuntimeNat::<4>::from_bytes_be(&issuer_pk.1)),
        );
        let e_nat = RuntimeNat::<4>::from_bytes_be(&digest);
        let r_nat = RuntimeNat::<4>::from_bytes_be(&request.sig_r);
        let s_nat = RuntimeNat::<4>::from_bytes_be(&request.sig_s);
        if !signature_concrete::verify_ecdsa::<4, _, _, _>(
            &curve,
            &p256,
            &q256,
            &issuer_pk_elt,
            &e_nat,
            &r_nat,
            &s_nat,
        ) {
            return Err(ProverError::SignatureInvalid);
        }

        let mac_ap = [self.rng.u128(), self.rng.u128()];

        // mac_av=0 is a placeholder until the commitments have been added to the
        // Fiat-Shamir transcript.
        let predicate_witness = predicate_concrete::ConcreteWitness {
            mso_bytes: request.mso_bytes.clone(),
            doc_type_offset: request.doc_type_offset,
            valid_from_offset: request.valid_from_offset,
            valid_until_offset: request.valid_until_offset,
            digest_offset: request.digest_offset,
            secret_com_item_bytes: request.secret_com_item_bytes.clone(),
            secret_com_item_offsets: request.secret_com_item_offsets.clone(),
            secret: request.secret,
            opening_randomness: request.opening_randomness,
            nf_idx: request.nf_idx,
            redemption_context_hash: request.redemption_context_hash,
            rate_limit: request.rate_limit,
            verification_time: request.verification_time,
            mac_av: 0,
            mac_ap,
        };
        let signature_witness = signature_concrete::ConcreteWitness {
            issuer_pk,
            digest,
            sig_r: request.sig_r,
            sig_s: request.sig_s,
            mac_av: 0,
            mac_ap,
        };

        let mut predicate_witness_vec = Vec::new();
        predicate_concrete::push_private_witness(
            &predicate_witness,
            &gf2,
            &mut predicate_witness_vec,
        );
        predicate_concrete::push_sha_derived_and_mac_ap(
            &predicate_witness,
            &gf2,
            &mut predicate_witness_vec,
        );

        let issuer_sig_given =
            signature_concrete::given::<4, _, _, _>(&signature_witness, &p256, &q256, &curve);
        let issuer_sig_derived =
            signature_concrete::derived::<4, _, _, _>(&signature_witness, &p256, &q256, &curve);
        let mut signature_witness_vec = Vec::new();
        signature_concrete::push_private_witness(
            &signature_witness,
            &issuer_sig_given,
            &p256,
            &mut signature_witness_vec,
        );
        signature_concrete::push_derived(&issuer_sig_derived, &mut signature_witness_vec);

        let mut tp = Transcript::new(transcript_seed);
        // Bind the challenge digest into Fiat-Shamir before either commitment.
        tp.write_bytes(&request.challenge_digest);
        let mut tracker = CommitTracker::default();

        let (commit_predicate, geom_predicate) = self.prover_predicate.commit(
            &predicate_witness_vec,
            &ZkContext { f: &gf2, make_interpolator: &make_interpolator_hash },
            &mut tp,
            &mut self.rng,
            &sf_hash,
        );
        tracker.record_predicate_commit();

        let (commit_signature, geom_signature) = self.prover_signature.commit(
            &signature_witness_vec,
            &ZkContext { f: &p256, make_interpolator: &make_interpolator_sig },
            &mut tp,
            &mut self.rng,
            &sf_sig,
        );
        tracker.record_signature_commit();

        // Derive the shared MAC challenge after both commitments.
        let mac_av = tracker.draw_mac_challenge(&mut tp);

        let nullifier = predicate_witness.nullifier();
        let mac_tag =
            circuits_mac_gf128::concrete::compute_tag(&reverse(&digest), mac_av, &mac_ap);

        let mut predicate_public_inputs = Vec::new();
        predicate_concrete::push_public_inputs(
            &request.redemption_context_hash,
            request.rate_limit,
            &nullifier,
            &request.verification_time,
            mac_tag,
            mac_av,
            &gf2,
            &mut predicate_public_inputs,
        );

        let mut signature_public_inputs = Vec::new();
        signature_concrete::push_public_inputs(
            &anchor_set,
            mac_tag,
            mac_av,
            &p256,
            &mut signature_public_inputs,
        );

        let proof_predicate = self
            .prover_predicate
            .prove(
                predicate_public_inputs,
                predicate_witness_vec,
                &commit_predicate,
                &mut tp,
                &ZkContext { f: &gf2, make_interpolator: &make_interpolator_hash },
            )
            .map_err(ProverError::Proving)?;

        let proof_signature = self
            .prover_signature
            .prove(
                signature_public_inputs,
                signature_witness_vec,
                &commit_signature,
                &mut tp,
                &ZkContext { f: &p256, make_interpolator: &make_interpolator_sig },
            )
            .map_err(ProverError::Proving)?;

        let proof = crate::proof::write_proof(
            &mac_tag,
            &proof_predicate,
            &geom_predicate,
            &proof_signature,
            &geom_signature,
            &gf2,
            &sf_hash,
            &p256,
            &sf_sig,
        )
        .map_err(|e| ProverError::Proving(e.to_string()))?;

        Ok((proof, nullifier))
    }
}

fn reverse(be: &[u8; 32]) -> [u8; 32] {
    let mut le = *be;
    le.reverse();
    le
}
