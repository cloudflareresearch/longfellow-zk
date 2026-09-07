// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

// End-to-end secret_com proof tests.

use std::sync::OnceLock;

use core_algebra::{AlgebraicField, Curve, Nat, SupportsNatConversions};
use runtime_algebra::{p256::P256Field, secp256r1::Secp256r1, Q256Field, RuntimeNat};
use sha2::{Digest, Sha256};
use mole_zk_circuits::predicate::concrete as predicate_concrete;
use mole_zk_runtime::{
    compile_and_package_artifact, parse_mdoc_credential, prover::ProveRequest,
    verifier::VerifyRequest, ProverError, Prover, VerifierContext, ZkSpec,
};

fn artifact() -> &'static (Vec<u8>, ZkSpec) {
    static ARTIFACT: OnceLock<(Vec<u8>, ZkSpec)> = OnceLock::new();
    ARTIFACT.get_or_init(compile_and_package_artifact)
}

fn nat_to_be32(n: &RuntimeNat<4>) -> [u8; 32] {
    let mut le = n.to_bytes_le();
    le.resize(32, 0);
    le.reverse();
    le.try_into().unwrap()
}

/// Produces a P-256 ECDSA test signature.
fn sign(d: u64, k: u64, digest: &[u8; 32]) -> ([u8; 32], [u8; 32], ([u8; 32], [u8; 32])) {
    let p256 = P256Field::new();
    let q256 = Q256Field::new();
    let curve = Secp256r1::new(&p256);

    let d_nat = RuntimeNat::<4>::from_u64(d);
    let k_nat = RuntimeNat::<4>::from_u64(k);
    let e_nat = RuntimeNat::<4>::from_bytes_be(digest);

    let g = core_algebra::ec::projective(&curve, &p256, curve.g());
    let q_proj = core_algebra::ec::scalar_mul(&curve, &p256, 256, &d_nat, &g);
    let pk = core_algebra::ec::affine(&p256, &q_proj);

    let r_proj = core_algebra::ec::scalar_mul(&curve, &p256, 256, &k_nat, &g);
    let r_affine = core_algebra::ec::affine(&p256, &r_proj);
    let rx_nat = p256.to_nat(&r_affine.0);
    let r_scalar = q256.reduce_nat(&rx_nat);
    let r = q256.to_nat(&r_scalar);

    let e_scalar = q256.reduce_nat(&e_nat);
    let d_scalar = q256.reduce_nat(&d_nat);
    let k_scalar = q256.reduce_nat(&k_nat);
    let rd = q256.mulf(&r_scalar, &d_scalar);
    let e_rd = q256.addf(&e_scalar, &rd);
    let k_inv = q256.invert(&k_scalar);
    let s_scalar = q256.mulf(&k_inv, &e_rd);
    let s = q256.to_nat(&s_scalar);

    (
        nat_to_be32(&r),
        nat_to_be32(&s),
        (nat_to_be32(&p256.to_nat(&pk.0)), nat_to_be32(&p256.to_nat(&pk.1))),
    )
}

/// Returns the big-endian public key for `d`.
fn pubkey_bytes(d: u64) -> ([u8; 32], [u8; 32]) {
    let p256 = P256Field::new();
    let curve = Secp256r1::new(&p256);
    let d_nat = RuntimeNat::<4>::from_u64(d);
    let g = core_algebra::ec::projective(&curve, &p256, curve.g());
    let q_proj = core_algebra::ec::scalar_mul(&curve, &p256, 256, &d_nat, &g);
    let pk = core_algebra::ec::affine(&p256, &q_proj);
    (
        nat_to_be32(&p256.to_nat(&pk.0)),
        nat_to_be32(&p256.to_nat(&pk.1)),
    )
}

fn cbor_uint_arg(major: u8, n: u64) -> Vec<u8> {
    let mut out = if n < 24 {
        vec![n as u8]
    } else if n <= u64::from(u8::MAX) {
        vec![0x18, n as u8]
    } else {
        let mut v = vec![0x1a];
        v.extend_from_slice(&(n as u32).to_be_bytes());
        v
    };
    out[0] |= major << 5;
    out
}
fn cbor_uint(n: u64) -> Vec<u8> {
    cbor_uint_arg(0, n)
}
fn cbor_bytes(b: &[u8]) -> Vec<u8> {
    let mut v = cbor_uint_arg(2, b.len() as u64);
    v.extend_from_slice(b);
    v
}
fn cbor_text(s: &str) -> Vec<u8> {
    let mut v = cbor_uint_arg(3, s.len() as u64);
    v.extend_from_slice(s.as_bytes());
    v
}
fn cbor_array(items: &[Vec<u8>]) -> Vec<u8> {
    let mut v = cbor_uint_arg(4, items.len() as u64);
    for item in items {
        v.extend_from_slice(item);
    }
    v
}
fn cbor_map(pairs: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    let mut v = cbor_uint_arg(5, pairs.len() as u64);
    for (k, val) in pairs {
        v.extend_from_slice(k);
        v.extend_from_slice(val);
    }
    v
}
fn cbor_tag(tag: u64, inner: &[u8]) -> Vec<u8> {
    let mut v = cbor_uint_arg(6, tag);
    v.extend_from_slice(inner);
    v
}
fn cbor_tdate(s: &str) -> Vec<u8> {
    assert_eq!(s.len(), 20);
    cbor_tag(0, &cbor_text(s))
}

const NAMESPACE: &str = "com.example.mole";
const DOC_TYPE: &str = "org.example.mole.cred";
const VALID_FROM: &str = "2020-01-01T00:00:00Z";
const VALID_UNTIL: &str = "2030-01-01T00:00:00Z";
const NOW: [u8; 20] = *b"2025-06-15T00:00:00Z";
const BEFORE_VALID_FROM: [u8; 20] = *b"2019-12-31T23:59:59Z";
const AFTER_VALID_UNTIL: [u8; 20] = *b"2030-01-01T00:00:01Z";

/// Builds a credential whose MSO digest table contains the secret_com item hash.
fn credential_with_commitment(commitment: &[u8; 32]) -> Vec<u8> {
    let item_map = cbor_map(&[
        (cbor_text("digestID"), cbor_uint(0)),
        (cbor_text("random"), cbor_bytes(&[0x01; 16])),
        (cbor_text("elementIdentifier"), cbor_text("secret_com")),
        (cbor_text("elementValue"), cbor_bytes(commitment)),
    ]);
    let item_tag24 = cbor_tag(24, &cbor_bytes(&item_map));
    let item_digest: [u8; 32] = Sha256::digest(&item_tag24).into();

    let validity_info = cbor_map(&[
        (cbor_text("validFrom"), cbor_tdate(VALID_FROM)),
        (cbor_text("validUntil"), cbor_tdate(VALID_UNTIL)),
    ]);
    let ns_table = cbor_map(&[(cbor_uint(0), cbor_bytes(&item_digest))]);
    let value_digests = cbor_map(&[(cbor_text(NAMESPACE), ns_table)]);
    let mso_map = cbor_map(&[
        (cbor_text("docType"), cbor_text(DOC_TYPE)),
        (cbor_text("validityInfo"), validity_info),
        (cbor_text("valueDigests"), value_digests),
    ]);
    let mso_tag24 = cbor_tag(24, &cbor_bytes(&mso_map));

    let issuer_auth = cbor_array(&[
        cbor_bytes(&[0xa1, 0x01, 0x26]),
        cbor_map(&[]),
        cbor_bytes(&mso_tag24),
        cbor_bytes(&[0u8; 64]),
    ]);
    let namespaces = cbor_map(&[(cbor_text(NAMESPACE), cbor_array(&[item_tag24]))]);
    let issuer_signed = cbor_map(&[
        (cbor_text("issuerAuth"), issuer_auth),
        (cbor_text("nameSpaces"), namespaces),
    ]);
    let issuer_signed_tag24 = cbor_tag(24, &cbor_bytes(&issuer_signed));
    cbor_map(&[(cbor_uint(2), issuer_signed_tag24)])
}

const CLIENT_SECRET: [u8; 32] = [0x11; 32];
const OPENING_RANDOMNESS: [u8; 32] = [0x22; 32];
const REDEMPTION_CONTEXT_HASH: [u8; 32] = [0x33; 32];
const REQUEST_HASH: [u8; 32] = [0x44; 32];
const NF_IDX: u32 = 3;
const RATE_LIMIT: u32 = 5;
const ISSUER_D: u64 = 0xabcdef123456;
const ISSUER_K: u64 = 0x13572468ace;

/// Builds matching proof and verification inputs.
fn honest_requests() -> (ProveRequest, VerifyRequest) {
    let commitment = predicate_concrete::commitment_formula(&CLIENT_SECRET, &OPENING_RANDOMNESS);
    let cred = credential_with_commitment(&commitment);
    let parsed = parse_mdoc_credential(&cred).expect("well-formed credential must parse");

    let digest = predicate_concrete::mso_digest(&parsed.mso_bytes);
    let (sig_r, sig_s, issuer_pk) = sign(ISSUER_D, ISSUER_K, &digest);

    let other_a = pubkey_bytes(7);
    let other_b = pubkey_bytes(99);
    let anchor_set_x = vec![other_a.0, issuer_pk.0, other_b.0];
    let anchor_set_y = vec![other_a.1, issuer_pk.1, other_b.1];

    let nullifier = predicate_concrete::nullifier_formula(&CLIENT_SECRET, &REDEMPTION_CONTEXT_HASH, NF_IDX);

    let prove_request = ProveRequest {
        secret: CLIENT_SECRET,
        opening_randomness: OPENING_RANDOMNESS,
        nf_idx: NF_IDX,
        redemption_context_hash: REDEMPTION_CONTEXT_HASH,
        challenge_digest: REQUEST_HASH,
        rate_limit: RATE_LIMIT,
        verification_time: NOW,
        mso_bytes: parsed.mso_bytes.clone(),
        doc_type_offset: parsed.doc_type_offset,
        valid_from_offset: parsed.valid_from_offset,
        valid_until_offset: parsed.valid_until_offset,
        digest_offset: parsed.digest_offset,
        secret_com_item_bytes: parsed.secret_com_item.bytes.clone(),
        secret_com_item_offsets: parsed.secret_com_item.field_offsets.clone(),
        anchor_set_x: anchor_set_x.clone(),
        anchor_set_y: anchor_set_y.clone(),
        issuer_pk_x: issuer_pk.0,
        issuer_pk_y: issuer_pk.1,
        sig_r,
        sig_s,
    };
    let verify_request = VerifyRequest {
        redemption_context_hash: REDEMPTION_CONTEXT_HASH,
        challenge_digest: REQUEST_HASH,
        rate_limit: RATE_LIMIT,
        verification_time: NOW,
        nullifier,
        anchor_set_x,
        anchor_set_y,
    };
    (prove_request, verify_request)
}

const TRANSCRIPT_SEED: &[u8] = b"mole_zk protocol test transcript";

/// Proves and verifies a request pair.
fn run_protocol(
    prove_request: &ProveRequest,
    verify_request: &VerifyRequest,
) -> Result<bool, String> {
    let (bytes, spec) = artifact();
    let mut prover = Prover::from_artifact(bytes, spec).map_err(|e| e.to_string())?;
    let proof = match prover.prove(prove_request, TRANSCRIPT_SEED) {
        Ok((p, _nullifier)) => p,
        Err(e) => return Err(e.to_string()),
    };
    let verifier = VerifierContext::from_artifact(bytes, spec).map_err(|e| e.to_string())?;
    Ok(verifier.verify(verify_request, TRANSCRIPT_SEED, &proof).is_ok())
}

#[test]
fn honest_end_to_end_proof_verifies() {
    let (prove_request, verify_request) = honest_requests();
    let result = run_protocol(&prove_request, &verify_request);
    assert_eq!(result, Ok(true), "{result:?}");
}

/// The concrete predicate witness must contain exactly as many field elements
/// as the compiled circuit's private witness wires.
#[test]
fn predicate_witness_length_matches_compiled_circuit() {
    let (prove_request, _verify_request) = honest_requests();

    let f128_compile = compile_algebra::gf2_128::Gf2_128Field::new();
    let (circuit, _, _) = mole_zk_compile::compile_predicate_circuit(&f128_compile);

    let witness = predicate_concrete::ConcreteWitness {
        mso_bytes: prove_request.mso_bytes.clone(),
        doc_type_offset: prove_request.doc_type_offset,
        valid_from_offset: prove_request.valid_from_offset,
        valid_until_offset: prove_request.valid_until_offset,
        digest_offset: prove_request.digest_offset,
        secret_com_item_bytes: prove_request.secret_com_item_bytes.clone(),
        secret_com_item_offsets: prove_request.secret_com_item_offsets.clone(),
        secret: prove_request.secret,
        opening_randomness: prove_request.opening_randomness,
        nf_idx: prove_request.nf_idx,
        redemption_context_hash: prove_request.redemption_context_hash,
        rate_limit: prove_request.rate_limit,
        verification_time: prove_request.verification_time,
        mac_av: 0,
        mac_ap: [0, 0],
    };

    let gf2 = runtime_algebra::gf2_128::Gf2_128Field::new();
    let mut witness_vec = Vec::new();
    predicate_concrete::push_private_witness(&witness, &gf2, &mut witness_vec);
    predicate_concrete::push_sha_derived_and_mac_ap(&witness, &gf2, &mut witness_vec);

    assert_eq!(
        witness_vec.len(),
        circuit.raw.ninput - circuit.raw.npublic_input,
        "concrete predicate witness length must match the compiled circuit's private input count"
    );
}

#[test]
fn prove_returns_the_correct_nullifier_alongside_the_proof() {
    let (prove_request, _verify_request) = honest_requests();
    let (bytes, spec) = artifact();
    let mut prover = Prover::from_artifact(bytes, spec).unwrap();
    let (_proof, nullifier) = prover.prove(&prove_request, TRANSCRIPT_SEED).unwrap();
    let expected =
        predicate_concrete::nullifier_formula(&CLIENT_SECRET, &REDEMPTION_CONTEXT_HASH, prove_request.nf_idx);
    assert_eq!(nullifier, expected);
}

#[test]
fn wrong_issuer_signature_is_rejected() {
    let (mut prove_request, verify_request) = honest_requests();
    prove_request.sig_s[0] ^= 0xff;
    let result = run_protocol(&prove_request, &verify_request);
    assert_ne!(result, Ok(true), "{result:?}");
}

#[test]
fn wrong_nullifier_is_rejected() {
    let (prove_request, mut verify_request) = honest_requests();
    verify_request.nullifier[0] ^= 0xff;
    let result = run_protocol(&prove_request, &verify_request);
    assert_ne!(result, Ok(true), "{result:?}");
}

#[test]
fn wrong_redemption_context_hash_is_rejected() {
    let (prove_request, mut verify_request) = honest_requests();
    verify_request.redemption_context_hash[0] ^= 0xff;
    let result = run_protocol(&prove_request, &verify_request);
    assert_ne!(result, Ok(true), "{result:?}");
}

#[test]
fn wrong_challenge_digest_is_rejected() {
    let (prove_request, mut verify_request) = honest_requests();
    verify_request.challenge_digest[0] ^= 0xff;
    let result = run_protocol(&prove_request, &verify_request);
    assert_ne!(result, Ok(true), "{result:?}");
}

#[test]
fn wrong_opening_randomness_is_rejected() {
    let (mut prove_request, verify_request) = honest_requests();
    prove_request.opening_randomness[0] ^= 0xff;
    let result = run_protocol(&prove_request, &verify_request);
    assert_ne!(result, Ok(true), "{result:?}");
}

/// Verification time before the MSO's validFrom must be rejected.
#[test]
fn verification_time_before_valid_from_is_rejected() {
    let (mut prove_request, mut verify_request) = honest_requests();
    prove_request.verification_time = BEFORE_VALID_FROM;
    verify_request.verification_time = BEFORE_VALID_FROM;
    let result = run_protocol(&prove_request, &verify_request);
    assert_ne!(result, Ok(true), "{result:?}");
}

/// Verification time after the MSO's validUntil must be rejected.
#[test]
fn verification_time_after_valid_until_is_rejected() {
    let (mut prove_request, mut verify_request) = honest_requests();
    prove_request.verification_time = AFTER_VALID_UNTIL;
    verify_request.verification_time = AFTER_VALID_UNTIL;
    let result = run_protocol(&prove_request, &verify_request);
    assert_ne!(result, Ok(true), "{result:?}");
}

#[test]
fn malformed_verification_time_is_rejected_by_prover_and_verifier() {
    let (mut prove_request, mut verify_request) = honest_requests();
    let bad_time = *b"not-a-timestamp-####";
    prove_request.verification_time = bad_time;
    verify_request.verification_time = bad_time;

    let (bytes, spec) = artifact();
    let mut prover = Prover::from_artifact(bytes, spec).unwrap();
    assert!(matches!(
        prover.prove(&prove_request, TRANSCRIPT_SEED),
        Err(ProverError::TimestampInvalid(_))
    ));

    let verifier = VerifierContext::from_artifact(bytes, spec).unwrap();
    assert!(verifier.verify(&verify_request, TRANSCRIPT_SEED, &[]).is_err());
}

#[test]
fn issuer_not_in_anchor_set_is_rejected() {
    let (mut prove_request, _verify_request) = honest_requests();
    let other_a = pubkey_bytes(7);
    let other_b = pubkey_bytes(99);
    prove_request.anchor_set_x = vec![other_a.0, other_b.0];
    prove_request.anchor_set_y = vec![other_a.1, other_b.1];

    let (bytes, spec) = artifact();
    let mut prover = Prover::from_artifact(bytes, spec).unwrap();
    assert!(matches!(
        prover.prove(&prove_request, TRANSCRIPT_SEED),
        Err(ProverError::IssuerNotInAnchorSet)
    ));
}

#[test]
fn empty_anchor_set_is_rejected_by_prover_and_verifier() {
    let (mut prove_request, mut verify_request) = honest_requests();
    prove_request.anchor_set_x = vec![];
    prove_request.anchor_set_y = vec![];
    verify_request.anchor_set_x = vec![];
    verify_request.anchor_set_y = vec![];

    let (bytes, spec) = artifact();
    let mut prover = Prover::from_artifact(bytes, spec).unwrap();
    assert!(matches!(
        prover.prove(&prove_request, TRANSCRIPT_SEED),
        Err(ProverError::AnchorSetInvalid(_))
    ));

    let verifier = VerifierContext::from_artifact(bytes, spec).unwrap();
    assert!(matches!(
        verifier.verify(&verify_request, TRANSCRIPT_SEED, &[]),
        Err(mole_zk_runtime::VerifierError::AnchorSetInvalid(_))
    ));
}

#[test]
fn oversized_anchor_set_is_rejected_by_prover_and_verifier() {
    let (mut prove_request, mut verify_request) = honest_requests();
    let max = mole_zk_circuits::constants::K_MOLE_MAX_ISSUERS;
    let entries: Vec<([u8; 32], [u8; 32])> =
        (0..(max as u64 + 1)).map(|d| pubkey_bytes(d + 1)).collect();
    let xs: Vec<[u8; 32]> = entries.iter().map(|e| e.0).collect();
    let ys: Vec<[u8; 32]> = entries.iter().map(|e| e.1).collect();
    prove_request.anchor_set_x = xs.clone();
    prove_request.anchor_set_y = ys.clone();
    verify_request.anchor_set_x = xs;
    verify_request.anchor_set_y = ys;

    let (bytes, spec) = artifact();
    let mut prover = Prover::from_artifact(bytes, spec).unwrap();
    assert!(matches!(
        prover.prove(&prove_request, TRANSCRIPT_SEED),
        Err(ProverError::AnchorSetInvalid(_))
    ));

    let verifier = VerifierContext::from_artifact(bytes, spec).unwrap();
    assert!(matches!(
        verifier.verify(&verify_request, TRANSCRIPT_SEED, &[]),
        Err(mole_zk_runtime::VerifierError::AnchorSetInvalid(_))
    ));
}

#[test]
fn anchor_set_with_y_negation_collision_is_rejected() {
    let (mut prove_request, mut verify_request) = honest_requests();
    let p256 = P256Field::new();
    let (x_a, y_a) = pubkey_bytes(11);
    let neg_y_a_elt = p256.neg(&p256.reduce_nat(&RuntimeNat::<4>::from_bytes_be(&y_a)));
    let neg_y_a = nat_to_be32(&p256.to_nat(&neg_y_a_elt));

    prove_request.anchor_set_x = vec![x_a, x_a];
    prove_request.anchor_set_y = vec![y_a, neg_y_a];
    verify_request.anchor_set_x = prove_request.anchor_set_x.clone();
    verify_request.anchor_set_y = prove_request.anchor_set_y.clone();

    let (bytes, spec) = artifact();
    let mut prover = Prover::from_artifact(bytes, spec).unwrap();
    assert!(matches!(
        prover.prove(&prove_request, TRANSCRIPT_SEED),
        Err(ProverError::AnchorSetInvalid(_))
    ));

    let verifier = VerifierContext::from_artifact(bytes, spec).unwrap();
    assert!(matches!(
        verifier.verify(&verify_request, TRANSCRIPT_SEED, &[]),
        Err(mole_zk_runtime::VerifierError::AnchorSetInvalid(_))
    ));
}

#[test]
fn anchor_set_reordering_still_produces_an_accepted_proof() {
    let (mut prove_request_a, mut verify_request_a) = honest_requests();
    let mut prove_request_b = prove_request_a.clone();
    let mut verify_request_b = verify_request_a.clone();

    prove_request_a.anchor_set_x.swap(0, 2);
    prove_request_a.anchor_set_y.swap(0, 2);
    prove_request_a.anchor_set_x.swap(0, 1);
    prove_request_a.anchor_set_y.swap(0, 1);
    verify_request_a.anchor_set_x = prove_request_a.anchor_set_x.clone();
    verify_request_a.anchor_set_y = prove_request_a.anchor_set_y.clone();

    prove_request_b.anchor_set_x.reverse();
    prove_request_b.anchor_set_y.reverse();
    verify_request_b.anchor_set_x = prove_request_b.anchor_set_x.clone();
    verify_request_b.anchor_set_y = prove_request_b.anchor_set_y.clone();

    assert_ne!(
        prove_request_a.anchor_set_x,
        prove_request_b.anchor_set_x
    );
    assert!(result_ok_true(&prove_request_a, &verify_request_a));
    assert!(result_ok_true(&prove_request_b, &verify_request_b));
}

fn result_ok_true(prove_request: &ProveRequest, verify_request: &VerifyRequest) -> bool {
    run_protocol(prove_request, verify_request) == Ok(true)
}

/// Rejects a signature over a digest different from the MSO digest.
#[test]
fn cross_circuit_digest_mismatch_is_rejected() {
    let (mut prove_request, verify_request) = honest_requests();
    let wrong_digest = {
        let mut d = predicate_concrete::mso_digest(&prove_request.mso_bytes);
        d[0] ^= 0xff;
        d
    };
    let (sig_r, sig_s, issuer_pk) = sign(ISSUER_D, ISSUER_K, &wrong_digest);
    prove_request.sig_r = sig_r;
    prove_request.sig_s = sig_s;
    prove_request.issuer_pk_x = issuer_pk.0;
    prove_request.issuer_pk_y = issuer_pk.1;
    prove_request.anchor_set_x = vec![issuer_pk.0];
    prove_request.anchor_set_y = vec![issuer_pk.1];

    let (bytes, spec) = artifact();
    let mut prover = Prover::from_artifact(bytes, spec).unwrap();
    assert!(matches!(
        prover.prove(&prove_request, TRANSCRIPT_SEED),
        Err(ProverError::SignatureInvalid)
    ));
    let _ = verify_request;
}

#[test]
fn nf_idx_equal_to_rate_limit_is_rejected() {
    let (mut prove_request, mut verify_request) = honest_requests();
    prove_request.nf_idx = prove_request.rate_limit;
    let nullifier = predicate_concrete::nullifier_formula(
        &CLIENT_SECRET,
        &REDEMPTION_CONTEXT_HASH,
        prove_request.nf_idx,
    );
    verify_request.nullifier = nullifier;
    let result = run_protocol(&prove_request, &verify_request);
    assert_ne!(result, Ok(true), "{result:?}");
}

#[test]
fn nf_idx_greater_than_rate_limit_is_rejected() {
    let (mut prove_request, mut verify_request) = honest_requests();
    prove_request.nf_idx = prove_request.rate_limit + 1;
    let nullifier = predicate_concrete::nullifier_formula(
        &CLIENT_SECRET,
        &REDEMPTION_CONTEXT_HASH,
        prove_request.nf_idx,
    );
    verify_request.nullifier = nullifier;
    let result = run_protocol(&prove_request, &verify_request);
    assert_ne!(result, Ok(true), "{result:?}");
}

#[test]
fn nf_idx_out_of_range_is_rejected_independent_of_rate_limit() {
    let (mut prove_request, _verify_request) = honest_requests();
    prove_request.nf_idx = 32;
    prove_request.rate_limit = 31;

    let (bytes, spec) = artifact();
    let mut prover = Prover::from_artifact(bytes, spec).unwrap();
    assert!(matches!(
        prover.prove(&prove_request, TRANSCRIPT_SEED),
        Err(ProverError::NfIdxOutOfRange(32))
    ));
}

#[test]
fn rate_limit_zero_is_rejected_by_prover_and_verifier() {
    let (mut prove_request, mut verify_request) = honest_requests();
    prove_request.rate_limit = 0;
    verify_request.rate_limit = 0;

    let (bytes, spec) = artifact();
    let mut prover = Prover::from_artifact(bytes, spec).unwrap();
    assert!(prover.prove(&prove_request, TRANSCRIPT_SEED).is_err());

    let verifier = VerifierContext::from_artifact(bytes, spec).unwrap();
    assert!(verifier.verify(&verify_request, TRANSCRIPT_SEED, &[]).is_err());
}

#[test]
fn rate_limit_greater_than_31_is_rejected_by_prover_and_verifier() {
    let (mut prove_request, mut verify_request) = honest_requests();
    prove_request.rate_limit = 32;
    verify_request.rate_limit = 32;

    let (bytes, spec) = artifact();
    let mut prover = Prover::from_artifact(bytes, spec).unwrap();
    assert!(prover.prove(&prove_request, TRANSCRIPT_SEED).is_err());

    let verifier = VerifierContext::from_artifact(bytes, spec).unwrap();
    assert!(verifier.verify(&verify_request, TRANSCRIPT_SEED, &[]).is_err());
}

#[test]
fn oversized_secret_com_item_is_rejected_without_panic() {
    let (mut prove_request, _verify_request) = honest_requests();
    prove_request
        .secret_com_item_bytes
        .extend(std::iter::repeat_n(0u8, 200));
    let (bytes, spec) = artifact();
    let mut prover = Prover::from_artifact(bytes, spec).unwrap();
    assert!(matches!(
        prover.prove(&prove_request, TRANSCRIPT_SEED),
        Err(ProverError::ItemTooLarge(_))
    ));
}

#[test]
fn oversized_mso_is_rejected_without_panic() {
    let (mut prove_request, _verify_request) = honest_requests();
    prove_request.mso_bytes.extend(std::iter::repeat_n(0u8, 4096));
    let (bytes, spec) = artifact();
    let mut prover = Prover::from_artifact(bytes, spec).unwrap();
    assert!(matches!(
        prover.prove(&prove_request, TRANSCRIPT_SEED),
        Err(ProverError::MsoTooLarge(_))
    ));
}

#[test]
fn offset_out_of_range_is_rejected_without_panic() {
    let (mut prove_request, _verify_request) = honest_requests();
    prove_request.digest_offset = prove_request.mso_bytes.len() + 1000;
    let (bytes, spec) = artifact();
    let mut prover = Prover::from_artifact(bytes, spec).unwrap();
    assert!(matches!(
        prover.prove(&prove_request, TRANSCRIPT_SEED),
        Err(ProverError::OffsetOutOfRange(_))
    ));
}

#[test]
fn truncated_proof_bytes_are_rejected() {
    let (prove_request, verify_request) = honest_requests();
    let (bytes, spec) = artifact();
    let mut prover = Prover::from_artifact(bytes, spec).unwrap();
    let (proof, _nullifier) = prover.prove(&prove_request, TRANSCRIPT_SEED).unwrap();

    let verifier = VerifierContext::from_artifact(bytes, spec).unwrap();
    let truncated = &proof[..proof.len() / 2];
    assert!(verifier.verify(&verify_request, TRANSCRIPT_SEED, truncated).is_err());
}

#[test]
fn trailing_proof_bytes_are_rejected() {
    let (prove_request, verify_request) = honest_requests();
    let (bytes, spec) = artifact();
    let mut prover = Prover::from_artifact(bytes, spec).unwrap();
    let (mut proof, _nullifier) = prover.prove(&prove_request, TRANSCRIPT_SEED).unwrap();
    proof.push(0);

    let verifier = VerifierContext::from_artifact(bytes, spec).unwrap();
    let err = verifier
        .verify(&verify_request, TRANSCRIPT_SEED, &proof)
        .expect_err("trailing byte must be rejected");
    assert!(
        matches!(err, mole_zk_runtime::VerifierError::TrailingProofBytes { .. }),
        "{err:?}"
    );
}

#[test]
fn bit_flipped_proof_bytes_are_rejected() {
    let (prove_request, verify_request) = honest_requests();
    let (bytes, spec) = artifact();
    let mut prover = Prover::from_artifact(bytes, spec).unwrap();
    let (mut proof, _nullifier) = prover.prove(&prove_request, TRANSCRIPT_SEED).unwrap();
    let mid = proof.len() / 2;
    proof[mid] ^= 0x01;

    let verifier = VerifierContext::from_artifact(bytes, spec).unwrap();
    assert!(verifier.verify(&verify_request, TRANSCRIPT_SEED, &proof).is_err());
}

#[test]
fn corrupt_artifact_is_rejected() {
    let (bytes, spec) = artifact();
    let mut corrupt = bytes.clone();
    corrupt[0] ^= 0xff;
    assert!(Prover::from_artifact(&corrupt, spec).is_err());
    assert!(VerifierContext::from_artifact(&corrupt, spec).is_err());
}

#[test]
fn truncated_artifact_is_rejected() {
    let (bytes, spec) = artifact();
    let truncated = &bytes[..bytes.len() / 2];
    assert!(Prover::from_artifact(truncated, spec).is_err());
    assert!(VerifierContext::from_artifact(truncated, spec).is_err());
}

#[test]
fn wrong_family_artifact_is_rejected() {
    let profile = mdoc_zk_compile::LigeroProfile {
        rateinv: 7,
        nreq: 132,
    };
    let (mdoc_bytes, _, _) = mdoc_zk_compile::generate_circuits(1, profile, profile).unwrap();
    let compressed = zstd::encode_all(&mdoc_bytes[..], 3).unwrap();
    let (_, spec) = artifact();
    // Match the wrong artifact's hash to exercise archive validation.
    let wrong_spec = ZkSpec {
        artifact_hash: mole_zk_runtime::hash_artifact(&compressed),
        ..*spec
    };
    assert!(Prover::from_artifact(&compressed, &wrong_spec).is_err());
    assert!(VerifierContext::from_artifact(&compressed, &wrong_spec).is_err());
}

#[test]
fn deeply_nested_and_oversized_credentials_still_rejected_without_panic() {
    let deep = {
        let mut v = vec![0x81u8; mole_zk_runtime::MAX_CBOR_DEPTH + 1];
        v.push(0x00);
        v
    };
    assert!(parse_mdoc_credential(&deep).is_err());

    let oversized = vec![0u8; mole_zk_runtime::MAX_CREDENTIAL_BYTES + 1];
    assert!(parse_mdoc_credential(&oversized).is_err());
}

#[test]
fn concurrent_verification_of_the_same_honest_proof_all_succeed() {
    let (prove_request, verify_request) = honest_requests();
    let (bytes, spec) = artifact();
    let mut prover = Prover::from_artifact(bytes, spec).unwrap();
    let (proof, _nullifier) = prover.prove(&prove_request, TRANSCRIPT_SEED).unwrap();

    let shared_verifier = std::sync::Arc::new(VerifierContext::from_artifact(bytes, spec).unwrap());
    let handles: Vec<_> = (0..4)
        .map(|_| {
            let thread_verifier = shared_verifier.clone();
            let thread_request = verify_request.clone();
            let thread_proof = proof.clone();
            std::thread::spawn(move || {
                thread_verifier
                    .verify(&thread_request, TRANSCRIPT_SEED, &thread_proof)
                    .is_ok()
            })
        })
        .collect();

    for handle in handles {
        assert!(handle.join().unwrap());
    }
}
