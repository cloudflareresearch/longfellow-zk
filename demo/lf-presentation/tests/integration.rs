// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

//! End-to-end proving and verification tests.

use longfellow_demo::TRANSCRIPT_SEED;
use mole_zk_circuits::constants::K_MOLE_MAX_ISSUERS;
use mole_zk_runtime::{
    parse_mdoc_credential, ProveRequest, Prover, ProverError, VerifierContext, VerifyRequest,
    CURRENT_ZK_SPEC,
};
use p256::ecdsa::{SigningKey, VerifyingKey};
use std::path::PathBuf;
use std::sync::OnceLock;

struct ProofFixture {
    verifier: VerifierContext,
    request: VerifyRequest,
    proof: Vec<u8>,
    anchor_set: Vec<VerifyingKey>,
    /// The actual credential signer/issuer.
    signer_key: VerifyingKey,
}

fn circuit_artifact_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target/test-mole-circuit.bin")
}

/// Disambiguates temp file paths across tests running in parallel: pid plus
/// second-granularity time alone isn't unique enough once several tests
/// call `issue_and_write_test_credential`.
static TEST_CREDENTIAL_FILE_COUNTER: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// Issues a credential signed by `signing_key`, writes it to a real on-disk
/// file, and reads it back. This exercises the same file-based flow as the
/// `prove` binary.
fn issue_and_write_test_credential(
    signing_key: &SigningKey,
    secret: [u8; 32],
    opening_randomness: [u8; 32],
) -> Vec<u8> {
    let commitment = lf_credential::hashes::commitment(&secret, &opening_randomness);
    let now = lf_credential::time::now();
    let issued = lf_credential::credential::issue(&lf_credential::credential::IssueParams {
        commitment,
        issuer_key: signing_key,
        signed: now,
        valid_from: now - 3600,
        valid_until: now + 365 * 24 * 3600,
    })
    .expect("issue test credential");

    let counter = TEST_CREDENTIAL_FILE_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "longfellow_demo_integration_test_{}_{}_{}.cbor",
        std::process::id(),
        now,
        counter
    ));
    std::fs::write(&path, &issued.credential_cbor).expect("write test credential to disk");
    let reread = std::fs::read(&path).expect("read test credential back from disk");
    let _ = std::fs::remove_file(&path);
    assert_eq!(reread, issued.credential_cbor);
    reread
}

/// Builds a real credential (the same issuance code `credential-tool issue`
/// runs) with a fresh signing key.
fn write_and_reread_test_credential() -> (Vec<u8>, [u8; 32], [u8; 32], VerifyingKey) {
    let signing_key = lf_credential::keys::generate_issuer_key().expect("generate test issuer key");
    let secret = [0x11u8; 32];
    let opening_randomness = [0x22u8; 32];
    let credential_bytes =
        issue_and_write_test_credential(&signing_key, secret, opening_randomness);
    (
        credential_bytes,
        secret,
        opening_randomness,
        VerifyingKey::from(&signing_key),
    )
}

/// Generates `n` fresh, unrelated decoy P-256 public keys.
fn fresh_verifying_keys(n: usize) -> Vec<VerifyingKey> {
    (0..n)
        .map(|_| {
            let signing_key =
                lf_credential::keys::generate_issuer_key().expect("generate test issuer key");
            VerifyingKey::from(&signing_key)
        })
        .collect()
}

/// Parses `credential_bytes` and assembles a `ProveRequest`, the same
/// assembly `prove`'s `run_prove` performs.
#[allow(clippy::too_many_arguments)]
fn build_prove_request(
    credential_bytes: &[u8],
    secret: [u8; 32],
    opening_randomness: [u8; 32],
    nf_idx: u32,
    rate_limit: u32,
    redemption_context_hash: [u8; 32],
    challenge_digest: [u8; 32],
    verification_time: [u8; mole_zk_runtime::K_TIMESTAMP_LEN],
    anchor_set: &[VerifyingKey],
    signer_key: &VerifyingKey,
) -> ProveRequest {
    let mdoc_credential = parse_mdoc_credential(credential_bytes).expect("parse test credential");
    let signature = &mdoc_credential.issuer_auth.signature;
    assert_eq!(signature.len(), 64);
    let mut sig_r = [0u8; 32];
    let mut sig_s = [0u8; 32];
    sig_r.copy_from_slice(&signature[..32]);
    sig_s.copy_from_slice(&signature[32..]);
    let (anchor_set_x, anchor_set_y) = longfellow_demo::context::anchor_set_xy(anchor_set);
    let (issuer_pk_x, issuer_pk_y) =
        longfellow_demo::context::credential_issuer_pubkey_xy(signer_key);

    ProveRequest {
        secret: secret,
        opening_randomness,
        nf_idx,
        redemption_context_hash,
        challenge_digest,
        rate_limit,
        verification_time,
        mso_bytes: mdoc_credential.mso_bytes,
        valid_from_offset: mdoc_credential.valid_from_offset,
        valid_until_offset: mdoc_credential.valid_until_offset,
        doc_type_offset: mdoc_credential.doc_type_offset,
        digest_offset: mdoc_credential.digest_offset,
        secret_com_item_bytes: mdoc_credential.secret_com_item.bytes,
        secret_com_item_offsets: mdoc_credential.secret_com_item.field_offsets,
        anchor_set_x,
        anchor_set_y,
        issuer_pk_x,
        issuer_pk_y,
        sig_r,
        sig_s,
    }
}

fn proof_fixture() -> &'static ProofFixture {
    static FIXTURE: OnceLock<ProofFixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        // Choose the last key in the sorted anchor_set as the signer.
        let signing_keys: Vec<SigningKey> = (0..K_MOLE_MAX_ISSUERS)
            .map(|_| lf_credential::keys::generate_issuer_key().expect("generate test issuer key"))
            .collect();
        let anchor_set: Vec<VerifyingKey> = signing_keys.iter().map(VerifyingKey::from).collect();
        let canonical = longfellow_demo::anchor_set::canonicalize(anchor_set.clone());
        let signer_key = *canonical.last().expect("nonempty anchor_set");
        let signer_position = anchor_set
            .iter()
            .position(|k| *k == signer_key)
            .expect("the chosen signer key must be a member of the generated anchor_set");
        let signing_key = &signing_keys[signer_position];

        let secret = [0x11u8; 32];
        let opening_randomness = [0x22u8; 32];
        let credential_bytes =
            issue_and_write_test_credential(signing_key, secret, opening_randomness);

        let (redemption_context_canonical, redemption_context_hash) =
            longfellow_demo::context::canonicalize_and_hash_redemption_context(
                "https://example.com",
            )
            .expect("canonicalize test redemption context");
        assert_eq!(redemption_context_canonical, "https://example.com");
        let challenge_digest =
            longfellow_demo::context::hash_challenge_text("integration-test-request");
        let verification_time = longfellow_demo::context::verification_time_bytes(now_for_test());
        let rate_limit = 4;

        let request = build_prove_request(
            &credential_bytes,
            secret,
            opening_randomness,
            /* nf_idx = */ 0,
            rate_limit,
            redemption_context_hash,
            challenge_digest,
            verification_time,
            &anchor_set,
            &signer_key,
        );

        let artifact_bytes = longfellow_demo::circuit::load_or_build(&circuit_artifact_path())
            .expect("load/build circuit artifact");
        let mut prover =
            Prover::from_artifact(&artifact_bytes, &CURRENT_ZK_SPEC).expect("build prover");
        let verifier = VerifierContext::from_artifact(&artifact_bytes, &CURRENT_ZK_SPEC)
            .expect("build verifier");

        let (proof, nullifier) = prover
            .prove(&request, TRANSCRIPT_SEED)
            .expect("real Prover::prove() call");
        assert!(!proof.is_empty());

        let verify_request = VerifyRequest {
            redemption_context_hash,
            challenge_digest,
            rate_limit,
            verification_time,
            nullifier,
            anchor_set_x: request.anchor_set_x.clone(),
            anchor_set_y: request.anchor_set_y.clone(),
        };

        ProofFixture {
            verifier,
            request: verify_request,
            proof,
            anchor_set: anchor_set,
            signer_key,
        }
    })
}

/// One function so every call site shares the same instant: the fixture's
/// `verification_time` must fall inside a credential signed "now".
fn now_for_test() -> lf_credential::time::UnixSeconds {
    lf_credential::time::now()
}

#[test]
fn real_end_to_end_prove_and_verify_succeeds() {
    let fx = proof_fixture();
    fx.verifier
        .verify(&fx.request, TRANSCRIPT_SEED, &fx.proof)
        .expect("a valid proof must verify");
}

#[test]
fn signer_is_not_at_canonical_anchor_set_index_zero() {
    // The signer's sorted anchor_set position is not zero.
    let fx = proof_fixture();
    let signer_xy = longfellow_demo::context::credential_issuer_pubkey_xy(&fx.signer_key);
    let position = fx
        .request
        .anchor_set_x
        .iter()
        .zip(&fx.request.anchor_set_y)
        .position(|(x, y)| (*x, *y) == signer_xy);
    assert_eq!(
        position,
        Some(fx.request.anchor_set_x.len() - 1),
        "the fixture's signer must be the last (a nonzero) canonical anchor_set entry"
    );
}

#[test]
fn equivalent_anchor_set_in_different_order_still_verifies() {
    let fx = proof_fixture();

    let mut reordered = fx.anchor_set.clone();
    reordered.reverse();
    assert_ne!(
        reordered, fx.anchor_set,
        "reversing 64 distinct keys must actually change their order"
    );

    let (reordered_x, reordered_y) = longfellow_demo::context::anchor_set_xy(&reordered);
    assert_eq!(reordered_x, fx.request.anchor_set_x);
    assert_eq!(reordered_y, fx.request.anchor_set_y);

    let reordered_request = VerifyRequest {
        anchor_set_x: reordered_x,
        anchor_set_y: reordered_y,
        ..fx.request.clone()
    };
    fx.verifier
        .verify(&reordered_request, TRANSCRIPT_SEED, &fx.proof)
        .expect(
            "a proof must verify against a request built from an equivalently-reordered anchor_set",
        );
}

#[test]
fn different_verifier_policy_anchor_set_is_rejected_cheaply() {
    let fx = proof_fixture();
    let (other_x, other_y) = longfellow_demo::context::anchor_set_xy(&fresh_verifying_keys(3));
    let other_request = VerifyRequest {
        anchor_set_x: other_x,
        anchor_set_y: other_y,
        ..fx.request.clone()
    };

    assert!(
        fx.verifier
            .verify(&other_request, TRANSCRIPT_SEED, &fx.proof)
            .is_err(),
        "a proof must not verify against a different verifier-policy anchor_set"
    );
}

#[test]
fn corrupted_proof_is_rejected_cheaply() {
    let fx = proof_fixture();
    let mut corrupted = fx.proof.clone();
    let mid = corrupted.len() / 2;
    corrupted[mid] ^= 0x01;

    assert!(
        fx.verifier
            .verify(&fx.request, TRANSCRIPT_SEED, &corrupted)
            .is_err(),
        "a corrupted proof must not verify"
    );
}

#[test]
fn wrong_nullifier_is_rejected_cheaply() {
    let fx = proof_fixture();
    let mut wrong_request = fx.request.clone();
    wrong_request.nullifier[0] ^= 0x01;

    assert!(
        fx.verifier
            .verify(&wrong_request, TRANSCRIPT_SEED, &fx.proof)
            .is_err(),
        "a proof must not verify against the wrong nullifier"
    );
}

#[test]
fn wrong_redemption_context_hash_is_rejected_cheaply() {
    let fx = proof_fixture();
    let mut wrong_request = fx.request.clone();
    wrong_request.redemption_context_hash[0] ^= 0x01;

    assert!(
        fx.verifier
            .verify(&wrong_request, TRANSCRIPT_SEED, &fx.proof)
            .is_err(),
        "a proof must not verify against a different redemption_context_hash"
    );
}

#[test]
fn wrong_n_is_rejected_cheaply() {
    let fx = proof_fixture();
    let mut wrong_request = fx.request.clone();
    wrong_request.rate_limit += 1;

    assert!(
        fx.verifier
            .verify(&wrong_request, TRANSCRIPT_SEED, &fx.proof)
            .is_err(),
        "a proof must not verify against a different n"
    );
}

fn flipped(mut bytes: [u8; 32]) -> [u8; 32] {
    bytes[0] ^= 0x01;
    bytes
}

/// `Prover::prove`'s host-side ECDSA check must directly reject a wrong
/// signature, before any witness computation.
#[test]
fn mismatched_signature_is_rejected_by_prove_before_producing_a_proof() {
    let _ = proof_fixture();

    let (credential_bytes, secret, opening_randomness, signer_key) =
        write_and_reread_test_credential();
    let (redemption_context_canonical, redemption_context_hash) =
        longfellow_demo::context::canonicalize_and_hash_redemption_context("https://example.com")
            .expect("canonicalize test redemption context");
    assert_eq!(redemption_context_canonical, "https://example.com");
    let challenge_digest =
        longfellow_demo::context::hash_challenge_text("mismatched-signature-test");
    let verification_time = longfellow_demo::context::verification_time_bytes(now_for_test());
    let base_request = build_prove_request(
        &credential_bytes,
        secret,
        opening_randomness,
        0,
        4,
        redemption_context_hash,
        challenge_digest,
        verification_time,
        &[signer_key],
        &signer_key,
    );

    let artifact_bytes = longfellow_demo::circuit::load_or_build(&circuit_artifact_path())
        .expect("circuit artifact should already be built by proof_fixture()");
    let mut prover =
        Prover::from_artifact(&artifact_bytes, &CURRENT_ZK_SPEC).expect("build prover");

    let real_r = base_request.sig_r;
    let real_s = base_request.sig_s;
    let cases: [(&str, [u8; 32], [u8; 32]); 3] = [
        ("wrong_r", flipped(real_r), real_s),
        ("wrong_s", real_r, flipped(real_s)),
        ("swapped_r_and_s", real_s, real_r),
    ];
    for (label, r, s) in cases {
        let mut request = base_request.clone();
        request.sig_r = r;
        request.sig_s = s;
        let result = prover.prove(&request, TRANSCRIPT_SEED);
        match result {
            Err(ProverError::SignatureInvalid) => {}
            Ok(_) => {
                panic!("case {label}: prove() unexpectedly succeeded with a mismatched signature")
            }
            Err(other) => panic!("case {label}: expected SignatureInvalid, got {other:?}"),
        }
    }
}

/// A valid anchor_set that never names the actual signer must be rejected
/// host-side, before any witness computation or real proving.
#[test]
fn signer_not_in_anchor_set_is_rejected_before_proving() {
    let _ = proof_fixture();

    let (credential_bytes, secret, opening_randomness, signer_key) =
        write_and_reread_test_credential();
    let (redemption_context_canonical, redemption_context_hash) =
        longfellow_demo::context::canonicalize_and_hash_redemption_context("https://example.com")
            .expect("canonicalize test redemption context");
    assert_eq!(redemption_context_canonical, "https://example.com");
    let challenge_digest = longfellow_demo::context::hash_challenge_text("signer-omission-test");
    let verification_time = longfellow_demo::context::verification_time_bytes(now_for_test());

    // A validly-formed anchor_set that does not include the real signer.
    let other_anchor_set = fresh_verifying_keys(3);
    let request = build_prove_request(
        &credential_bytes,
        secret,
        opening_randomness,
        0,
        4,
        redemption_context_hash,
        challenge_digest,
        verification_time,
        &other_anchor_set,
        &signer_key,
    );

    let artifact_bytes = longfellow_demo::circuit::load_or_build(&circuit_artifact_path())
        .expect("circuit artifact should already be built by proof_fixture()");
    let mut prover =
        Prover::from_artifact(&artifact_bytes, &CURRENT_ZK_SPEC).expect("build prover");

    let result = prover.prove(&request, TRANSCRIPT_SEED);
    match result {
        Err(ProverError::IssuerNotInAnchorSet) => {}
        Ok(_) => {
            panic!("prove() unexpectedly succeeded although the signer is not in the anchor_set")
        }
        Err(other) => panic!("expected IssuerNotInAnchorSet, got {other:?}"),
    }
}

/// The signer-key check runs only after the anchor_set itself validates,
/// hence the ordinary, valid anchor_set below isolating it.
#[test]
fn malformed_signer_key_is_rejected_by_prove_before_producing_a_proof() {
    let _ = proof_fixture();

    let (credential_bytes, secret, opening_randomness, signer_key) =
        write_and_reread_test_credential();
    let (redemption_context_canonical, redemption_context_hash) =
        longfellow_demo::context::canonicalize_and_hash_redemption_context("https://example.com")
            .expect("canonicalize test redemption context");
    assert_eq!(redemption_context_canonical, "https://example.com");
    let challenge_digest =
        longfellow_demo::context::hash_challenge_text("malformed-signer-key-test");
    let verification_time = longfellow_demo::context::verification_time_bytes(now_for_test());

    // A valid, unrelated anchor_set so validate_and_pad_anchor_set() itself
    // succeeds and execution reaches the separate signer-key check.
    let anchor_set = fresh_verifying_keys(3);
    let mut request = build_prove_request(
        &credential_bytes,
        secret,
        opening_randomness,
        0,
        4,
        redemption_context_hash,
        challenge_digest,
        verification_time,
        &anchor_set,
        &signer_key,
    );
    // Use (0, 0) as an off-curve point.
    request.issuer_pk_x = [0u8; 32];
    request.issuer_pk_y = [0u8; 32];

    let artifact_bytes = longfellow_demo::circuit::load_or_build(&circuit_artifact_path())
        .expect("circuit artifact should already be built by proof_fixture()");
    let mut prover =
        Prover::from_artifact(&artifact_bytes, &CURRENT_ZK_SPEC).expect("build prover");

    let result = prover.prove(&request, TRANSCRIPT_SEED);
    match result {
        Err(ProverError::IssuerKeyInvalid(_)) => {}
        Ok(_) => panic!("prove() unexpectedly succeeded with an off-curve signer key"),
        Err(other) => panic!("expected IssuerKeyInvalid, got {other:?}"),
    }
}

/// Mirrors `tests/anchor_set.rs`'s verifier-side coverage: both
/// `Prover::prove`/`VerifierContext::verify` share one
/// `validate_and_pad_anchor_set` call.
#[test]
fn anchor_set_with_zero_count_is_rejected_by_prove_before_producing_a_proof() {
    let _ = proof_fixture();

    let (credential_bytes, secret, opening_randomness, signer_key) =
        write_and_reread_test_credential();
    let (redemption_context_canonical, redemption_context_hash) =
        longfellow_demo::context::canonicalize_and_hash_redemption_context("https://example.com")
            .expect("canonicalize test redemption context");
    assert_eq!(redemption_context_canonical, "https://example.com");
    let challenge_digest = longfellow_demo::context::hash_challenge_text("zero-issuer-count-test");
    let verification_time = longfellow_demo::context::verification_time_bytes(now_for_test());

    let request = build_prove_request(
        &credential_bytes,
        secret,
        opening_randomness,
        0,
        4,
        redemption_context_hash,
        challenge_digest,
        verification_time,
        &[], // empty issuer anchor_set
        &signer_key,
    );
    assert!(request.anchor_set_x.is_empty());

    let artifact_bytes = longfellow_demo::circuit::load_or_build(&circuit_artifact_path())
        .expect("circuit artifact should already be built by proof_fixture()");
    let mut prover =
        Prover::from_artifact(&artifact_bytes, &CURRENT_ZK_SPEC).expect("build prover");

    let result = prover.prove(&request, TRANSCRIPT_SEED);
    match result {
        Err(ProverError::AnchorSetInvalid(_)) => {}
        Ok(_) => panic!("prove() unexpectedly succeeded with an empty issuer anchor_set"),
        Err(other) => panic!("expected AnchorSetInvalid, got {other:?}"),
    }
}

/// Mirrors the zero-count test above, but for the anchor_set's upper bound:
/// `context::anchor_set_xy` is a plain shape conversion with no size
/// check, so this confirms `Prover::prove` still rejects a real, over-limit
/// `VerifyingKey` list end to end.
#[test]
fn anchor_set_above_the_maximum_size_is_rejected_by_prove_before_producing_a_proof() {
    let _ = proof_fixture();

    let (credential_bytes, secret, opening_randomness, signer_key) =
        write_and_reread_test_credential();
    let (redemption_context_canonical, redemption_context_hash) =
        longfellow_demo::context::canonicalize_and_hash_redemption_context("https://example.com")
            .expect("canonicalize test redemption context");
    assert_eq!(redemption_context_canonical, "https://example.com");
    let challenge_digest =
        longfellow_demo::context::hash_challenge_text("oversized-issuer-list-test");
    let verification_time = longfellow_demo::context::verification_time_bytes(now_for_test());

    // One more than the circuit's fixed anchor_set size; the real signer is
    // never in this list.
    let oversized_anchor_set = fresh_verifying_keys(K_MOLE_MAX_ISSUERS + 1);
    let request = build_prove_request(
        &credential_bytes,
        secret,
        opening_randomness,
        0,
        4,
        redemption_context_hash,
        challenge_digest,
        verification_time,
        &oversized_anchor_set,
        &signer_key,
    );
    assert_eq!(request.anchor_set_x.len(), K_MOLE_MAX_ISSUERS + 1);

    let artifact_bytes = longfellow_demo::circuit::load_or_build(&circuit_artifact_path())
        .expect("circuit artifact should already be built by proof_fixture()");
    let mut prover =
        Prover::from_artifact(&artifact_bytes, &CURRENT_ZK_SPEC).expect("build prover");

    let result = prover.prove(&request, TRANSCRIPT_SEED);
    match result {
        Err(ProverError::AnchorSetInvalid(_)) => {}
        Ok(_) => panic!("prove() unexpectedly succeeded with an oversized issuer anchor_set"),
        Err(other) => panic!("expected AnchorSetInvalid, got {other:?}"),
    }
}

/// Mirrors the two tests above, but for a same-X/negated-Y pair rather than
/// a bad count: confirms `Prover::prove` rejects a real Y-negation collision
/// built from actual `VerifyingKey`s, end to end.
#[test]
fn anchor_set_with_a_y_negation_collision_is_rejected_by_prove_before_producing_a_proof() {
    let _ = proof_fixture();

    let (credential_bytes, secret, opening_randomness, signer_key) =
        write_and_reread_test_credential();
    let (redemption_context_canonical, redemption_context_hash) =
        longfellow_demo::context::canonicalize_and_hash_redemption_context("https://example.com")
            .expect("canonicalize test redemption context");
    assert_eq!(redemption_context_canonical, "https://example.com");
    let challenge_digest =
        longfellow_demo::context::hash_challenge_text("y-negation-issuer-list-test");
    let verification_time = longfellow_demo::context::verification_time_bytes(now_for_test());

    let unrelated_signing_key =
        lf_credential::keys::generate_issuer_key().expect("generate unrelated test key");
    let unrelated = VerifyingKey::from(&unrelated_signing_key);
    let negated_affine: p256::AffinePoint = -*unrelated.as_affine();
    let negated =
        VerifyingKey::from_affine(negated_affine).expect("negating a valid point stays on-curve");
    let (x, y) = longfellow_demo::context::credential_issuer_pubkey_xy(&unrelated);
    let (negated_x, negated_y) = longfellow_demo::context::credential_issuer_pubkey_xy(&negated);
    assert_eq!(x, negated_x, "negation must not change the X coordinate");
    assert_ne!(y, negated_y, "negation must change the Y coordinate");

    let colliding_anchor_set = vec![unrelated, negated];
    let request = build_prove_request(
        &credential_bytes,
        secret,
        opening_randomness,
        0,
        4,
        redemption_context_hash,
        challenge_digest,
        verification_time,
        &colliding_anchor_set,
        &signer_key,
    );

    let artifact_bytes = longfellow_demo::circuit::load_or_build(&circuit_artifact_path())
        .expect("circuit artifact should already be built by proof_fixture()");
    let mut prover =
        Prover::from_artifact(&artifact_bytes, &CURRENT_ZK_SPEC).expect("build prover");

    let result = prover.prove(&request, TRANSCRIPT_SEED);
    match result {
        Err(ProverError::AnchorSetInvalid(_)) => {}
        Ok(_) => {
            panic!("prove() unexpectedly succeeded with a Y-negation collision in the anchor_set")
        }
        Err(other) => panic!("expected AnchorSetInvalid, got {other:?}"),
    }
}

/// Tests the backend index limit directly.
#[test]
fn index_out_of_range_is_rejected_by_prove_before_producing_a_proof() {
    let _ = proof_fixture();

    let (credential_bytes, secret, opening_randomness, signer_key) =
        write_and_reread_test_credential();
    let (redemption_context_canonical, redemption_context_hash) =
        longfellow_demo::context::canonicalize_and_hash_redemption_context("https://example.com")
            .expect("canonicalize test redemption context");
    assert_eq!(redemption_context_canonical, "https://example.com");
    let challenge_digest = longfellow_demo::context::hash_challenge_text("index-out-of-range-test");
    let verification_time = longfellow_demo::context::verification_time_bytes(now_for_test());

    let anchor_set = fresh_verifying_keys(3);
    let mut request = build_prove_request(
        &credential_bytes,
        secret,
        opening_randomness,
        0,
        31, // the maximum valid n, so validate_n itself passes
        redemption_context_hash,
        challenge_digest,
        verification_time,
        &anchor_set,
        &signer_key,
    );
    // Set directly rather than via a CLI-parsed u8: index=32 is out of range
    // regardless of n.
    request.nf_idx = 32;

    let artifact_bytes = longfellow_demo::circuit::load_or_build(&circuit_artifact_path())
        .expect("circuit artifact should already be built by proof_fixture()");
    let mut prover =
        Prover::from_artifact(&artifact_bytes, &CURRENT_ZK_SPEC).expect("build prover");

    let result = prover.prove(&request, TRANSCRIPT_SEED);
    match result {
        Err(ProverError::NfIdxOutOfRange(32)) => {}
        Ok(_) => panic!("prove() unexpectedly succeeded with index=32"),
        Err(other) => panic!("expected NfIdxOutOfRange(32), got {other:?}"),
    }
}
