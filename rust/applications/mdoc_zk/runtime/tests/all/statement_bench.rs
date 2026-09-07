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

//! Tests for the statement benchmark circuits.

use core_algebra::{Nat, SupportsNatConversions};
use mdoc_zk_circuits::{cbor::mdoc::ParsedMdoc, parse_test_data};
use mdoc_zk_runtime::statement_bench::{
    deserialize_hash_circuit, deserialize_sig_circuit, digest_bytes_le, prove_hash_standalone,
    prove_sig_standalone, push_input_hash, push_input_sig, push_witness_hash, push_witness_sig,
    run_statement_prover, run_statement_prover_timed, run_statement_verifier,
    verify_hash_standalone, verify_sig_standalone, CompiledCircuitInfo, StatementCircuits,
};
use runtime_algebra::{
    fp2::Fp2Field,
    gf2_128::Gf2_128Field,
    lch14_reed_solomon::Lch14InterpolatorFactory,
    p256::{P256Element, P256Field, P256Subfield},
    reed_solomon::FftInterpolatorFactory,
    secp256r1::Secp256r1,
    subfield::BinarySubfield,
    Q256Field, RuntimeNat, SupportsFFT,
};
use runtime_random::{DeterministicRng, RandomEngine, Transcript};
use runtime_zk::{common::ZkContext, ZkProver};

fn flip_nat_bit(nat: &RuntimeNat<4>) -> RuntimeNat<4> {
    let mut bytes = nat.to_bytes_le();
    bytes[0] ^= 0x01;
    RuntimeNat::<4>::from_bytes_le(&bytes)
}

fn check_compiled_circuits(circuits: &StatementCircuits) {
    let all: [&CompiledCircuitInfo; 4] = [
        &circuits.sig_with_mac,
        &circuits.sig_without_mac,
        &circuits.hash_with_mac,
        &circuits.hash_without_mac,
    ];
    for info in all {
        assert!(info.n_layers > 0, "{}: expected GKR layers", info.name);
        assert!(info.gkr_terms > 0, "{}: expected GKR terms", info.name);
        assert!(
            info.n_witnesses > 0,
            "{}: expected Ligero witnesses",
            info.name
        );
        assert!(
            info.ligero_constraints > 0,
            "{}: expected Ligero constraints",
            info.name
        );
        assert!(
            info.block_enc > 0,
            "{}: expected nonzero block_enc",
            info.name
        );
        assert_eq!(
            info.id_hex.len(),
            64,
            "{}: circuit ID must be 32 bytes",
            info.name
        );
    }

    assert_ne!(
        circuits.sig_with_mac.id_hex, circuits.sig_without_mac.id_hex,
        "with/without MAC signature circuits must have different IDs"
    );
    assert_ne!(
        circuits.hash_with_mac.id_hex, circuits.hash_without_mac.id_hex,
        "with/without MAC hash circuits must have different IDs"
    );
    assert!(
        circuits.sig_with_mac.n_witnesses > circuits.sig_without_mac.n_witnesses,
        "the MAC binding must add signature-circuit witnesses"
    );
    assert!(
        circuits.hash_with_mac.n_witnesses > circuits.hash_without_mac.n_witnesses,
        "the MAC binding must add hash-circuit witnesses"
    );
}

fn check_honest_shared_mac_pair(
    circuits: &StatementCircuits,
    issuer_pk: (P256Element, P256Element),
    parsed: &ParsedMdoc<RuntimeNat<4>>,
    now: &str,
    transcript: &[u8],
) -> Vec<u8> {
    let mut rng = DeterministicRng::new(1);
    let (proof, timing) = run_statement_prover_timed(
        &circuits.hash_with_mac.bytes,
        circuits.hash_with_mac.config,
        &circuits.sig_with_mac.bytes,
        circuits.sig_with_mac.config,
        issuer_pk,
        parsed,
        now,
        transcript,
        &mut rng,
    )
    .expect("honest statement proof must succeed");
    assert!(!proof.is_empty(), "proof must not be empty");

    let sizes = timing.sizes;
    assert_eq!(sizes.mac_tag_bytes, 32, "MAC tag must be 32 bytes");
    assert_eq!(
        sizes.hash_commitment_bytes, 32,
        "hash commitment root must be 32 bytes"
    );
    assert_eq!(
        sizes.sig_commitment_bytes, 32,
        "signature commitment root must be 32 bytes"
    );
    assert!(
        sizes.hash_transcript_bytes > 0 && sizes.hash_ligero_bytes > 0,
        "hash proof must carry a nonempty transcript and Ligero proof"
    );
    assert!(
        sizes.sig_transcript_bytes > 0 && sizes.sig_ligero_bytes > 0,
        "signature proof must carry a nonempty transcript and Ligero proof"
    );
    assert_eq!(
        sizes.total(),
        proof.len(),
        "size breakdown must sum to the serialized proof length"
    );

    run_statement_verifier(
        &circuits.hash_with_mac.bytes,
        circuits.hash_with_mac.config,
        &circuits.sig_with_mac.bytes,
        circuits.sig_with_mac.config,
        issuer_pk,
        now,
        transcript,
        &proof,
    )
    .expect("honest statement proof must verify");

    proof
}

fn check_standalone_without_mac(
    circuits: &StatementCircuits,
    issuer_pk: (P256Element, P256Element),
    parsed: &ParsedMdoc<RuntimeNat<4>>,
    now: &str,
    transcript: &[u8],
) {
    let gf2 = Gf2_128Field::new();
    let digest = digest_bytes_le(&parsed.issuer_sig_digest);

    let witness_hash = push_witness_hash(&gf2, parsed, None);
    let mut rng_hash = DeterministicRng::new(2);
    let (proof_hash, tag_hash, _elapsed_hash) = prove_hash_standalone(
        &circuits.hash_without_mac.bytes,
        circuits.hash_without_mac.config,
        witness_hash,
        now,
        &digest,
        None,
        transcript,
        &mut rng_hash,
    )
    .expect("standalone hash-without-mac proof must succeed");
    assert!(
        tag_hash.is_none(),
        "the MAC-free variant must not produce a tag"
    );
    verify_hash_standalone(
        &circuits.hash_without_mac.bytes,
        circuits.hash_without_mac.config,
        &proof_hash,
        now,
        tag_hash,
        transcript,
    )
    .expect("standalone hash-without-mac proof must verify");

    let p256 = P256Field::new();
    let q256 = Q256Field::new();
    let secp256r1 = Secp256r1::new(&p256);
    let witness_sig = push_witness_sig(&p256, &q256, &secp256r1, &issuer_pk, parsed, None);
    let mut rng_sig = DeterministicRng::new(3);
    let (proof_sig, tag_sig, _elapsed_sig) = prove_sig_standalone(
        &circuits.sig_without_mac.bytes,
        circuits.sig_without_mac.config,
        witness_sig,
        issuer_pk,
        &digest,
        None,
        transcript,
        &mut rng_sig,
    )
    .expect("standalone signature-without-mac proof must succeed");
    assert!(
        tag_sig.is_none(),
        "the MAC-free variant must not produce a tag"
    );
    verify_sig_standalone(
        &circuits.sig_without_mac.bytes,
        circuits.sig_without_mac.config,
        &proof_sig,
        issuer_pk,
        tag_sig,
        transcript,
    )
    .expect("standalone signature-without-mac proof must verify");
}

fn check_standalone_with_mac(
    circuits: &StatementCircuits,
    issuer_pk: (P256Element, P256Element),
    parsed: &ParsedMdoc<RuntimeNat<4>>,
    now: &str,
    transcript: &[u8],
) {
    let digest = digest_bytes_le(&parsed.issuer_sig_digest);

    let gf2 = Gf2_128Field::new();
    let mut rng_hash = DeterministicRng::new(9);
    let mac_ap_hash = mdoc_zk_runtime::generate_mac_ap(&mut rng_hash)[0];
    let witness_hash = push_witness_hash(&gf2, parsed, Some(mac_ap_hash));
    let (proof_hash, tag_hash, _elapsed_hash) = prove_hash_standalone(
        &circuits.hash_with_mac.bytes,
        circuits.hash_with_mac.config,
        witness_hash,
        now,
        &digest,
        Some(mac_ap_hash),
        transcript,
        &mut rng_hash,
    )
    .expect("standalone hash-with-mac proof must succeed");
    assert!(
        tag_hash.is_some(),
        "the with-MAC variant must produce a tag"
    );
    verify_hash_standalone(
        &circuits.hash_with_mac.bytes,
        circuits.hash_with_mac.config,
        &proof_hash,
        now,
        tag_hash,
        transcript,
    )
    .expect("standalone hash-with-mac proof must verify");

    let p256 = P256Field::new();
    let q256 = Q256Field::new();
    let secp256r1 = Secp256r1::new(&p256);
    let mut rng_sig = DeterministicRng::new(10);
    let mac_ap_sig = mdoc_zk_runtime::generate_mac_ap(&mut rng_sig)[0];
    let witness_sig = push_witness_sig(
        &p256,
        &q256,
        &secp256r1,
        &issuer_pk,
        parsed,
        Some(mac_ap_sig),
    );
    let (proof_sig, tag_sig, _elapsed_sig) = prove_sig_standalone(
        &circuits.sig_with_mac.bytes,
        circuits.sig_with_mac.config,
        witness_sig,
        issuer_pk,
        &digest,
        Some(mac_ap_sig),
        transcript,
        &mut rng_sig,
    )
    .expect("standalone signature-with-mac proof must succeed");
    assert!(tag_sig.is_some(), "the with-MAC variant must produce a tag");
    verify_sig_standalone(
        &circuits.sig_with_mac.bytes,
        circuits.sig_with_mac.config,
        &proof_sig,
        issuer_pk,
        tag_sig,
        transcript,
    )
    .expect("standalone signature-with-mac proof must verify");
}

fn check_standalone_without_mac_corrupted(
    circuits: &StatementCircuits,
    issuer_pk: (P256Element, P256Element),
    parsed: &ParsedMdoc<RuntimeNat<4>>,
    transcript: &[u8],
) {
    let gf2 = Gf2_128Field::new();
    let digest = digest_bytes_le(&parsed.issuer_sig_digest);

    let witness_hash_premature = push_witness_hash(&gf2, parsed, None);
    let mut rng_hash_premature = DeterministicRng::new(4);
    let result_premature = prove_hash_standalone(
        &circuits.hash_without_mac.bytes,
        circuits.hash_without_mac.config,
        witness_hash_premature,
        "1999-01-01T00:00:00Z",
        &digest,
        None,
        transcript,
        &mut rng_hash_premature,
    );
    assert!(
        result_premature.is_err(),
        "hash-without-mac must reject a not-yet-valid window (now before validFrom)"
    );

    let witness_hash_expired = push_witness_hash(&gf2, parsed, None);
    let mut rng_hash_expired = DeterministicRng::new(11);
    let result_expired = prove_hash_standalone(
        &circuits.hash_without_mac.bytes,
        circuits.hash_without_mac.config,
        witness_hash_expired,
        "2999-12-31T23:59:59Z",
        &digest,
        None,
        transcript,
        &mut rng_hash_expired,
    );
    assert!(
        result_expired.is_err(),
        "hash-without-mac must reject an expired window (now after validUntil)"
    );

    let mut bad_parsed = parsed.clone();
    bad_parsed.issuer_sig_r = flip_nat_bit(&bad_parsed.issuer_sig_r);
    let p256 = P256Field::new();
    let q256 = Q256Field::new();
    let secp256r1 = Secp256r1::new(&p256);
    let witness_sig = push_witness_sig(&p256, &q256, &secp256r1, &issuer_pk, &bad_parsed, None);
    let mut rng_sig = DeterministicRng::new(5);
    let result_sig = prove_sig_standalone(
        &circuits.sig_without_mac.bytes,
        circuits.sig_without_mac.config,
        witness_sig,
        issuer_pk,
        &digest,
        None,
        transcript,
        &mut rng_sig,
    );
    assert!(
        result_sig.is_err(),
        "signature-without-mac must reject a corrupted signature"
    );
}

fn check_tampering_rejected(
    circuits: &StatementCircuits,
    issuer_pk: (P256Element, P256Element),
    now: &str,
    transcript: &[u8],
    honest_proof: &[u8],
) {
    let verify = |ts: &[u8], proof: &[u8]| {
        run_statement_verifier(
            &circuits.hash_with_mac.bytes,
            circuits.hash_with_mac.config,
            &circuits.sig_with_mac.bytes,
            circuits.sig_with_mac.config,
            issuer_pk,
            now,
            ts,
            proof,
        )
    };

    let mut bad_tag = honest_proof.to_vec();
    bad_tag[0] ^= 0xFF;
    assert!(
        verify(transcript, &bad_tag).is_err(),
        "a tampered MAC tag must be rejected"
    );

    let mut bad_transcript = transcript.to_vec();
    if bad_transcript.is_empty() {
        bad_transcript.push(0xAA);
    } else {
        bad_transcript[0] ^= 0xFF;
    }
    assert!(
        verify(&bad_transcript, honest_proof).is_err(),
        "a tampered transcript (and thus MAC challenge) must be rejected"
    );

    let mut bit_flipped = honest_proof.to_vec();
    let idx = bit_flipped.len() - 10;
    bit_flipped[idx] ^= 0xFF;
    assert!(
        verify(transcript, &bit_flipped).is_err(),
        "a bit-flipped proof must be rejected"
    );

    let mut extended = honest_proof.to_vec();
    extended.extend_from_slice(&[0xAA; 16]);
    assert!(
        verify(transcript, &extended).is_err(),
        "trailing garbage in the proof must be rejected"
    );
}

fn check_invalid_validity_window_rejected(
    circuits: &StatementCircuits,
    issuer_pk: (P256Element, P256Element),
    parsed: &ParsedMdoc<RuntimeNat<4>>,
    transcript: &[u8],
) {
    let bad_now = "1999-01-01T00:00:00Z";
    let mut rng = DeterministicRng::new(6);
    let result = run_statement_prover(
        &circuits.hash_with_mac.bytes,
        circuits.hash_with_mac.config,
        &circuits.sig_with_mac.bytes,
        circuits.sig_with_mac.config,
        issuer_pk,
        parsed,
        bad_now,
        transcript,
        &mut rng,
    );
    assert!(
        result.is_err(),
        "a not-yet-valid window (now before validFrom) must be rejected while proving"
    );
}

fn check_invalid_expired_window_rejected(
    circuits: &StatementCircuits,
    issuer_pk: (P256Element, P256Element),
    parsed: &ParsedMdoc<RuntimeNat<4>>,
    transcript: &[u8],
) {
    let bad_now = "2999-12-31T23:59:59Z";
    let mut rng = DeterministicRng::new(12);
    let result = run_statement_prover(
        &circuits.hash_with_mac.bytes,
        circuits.hash_with_mac.config,
        &circuits.sig_with_mac.bytes,
        circuits.sig_with_mac.config,
        issuer_pk,
        parsed,
        bad_now,
        transcript,
        &mut rng,
    );
    assert!(
        result.is_err(),
        "an expired window (now after validUntil) must be rejected while proving"
    );
}

fn check_invalid_signature_rejected(
    circuits: &StatementCircuits,
    issuer_pk: (P256Element, P256Element),
    parsed: &ParsedMdoc<RuntimeNat<4>>,
    now: &str,
    transcript: &[u8],
) {
    let mut bad_parsed = parsed.clone();
    bad_parsed.issuer_sig_s = flip_nat_bit(&bad_parsed.issuer_sig_s);

    let mut rng = DeterministicRng::new(7);
    let result = run_statement_prover(
        &circuits.hash_with_mac.bytes,
        circuits.hash_with_mac.config,
        &circuits.sig_with_mac.bytes,
        circuits.sig_with_mac.config,
        issuer_pk,
        &bad_parsed,
        now,
        transcript,
        &mut rng,
    );
    assert!(
        result.is_err(),
        "an invalid issuer signature must be rejected while proving"
    );
}

fn check_cross_circuit_digest_mismatch_rejected(
    circuits: &StatementCircuits,
    issuer_pk: (P256Element, P256Element),
    parsed: &ParsedMdoc<RuntimeNat<4>>,
    now: &str,
    transcript: &[u8],
) {
    let (_, other_parsed, _) =
        parse_test_data::<4, RuntimeNat<4>>(&mdoc_zk_testcases::vectors::PLUS_18_MDOC_1);
    assert_ne!(
        parsed.issuer_sig_digest.to_bytes_le(),
        other_parsed.issuer_sig_digest.to_bytes_le(),
        "test vectors must carry different MSO digests for this test to be meaningful"
    );

    let p256 = P256Field::new();
    let gf2 = Gf2_128Field::new();
    let q256 = Q256Field::new();
    let secp256r1 = Secp256r1::new(&p256);

    let mut rng = DeterministicRng::new(8);
    let mac_ap = mdoc_zk_runtime::generate_mac_ap(&mut rng)[0];

    // Hash uses D2; signature and tag use D1.
    let witness_hash = push_witness_hash(&gf2, &other_parsed, Some(mac_ap));
    let witness_sig = push_witness_sig(&p256, &q256, &secp256r1, &issuer_pk, parsed, Some(mac_ap));

    let sf_hash = BinarySubfield::new(&core_algebra::proto::GF2_16_BASIS_V1);
    let make_interpolator_hash = Lch14InterpolatorFactory::new(&gf2, &sf_hash);
    let ctx_hash = ZkContext {
        f: &gf2,
        make_interpolator: &make_interpolator_hash,
    };
    let p256_2 = Fp2Field::new(&p256);
    let sf_sig = P256Subfield::new(&p256);
    let make_interpolator_sig =
        FftInterpolatorFactory::new(&p256, &p256_2, p256_2.omega(), p256_2.omega_order());
    let ctx_sig = ZkContext {
        f: &p256,
        make_interpolator: &make_interpolator_sig,
    };

    let mut tp = Transcript::new(transcript);
    let c_hash = deserialize_hash_circuit(&circuits.hash_with_mac.bytes, &gf2).unwrap();
    let prover_hash = ZkProver::<2, _>::new(c_hash, circuits.hash_with_mac.config);
    let (commit_hash, _) =
        prover_hash.commit(&witness_hash, &ctx_hash, &mut tp, &mut rng, &sf_hash);

    let c_sig = deserialize_sig_circuit(&circuits.sig_with_mac.bytes, &p256).unwrap();
    let prover_sig = ZkProver::<4, _>::new(c_sig, circuits.sig_with_mac.config);
    let (commit_sig, _) = prover_sig.commit(&witness_sig, &ctx_sig, &mut tp, &mut rng, &sf_sig);

    // Derive the challenge after both commitments.
    let av = tp.u128();
    let tag = circuits_mac_gf128::concrete::compute_tag(
        &digest_bytes_le(&parsed.issuer_sig_digest),
        av,
        &mac_ap,
    );

    let hash_pub = push_input_hash(&gf2, now.as_bytes(), Some((tag, av)));
    let sig_pub = push_input_sig(&p256, issuer_pk, Some((tag, av)));

    let hash_prove_result =
        prover_hash.prove(hash_pub, witness_hash, &commit_hash, &mut tp, &ctx_hash);
    assert!(
        hash_prove_result.is_err(),
        "the hash circuit must reject the MAC binding for a mismatched digest"
    );

    let sig_prove_result = prover_sig.prove(sig_pub, witness_sig, &commit_sig, &mut tp, &ctx_sig);
    assert!(
        sig_prove_result.is_ok(),
        "the signature circuit's own digest is internally consistent and should still prove"
    );
}

#[test]
fn test_statement_bench() {
    let (issuer_pk_nat, parsed, now) =
        parse_test_data::<4, RuntimeNat<4>>(&mdoc_zk_testcases::vectors::PLUS_18_MDOC_2);
    let transcript = mdoc_zk_testcases::vectors::PLUS_18_MDOC_2.transcript;
    let p256 = P256Field::new();
    let issuer_pk = (
        p256.reduce_nat(&issuer_pk_nat.0),
        p256.reduce_nat(&issuer_pk_nat.1),
    );

    let circuits = mdoc_zk_runtime::statement_bench::compile_statement_circuits();
    check_compiled_circuits(&circuits);

    let honest_proof = check_honest_shared_mac_pair(&circuits, issuer_pk, &parsed, now, transcript);
    check_standalone_without_mac(&circuits, issuer_pk, &parsed, now, transcript);
    check_standalone_with_mac(&circuits, issuer_pk, &parsed, now, transcript);
    check_standalone_without_mac_corrupted(&circuits, issuer_pk, &parsed, transcript);
    check_tampering_rejected(&circuits, issuer_pk, now, transcript, &honest_proof);
    check_invalid_validity_window_rejected(&circuits, issuer_pk, &parsed, transcript);
    check_invalid_expired_window_rejected(&circuits, issuer_pk, &parsed, transcript);
    check_invalid_signature_rejected(&circuits, issuer_pk, &parsed, now, transcript);
    check_cross_circuit_digest_mismatch_rejected(&circuits, issuer_pk, &parsed, now, transcript);
}
