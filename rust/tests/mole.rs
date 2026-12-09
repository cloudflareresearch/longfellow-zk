// SPDX-License-Identifier: Apache-2.0

//! End-to-end proofs for both signature schemes.
use longfellow_zk::{
    mldsa::proto::{KeccakBackend, MlDsa44, MlDsa65, MlDsaParams},
    mole::{
        ecdsa, mldsa,
        proto::{nullifier, Statement},
        runtime::{ClientSecret, Credential},
        testcases::{self, Fixture},
    },
    runtime::random::DeterministicRng,
};

type Prove<'a> =
    dyn Fn(&Statement, &Credential, &ClientSecret, u64) -> Result<Vec<u8>, String> + 'a;
type Verify<'a> = dyn Fn(&Statement, &[u8]) -> Result<(), String> + 'a;

/// `statement` has 3 Anchors, the last of which issued `fixture`.
/// `outsider` is a public key not in the Anchor set.
fn exercise(
    statement: &Statement,
    fixture: &Fixture,
    outsider: Vec<u8>,
    prove: &Prove<'_>,
    verify: &Verify<'_>,
) {
    let credential = &fixture.credential;
    let client = &fixture.client;
    let proof = prove(statement, credential, client, 7).unwrap();
    verify(statement, &proof).unwrap();
    println!(
        "MSO bytes: {}, proof bytes: {}",
        credential.mso.len(),
        proof.len()
    );

    // Changing a public input fails verification.
    let mut s = statement.clone();
    s.challenge[0] ^= 1;
    assert!(verify(&s, &proof).is_err());
    let mut s = statement.clone();
    s.nullifier = nullifier(&client.secret, &s.context_hash, 1);
    assert!(verify(&s, &proof).is_err());
    let mut s = statement.clone();
    s.anchors.truncate(2);
    assert!(verify(&s, &proof).is_err());
    let mut s = statement.clone();
    s.now = *b"2031-01-01T00:00:00Z";
    assert!(verify(&s, &proof).is_err());
    let mut bad = proof.clone();
    let mid = bad.len() / 2;
    bad[mid] ^= 1;
    assert!(verify(statement, &bad).is_err());

    // The prover rejects an Anchor set without the issuer.
    let mut s = statement.clone();
    s.anchors = vec![outsider];
    assert!(prove(&s, credential, client, 8).is_err());

    // Invalid witnesses produce proofs that fail verification.
    let rejects = |s: &Statement, client: &ClientSecret| {
        prove(s, credential, client, 9).map_or(true, |proof| verify(s, &proof).is_err())
    };
    let mut expired = statement.clone();
    expired.now = *b"2030-01-01T00:00:01Z";
    assert!(rejects(&expired, client));
    let mut early = statement.clone();
    early.now = *b"2019-12-31T23:59:59Z";
    assert!(rejects(&early, client));
    // Wrong secret.
    let other = ClientSecret {
        secret: [0x77; 32],
        ..client.clone()
    };
    let mut s = statement.clone();
    s.nullifier = nullifier(&other.secret, &s.context_hash, 0);
    assert!(rejects(&s, &other));
    // Wrong opening.
    let other = ClientSecret {
        opening: [0x77; 32],
        ..client.clone()
    };
    assert!(rejects(statement, &other));
}

fn exercise_mldsa<P: MlDsaParams>(backend: KeccakBackend) {
    let c = mldsa::development_provider::compile::<P>(backend).unwrap();
    let p = testcases::mldsa::presentation::<P>(3);
    let outsider = testcases::mldsa::SigningKey::<P>::from_seed(&[0xee; 32]).public_key;
    exercise(
        &p.statement,
        &p.fixture,
        outsider,
        &|s, credential, client, seed| {
            mldsa::runtime::prove::<P>(&c, s, credential, client, &mut DeterministicRng::new(seed))
        },
        &|s, proof| mldsa::runtime::verify::<P>(&c, s, proof),
    );
}

#[test]
fn mole_ecdsa() {
    let c = ecdsa::development_provider::compile().unwrap();
    let p = testcases::ecdsa::presentation(3);
    let outsider = testcases::ecdsa::SigningKey::from_seed(&[0xee; 32]).public_key;
    exercise(
        &p.statement,
        &p.fixture,
        outsider,
        &|s, credential, client, seed| {
            ecdsa::runtime::prove(&c, s, credential, client, &mut DeterministicRng::new(seed))
        },
        &|s, proof| ecdsa::runtime::verify(&c, s, proof),
    );

    // An Anchor that is not a point on P-256 is rejected.
    let mut s = p.statement.clone();
    s.anchors[0][64] ^= 1;
    let proof = ecdsa::runtime::prove(
        &c,
        &p.statement,
        &p.fixture.credential,
        &p.fixture.client,
        &mut DeterministicRng::new(10),
    )
    .unwrap();
    assert!(ecdsa::runtime::verify(&c, &s, &proof).is_err());
}

#[test]
fn mole_mldsa44_permutations() {
    exercise_mldsa::<MlDsa44>(KeccakBackend::Permutations);
}

#[test]
fn mole_mldsa65_permutations() {
    exercise_mldsa::<MlDsa65>(KeccakBackend::Permutations);
}

#[test]
fn mole_mldsa44_scalar() {
    exercise_mldsa::<MlDsa44>(KeccakBackend::Scalar);
}
