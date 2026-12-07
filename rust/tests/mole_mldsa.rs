// SPDX-License-Identifier: Apache-2.0

//! End-to-end proofs.
use longfellow_zk::{
    mldsa::proto::{KeccakBackend, MlDsa44, MlDsa65, MlDsaParams},
    mole::{
        development_provider::compile,
        proto::{nullifier, Statement},
        runtime::{prove, verify, ClientSecret},
        testcases::{presentation, SigningKey},
    },
    runtime::random::DeterministicRng,
};

fn exercise<P: MlDsaParams>(backend: KeccakBackend) {
    let c = compile::<P>(backend).unwrap();
    let p = presentation::<P>(3);
    let credential = &p.fixture.credential;
    let client = &p.fixture.client;
    let proof = prove::<P>(
        &c,
        &p.statement,
        credential,
        client,
        &mut DeterministicRng::new(7),
    )
    .unwrap();
    verify::<P>(&c, &p.statement, &proof).unwrap();
    println!("MSO bytes: {}, proof bytes: {}", credential.mso.len(), proof.len());

    // Changing a public input fails verification.
    let mut s = p.statement.clone();
    s.challenge[0] ^= 1;
    assert!(verify::<P>(&c, &s, &proof).is_err());
    let mut s = p.statement.clone();
    s.nullifier = nullifier(&client.secret, &s.context_hash, 1);
    assert!(verify::<P>(&c, &s, &proof).is_err());
    let mut s = p.statement.clone();
    s.anchors.truncate(2);
    assert!(verify::<P>(&c, &s, &proof).is_err());
    let mut s = p.statement.clone();
    s.now = *b"2031-01-01T00:00:00Z";
    assert!(verify::<P>(&c, &s, &proof).is_err());
    let mut bad = proof.clone();
    let mid = bad.len() / 2;
    bad[mid] ^= 1;
    assert!(verify::<P>(&c, &p.statement, &bad).is_err());

    // The prover rejects an Anchor set without the issuer.
    let mut s = p.statement.clone();
    s.anchors = vec![SigningKey::<P>::from_seed(&[0xee; 32]).public_key];
    assert!(prove::<P>(&c, &s, credential, client, &mut DeterministicRng::new(8)).is_err());

    // Invalid witnesses produce proofs that fail verification.
    let rejects = |s: &Statement, client: &ClientSecret| {
        prove::<P>(&c, s, credential, client, &mut DeterministicRng::new(9))
            .map_or(true, |proof| verify::<P>(&c, s, &proof).is_err())
    };
    let mut expired = p.statement.clone();
    expired.now = *b"2030-01-01T00:00:01Z";
    assert!(rejects(&expired, client));
    let mut early = p.statement.clone();
    early.now = *b"2019-12-31T23:59:59Z";
    assert!(rejects(&early, client));
    // Wrong secret.
    let other = ClientSecret {
        secret: [0x77; 32],
        ..client.clone()
    };
    let mut s = p.statement.clone();
    s.nullifier = nullifier(&other.secret, &s.context_hash, 0);
    assert!(rejects(&s, &other));
    // Wrong opening.
    let other = ClientSecret {
        opening: [0x77; 32],
        ..client.clone()
    };
    assert!(rejects(&p.statement, &other));
}

#[test]
fn mole_mldsa44_permutations() {
    exercise::<MlDsa44>(KeccakBackend::Permutations);
}

#[test]
fn mole_mldsa65_permutations() {
    exercise::<MlDsa65>(KeccakBackend::Permutations);
}

#[test]
fn mole_mldsa44_scalar() {
    exercise::<MlDsa44>(KeccakBackend::Scalar);
}
