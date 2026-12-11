// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

use lf_credential::keys::{
    generate_issuer_key, key_id, marshal_issuer_key_pkcs8_pem, marshal_public_key_pem,
    parse_issuer_key_pem, parse_public_key_pem,
};
use p256::ecdsa::VerifyingKey;
#[test]
fn generated_key_round_trips_through_pkcs8() {
    let key = generate_issuer_key().unwrap();
    let pem = marshal_issuer_key_pkcs8_pem(&key).unwrap();
    let parsed = parse_issuer_key_pem(&pem).unwrap();
    assert_eq!(key.to_bytes(), parsed.to_bytes());
}

#[test]
fn parses_sec1_pem() {
    let sec1_pem = "-----BEGIN EC PRIVATE KEY-----\nMHcCAQEEIP9dfkphaQQKeVOrBSAbypzAPrd66SZp/TtmXsFd6yuCoAoGCCqGSM49\nAwEHoUQDQgAERYhwuqwtLcRCUuBYboh763eADmVG4YnREi3s7QykSDS1DdKCaSVS\nvG6VCCxDEdsHaVUfrzkYi0cCWVev3LQsBA==\n-----END EC PRIVATE KEY-----\n";
    assert!(parse_issuer_key_pem(sec1_pem).is_ok());
}

#[test]
fn rejects_garbage_pem() {
    assert!(parse_issuer_key_pem("not a pem file").is_err());
}

#[test]
fn rejects_pkcs8_key_on_a_different_curve() {
    let p384_pem = "-----BEGIN PRIVATE KEY-----\nMIG2AgEAMBAGByqGSM49AgEGBSuBBAAiBIGeMIGbAgEBBDAqct9eSPQvaMAT7LrR\nfuQQnE22CrLJFQhohIVE2z+x/mTwPq42hsTDiv/d+02N/KmhZANiAARPvXWRD7jJ\njPmR03ZOtMSqbyG1hI5NfuiNf9NYYVQ+/cHYbOUIhem+cyKIZupY+03LeAe4mxgc\nUgn1eJFh5bx2on3YsFvLTSFdCu22jZNe45EqamhcK4LLIyDQ+DLvz5k=\n-----END PRIVATE KEY-----\n";
    assert!(parse_issuer_key_pem(p384_pem).is_err());
}

#[test]
fn rejects_wrong_block_type_for_private_key() {
    let key = generate_issuer_key().unwrap();
    let pub_pem = marshal_public_key_pem(&VerifyingKey::from(&key)).unwrap();
    assert!(parse_issuer_key_pem(&pub_pem).is_err());
}

#[test]
fn rejects_wrong_block_type_for_public_key() {
    let key = generate_issuer_key().unwrap();
    let priv_pem = marshal_issuer_key_pkcs8_pem(&key).unwrap();
    assert!(parse_public_key_pem(&priv_pem).is_err());
}

#[test]
fn public_key_round_trips_through_pkix_pem() {
    let key = generate_issuer_key().unwrap();
    let verifying = VerifyingKey::from(&key);
    let pem = marshal_public_key_pem(&verifying).unwrap();
    let parsed = parse_public_key_pem(&pem).unwrap();
    assert_eq!(verifying, parsed);
}

#[test]
fn key_id_is_stable_and_distinct() {
    let a = generate_issuer_key().unwrap();
    let b = generate_issuer_key().unwrap();
    let id_a1 = key_id(&VerifyingKey::from(&a));
    let id_a2 = key_id(&VerifyingKey::from(&a));
    assert_eq!(id_a1, id_a2, "KeyID must be stable across calls");
    assert_ne!(
        id_a1,
        key_id(&VerifyingKey::from(&b)),
        "two distinct keys produced the same KeyID"
    );
}
