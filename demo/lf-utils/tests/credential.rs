// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

use ciborium::Value;
use getrandom::SysRng;
use lf_credential::cbor::{self, canonical_map};
use lf_credential::cose;
use lf_credential::credential::{issue, parse, verify, IssueParams};
use lf_credential::mso::{self, ValidityInfo};
use p256::ecdsa::{SigningKey, VerifyingKey};
use p256::elliptic_curve::Generate;
use sha2::{Digest, Sha256};

fn test_issuer_key() -> SigningKey {
    SigningKey::try_generate_from_rng(&mut SysRng).unwrap()
}

fn test_params(issuer_key: &SigningKey, commitment: [u8; 32]) -> IssueParams<'_> {
    IssueParams {
        commitment,
        issuer_key,
        signed: lf_credential::time::parse_rfc3339_utc("2026-01-01T00:00:00Z").unwrap(),
        valid_from: lf_credential::time::parse_rfc3339_utc("2026-01-01T00:00:00Z").unwrap(),
        valid_until: lf_credential::time::parse_rfc3339_utc("2027-01-01T00:00:00Z").unwrap(),
    }
}

/// Builds a signed credential around a custom item.
fn build_credential_for_test(issuer_key: &SigningKey, tagged_item: Value) -> Vec<u8> {
    let tagged_item_bytes = cbor::encode(&tagged_item).unwrap();
    let item_digest: [u8; 32] = Sha256::digest(&tagged_item_bytes).into();
    let validity = ValidityInfo {
        signed: lf_credential::time::parse_rfc3339_utc("2026-01-01T00:00:00Z").unwrap(),
        valid_from: lf_credential::time::parse_rfc3339_utc("2026-01-01T00:00:00Z").unwrap(),
        valid_until: lf_credential::time::parse_rfc3339_utc("2027-01-01T00:00:00Z").unwrap(),
    };
    let mso_bytes = cbor::encode(&mso::build_mso(&item_digest, &validity).unwrap()).unwrap();
    let tagged_mso_bytes = cbor::encode(&cbor::tag24(mso_bytes)).unwrap();
    let issuer_auth = cose::sign_mso(issuer_key, &tagged_mso_bytes).unwrap();

    let issuer_signed = canonical_map(vec![
        (Value::from("issuerAuth"), issuer_auth),
        (
            Value::from("nameSpaces"),
            canonical_map(vec![(
                Value::from(mso::NAMESPACE),
                Value::Array(vec![tagged_item]),
            )])
            .unwrap(),
        ),
    ])
    .unwrap();
    let issuer_signed_bytes = cbor::encode(&issuer_signed).unwrap();
    let envelope = canonical_map(vec![
        (Value::from(0u64), Value::from(mso::PROFILE)),
        (Value::from(1u64), Value::from(mso::DOC_TYPE)),
        (Value::from(2u64), cbor::tag24(issuer_signed_bytes)),
    ])
    .unwrap();
    cbor::encode(&envelope).unwrap()
}

#[test]
fn issue_parse_verify_round_trip() {
    let issuer_key = test_issuer_key();
    let mut commitment = [0u8; 32];
    for (i, b) in commitment.iter_mut().enumerate() {
        *b = i as u8;
    }
    let params = test_params(&issuer_key, commitment);
    let res = issue(&params).unwrap();

    let parsed = parse(&res.credential_cbor).unwrap();
    assert_eq!(parsed.profile, mso::PROFILE);
    assert_eq!(parsed.doc_type, mso::DOC_TYPE);
    assert_eq!(parsed.namespace, mso::NAMESPACE);
    assert_eq!(parsed.element_identifier, mso::ELEMENT_IDENTIFIER);
    assert_eq!(parsed.element_value, commitment);
    assert_eq!(parsed.item_random.len(), mso::ISSUER_RANDOM_LEN);
    assert_eq!(parsed.item_random, res.item_random);
    assert_eq!(parsed.valid_from, params.valid_from);
    assert_eq!(parsed.valid_until, params.valid_until);

    let report = verify(&res.credential_cbor, &res.issuer_public_key);
    assert!(report.ok(), "verify reported failures: {:?}", report.errors);
}

#[test]
fn issue_random_is_fresh_per_item() {
    let issuer_key = test_issuer_key();
    let commitment = [0u8; 32];
    let res1 = issue(&test_params(&issuer_key, commitment)).unwrap();
    let res2 = issue(&test_params(&issuer_key, commitment)).unwrap();
    assert_ne!(res1.item_random, res2.item_random);
}

#[test]
fn issue_rejects_inverted_validity() {
    let issuer_key = test_issuer_key();
    let mut params = test_params(&issuer_key, [0u8; 32]);
    std::mem::swap(&mut params.valid_from, &mut params.valid_until);
    assert!(issue(&params).is_err());
}

#[test]
fn verify_rejects_wrong_issuer_key() {
    let issuer_key = test_issuer_key();
    let res = issue(&test_params(&issuer_key, [0u8; 32])).unwrap();
    let other = VerifyingKey::from(&test_issuer_key());
    let report = verify(&res.credential_cbor, &other);
    assert!(!report.ok());
    assert!(!report.signature_ok);
}

#[test]
fn verify_rejects_modified_digest_table_entry() {
    let issuer_key = test_issuer_key();
    let res = issue(&test_params(&issuer_key, [0u8; 32])).unwrap();

    let envelope = cbor::decode_exact(&res.credential_cbor).unwrap();
    let issuer_signed_bytes =
        cbor::untag24(cbor::map_get(&envelope, &Value::from(2u64)).unwrap()).unwrap();
    let issuer_signed = cbor::decode_exact(&issuer_signed_bytes).unwrap();
    let issuer_auth = cbor::map_get_text(&issuer_signed, "issuerAuth").unwrap();
    let dec = cose::decode_cose_sign1(issuer_auth).unwrap();
    let tagged_mso_value = cbor::decode_exact(&dec.payload).unwrap();
    let mso_bytes = cbor::untag24(&tagged_mso_value).unwrap();
    let mut mso_value = cbor::decode_exact(&mso_bytes).unwrap();

    let Value::Map(mso_pairs) = &mut mso_value else {
        panic!()
    };
    for (k, v) in mso_pairs.iter_mut() {
        if k.as_text() == Some("valueDigests") {
            let Value::Map(ns_pairs) = v else { panic!() };
            let Value::Map(digest_pairs) = &mut ns_pairs[0].1 else {
                panic!()
            };
            let Value::Bytes(digest_bytes) = &mut digest_pairs[0].1 else {
                panic!()
            };
            digest_bytes[0] ^= 0xFF;
        }
    }
    let new_tagged_mso_bytes =
        cbor::encode(&cbor::tag24(cbor::encode(&mso_value).unwrap())).unwrap();

    let Value::Array(auth_parts) = issuer_auth.clone() else {
        panic!()
    };
    let new_issuer_auth = Value::Array(vec![
        auth_parts[0].clone(),
        auth_parts[1].clone(),
        Value::Bytes(new_tagged_mso_bytes),
        auth_parts[3].clone(),
    ]);
    let new_issuer_signed = canonical_map(vec![
        (Value::from("issuerAuth"), new_issuer_auth),
        (
            Value::from("nameSpaces"),
            cbor::map_get_text(&issuer_signed, "nameSpaces")
                .unwrap()
                .clone(),
        ),
    ])
    .unwrap();
    let new_envelope = canonical_map(vec![
        (
            Value::from(0u64),
            cbor::map_get(&envelope, &Value::from(0u64))
                .unwrap()
                .clone(),
        ),
        (
            Value::from(1u64),
            cbor::map_get(&envelope, &Value::from(1u64))
                .unwrap()
                .clone(),
        ),
        (
            Value::from(2u64),
            cbor::tag24(cbor::encode(&new_issuer_signed).unwrap()),
        ),
    ])
    .unwrap();
    let tampered_cbor = cbor::encode(&new_envelope).unwrap();

    let report = verify(&tampered_cbor, &res.issuer_public_key);
    assert!(!report.ok());
    assert!(!report.digest_table_ok);
    assert!(!report.signature_ok);
}

#[test]
fn verify_rejects_wrong_commitment_length() {
    let issuer_key = test_issuer_key();
    let item = canonical_map(vec![
        (Value::from("digestID"), Value::from(0u64)),
        (
            Value::from("random"),
            Value::from(vec![0u8; mso::ISSUER_RANDOM_LEN]),
        ),
        (
            Value::from("elementIdentifier"),
            Value::from(mso::ELEMENT_IDENTIFIER),
        ),
        (Value::from("elementValue"), Value::from(vec![0u8; 31])),
    ])
    .unwrap();
    let item_bytes = cbor::encode(&item).unwrap();
    let credential_cbor = build_credential_for_test(&issuer_key, cbor::tag24(item_bytes));

    let report = verify(&credential_cbor, &VerifyingKey::from(&issuer_key));
    assert!(!report.commitment_ok);
}

#[test]
fn verify_rejects_renamed_claim_identifier() {
    let issuer_key = test_issuer_key();
    let item = canonical_map(vec![
        (Value::from("digestID"), Value::from(0u64)),
        (
            Value::from("random"),
            Value::from(vec![0u8; mso::ISSUER_RANDOM_LEN]),
        ),
        (
            Value::from("elementIdentifier"),
            Value::from("user_key_commitment"),
        ),
        (Value::from("elementValue"), Value::from(vec![0u8; 32])),
    ])
    .unwrap();
    let item_bytes = cbor::encode(&item).unwrap();
    let credential_cbor = build_credential_for_test(&issuer_key, cbor::tag24(item_bytes));

    let report = verify(&credential_cbor, &VerifyingKey::from(&issuer_key));
    assert!(!report.commitment_ok);
}

#[test]
fn parse_rejects_garbage() {
    assert!(parse(b"not cbor at all").is_err());
}

#[test]
fn parse_rejects_empty_input() {
    assert!(parse(&[]).is_err());
}

#[test]
fn parse_rejects_truncated_credential() {
    let issuer_key = test_issuer_key();
    let res = issue(&test_params(&issuer_key, [0u8; 32])).unwrap();
    for cut in [
        1,
        res.credential_cbor.len() / 2,
        res.credential_cbor.len() - 1,
    ] {
        assert!(parse(&res.credential_cbor[..cut]).is_err(), "cut at {cut}");
    }
}

#[test]
fn parse_rejects_trailing_garbage() {
    let issuer_key = test_issuer_key();
    let res = issue(&test_params(&issuer_key, [0u8; 32])).unwrap();
    let mut with_trailer = res.credential_cbor.clone();
    with_trailer.extend_from_slice(&[0xFF, 0xFF, 0xFF]);
    assert!(parse(&with_trailer).is_err());
}

#[test]
fn parse_rejects_wrong_namespace_count() {
    let issuer_key = test_issuer_key();
    let item = canonical_map(vec![
        (Value::from("digestID"), Value::from(0u64)),
        (
            Value::from("random"),
            Value::from(vec![0u8; mso::ISSUER_RANDOM_LEN]),
        ),
        (
            Value::from("elementIdentifier"),
            Value::from(mso::ELEMENT_IDENTIFIER),
        ),
        (Value::from("elementValue"), Value::from(vec![0u8; 32])),
    ])
    .unwrap();
    let tagged_item = cbor::tag24(cbor::encode(&item).unwrap());
    let tagged_item_bytes = cbor::encode(&tagged_item).unwrap();
    let item_digest: [u8; 32] = Sha256::digest(&tagged_item_bytes).into();

    let validity = ValidityInfo {
        signed: lf_credential::time::parse_rfc3339_utc("2026-01-01T00:00:00Z").unwrap(),
        valid_from: lf_credential::time::parse_rfc3339_utc("2026-01-01T00:00:00Z").unwrap(),
        valid_until: lf_credential::time::parse_rfc3339_utc("2027-01-01T00:00:00Z").unwrap(),
    };
    let value_digests = canonical_map(vec![
        (
            Value::from(mso::NAMESPACE),
            canonical_map(vec![(Value::from(0u64), Value::from(item_digest.to_vec()))]).unwrap(),
        ),
        (
            Value::from("extra.namespace"),
            canonical_map(vec![(Value::from(0u64), Value::from(item_digest.to_vec()))]).unwrap(),
        ),
    ])
    .unwrap();
    let mso_value = canonical_map(vec![
        (Value::from("version"), Value::from("1.0")),
        (
            Value::from("digestAlgorithm"),
            Value::from(mso::DIGEST_ALGORITHM),
        ),
        (Value::from("valueDigests"), value_digests),
        (
            Value::from("deviceKeyInfo"),
            mso::placeholder_device_key_info().unwrap(),
        ),
        (Value::from("docType"), Value::from(mso::DOC_TYPE)),
        (
            Value::from("validityInfo"),
            mso::build_validity_info(&validity).unwrap(),
        ),
    ])
    .unwrap();
    let tagged_mso_bytes = cbor::encode(&cbor::tag24(cbor::encode(&mso_value).unwrap())).unwrap();
    let issuer_auth = cose::sign_mso(&issuer_key, &tagged_mso_bytes).unwrap();

    let name_spaces = canonical_map(vec![
        (
            Value::from(mso::NAMESPACE),
            Value::Array(vec![tagged_item.clone()]),
        ),
        (
            Value::from("extra.namespace"),
            Value::Array(vec![tagged_item]),
        ),
    ])
    .unwrap();
    let issuer_signed = canonical_map(vec![
        (Value::from("issuerAuth"), issuer_auth),
        (Value::from("nameSpaces"), name_spaces),
    ])
    .unwrap();
    let envelope = canonical_map(vec![
        (Value::from(0u64), Value::from(mso::PROFILE)),
        (Value::from(1u64), Value::from(mso::DOC_TYPE)),
        (
            Value::from(2u64),
            cbor::tag24(cbor::encode(&issuer_signed).unwrap()),
        ),
    ])
    .unwrap();
    let credential_cbor = cbor::encode(&envelope).unwrap();

    assert!(parse(&credential_cbor).is_err());
}

#[test]
fn parse_rejects_duplicate_map_keys_in_the_envelope() {
    let issuer_key = test_issuer_key();
    let res = issue(&test_params(&issuer_key, [0u8; 32])).unwrap();
    let envelope = cbor::decode_exact(&res.credential_cbor).unwrap();
    let profile_bytes =
        cbor::encode(cbor::map_get(&envelope, &Value::from(0u64)).unwrap()).unwrap();
    let doc_type_bytes =
        cbor::encode(cbor::map_get(&envelope, &Value::from(1u64)).unwrap()).unwrap();
    let issuer_signed_tagged_bytes =
        cbor::encode(cbor::map_get(&envelope, &Value::from(2u64)).unwrap()).unwrap();

    let mut buf = vec![0xA4];
    buf.push(0x00);
    buf.extend(&profile_bytes);
    buf.push(0x00);
    buf.extend(&profile_bytes);
    buf.push(0x01);
    buf.extend(&doc_type_bytes);
    buf.push(0x02);
    buf.extend(&issuer_signed_tagged_bytes);

    assert!(parse(&buf).is_err());
}

#[test]
fn parse_rejects_untagged_issuer_signed() {
    let issuer_key = test_issuer_key();
    let res = issue(&test_params(&issuer_key, [0u8; 32])).unwrap();
    let envelope = cbor::decode_exact(&res.credential_cbor).unwrap();
    let issuer_signed_bytes =
        cbor::untag24(cbor::map_get(&envelope, &Value::from(2u64)).unwrap()).unwrap();

    let new_envelope = canonical_map(vec![
        (
            Value::from(0u64),
            cbor::map_get(&envelope, &Value::from(0u64))
                .unwrap()
                .clone(),
        ),
        (
            Value::from(1u64),
            cbor::map_get(&envelope, &Value::from(1u64))
                .unwrap()
                .clone(),
        ),
        (Value::from(2u64), Value::Bytes(issuer_signed_bytes)),
    ])
    .unwrap();
    let buf = cbor::encode(&new_envelope).unwrap();

    assert!(parse(&buf).is_err());
}
