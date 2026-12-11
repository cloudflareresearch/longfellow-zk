// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

use ciborium::Value;
use lf_credential::cbor::{encode, tag24};
use lf_credential::cose::{sig1_preimage, sign_mso, verify_mso_signature};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use p256::elliptic_curve::Generate;

fn test_key() -> SigningKey {
    SigningKey::try_generate_from_rng(&mut getrandom::SysRng).unwrap()
}

#[test]
fn sig1_preimage_matches_longfellow_fixed_prefix() {
    let tagged_mso: Vec<u8> = (0..300).map(|i| i as u8).collect();
    let preimage = sig1_preimage(&tagged_mso).unwrap();

    let want_prefix: [u8; 18] = [
        0x84, 0x6A, 0x53, 0x69, 0x67, 0x6E, 0x61, 0x74, 0x75, 0x72, 0x65, 0x31, 0x43, 0xA1, 0x01,
        0x26, 0x40, 0x59,
    ];
    assert_eq!(&preimage[..18], want_prefix);
    assert_eq!((preimage[18], preimage[19]), (0x01, 0x2C));
    assert_eq!(&preimage[20..], tagged_mso.as_slice());
    assert_eq!(preimage.len(), 18 + 2 + tagged_mso.len());
}

#[test]
fn sig1_preimage_forces_two_byte_length_even_when_shorter() {
    let tagged_mso = [0x01u8, 0x02, 0x03];
    let preimage = sig1_preimage(&tagged_mso).unwrap();
    assert_eq!((preimage[18], preimage[19]), (0x00, 0x03));
}

#[test]
fn sig1_preimage_rejects_oversized_payload() {
    let tagged_mso = vec![0u8; 1 << 16];
    assert!(sig1_preimage(&tagged_mso).is_err());
}

#[test]
fn sign_and_verify_round_trip() {
    let key = test_key();
    let tagged_mso = tag24(vec![0xA0]);
    let tagged_mso_bytes = encode(&tagged_mso).unwrap();

    let issuer_auth = sign_mso(&key, &tagged_mso_bytes).unwrap();
    verify_mso_signature(&VerifyingKey::from(&key), &issuer_auth).unwrap();
}

#[test]
fn verify_rejects_wrong_key() {
    let key = test_key();
    let other = test_key();
    let tagged_mso_bytes = encode(&tag24(vec![0xA0])).unwrap();
    let issuer_auth = sign_mso(&key, &tagged_mso_bytes).unwrap();
    assert!(verify_mso_signature(&VerifyingKey::from(&other), &issuer_auth).is_err());
}

#[test]
fn verify_rejects_modified_signature() {
    let key = test_key();
    let tagged_mso_bytes = encode(&tag24(vec![0xA0])).unwrap();
    let issuer_auth = sign_mso(&key, &tagged_mso_bytes).unwrap();
    let Value::Array(mut parts) = issuer_auth else {
        unreachable!()
    };
    let Value::Bytes(sig) = &mut parts[3] else {
        unreachable!()
    };
    let last = sig.len() - 1;
    sig[last] ^= 0x01;
    assert!(verify_mso_signature(&VerifyingKey::from(&key), &Value::Array(parts)).is_err());
}

#[test]
fn verify_rejects_modified_payload() {
    let key = test_key();
    let tagged_mso_bytes = encode(&tag24(vec![0xA0])).unwrap();
    let issuer_auth = sign_mso(&key, &tagged_mso_bytes).unwrap();
    let Value::Array(mut parts) = issuer_auth else {
        unreachable!()
    };
    parts[2] = Value::Bytes(encode(&tag24(vec![0xA1, 0x00, 0x00])).unwrap());
    assert!(verify_mso_signature(&VerifyingKey::from(&key), &Value::Array(parts)).is_err());
}

#[test]
fn verify_rejects_wrong_signature_length() {
    let key = test_key();
    let tagged_mso_bytes = encode(&tag24(vec![0xA0])).unwrap();
    let issuer_auth = sign_mso(&key, &tagged_mso_bytes).unwrap();
    let Value::Array(mut parts) = issuer_auth else {
        unreachable!()
    };
    let Value::Bytes(sig) = &parts[3] else {
        unreachable!()
    };
    parts[3] = Value::Bytes(sig[..63].to_vec());
    assert!(verify_mso_signature(&VerifyingKey::from(&key), &Value::Array(parts)).is_err());
}

#[test]
fn verify_rejects_wrong_protected_header() {
    let key = test_key();
    let tagged_mso_bytes = encode(&tag24(vec![0xA0])).unwrap();
    let issuer_auth = sign_mso(&key, &tagged_mso_bytes).unwrap();
    let Value::Array(mut parts) = issuer_auth else {
        unreachable!()
    };
    parts[0] = Value::Bytes(vec![0xA1, 0x01, 0x27]);
    assert!(verify_mso_signature(&VerifyingKey::from(&key), &Value::Array(parts)).is_err());
}

#[test]
fn verify_rejects_non_empty_unprotected_map() {
    let key = test_key();
    let tagged_mso_bytes = encode(&tag24(vec![0xA0])).unwrap();
    let issuer_auth = sign_mso(&key, &tagged_mso_bytes).unwrap();
    let Value::Array(mut parts) = issuer_auth else {
        unreachable!()
    };
    parts[1] = Value::Map(vec![(Value::from(1u64), Value::from(1u64))]);
    assert!(verify_mso_signature(&VerifyingKey::from(&key), &Value::Array(parts)).is_err());
}

#[test]
fn signature_is_fixed_width_not_der() {
    let key = test_key();
    let tagged_mso_bytes = encode(&tag24(vec![0xA0])).unwrap();
    let issuer_auth = sign_mso(&key, &tagged_mso_bytes).unwrap();
    let Value::Array(parts) = &issuer_auth else {
        unreachable!()
    };
    let Value::Bytes(sig) = &parts[3] else {
        unreachable!()
    };
    assert_eq!(sig.len(), 64);
    assert!(Signature::from_slice(sig).is_ok());
}
