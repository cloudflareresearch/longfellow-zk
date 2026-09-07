// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

// MdocCredential parsing tests.

use mole_zk_runtime::{
    parse_mdoc_credential, MoleParseError, MAX_CBOR_DEPTH, MAX_CREDENTIAL_BYTES,
};

fn cbor_uint_arg(major: u8, n: u64) -> Vec<u8> {
    let mut out = if n < 24 {
        vec![n as u8]
    } else if n <= u64::from(u8::MAX) {
        vec![0x18, n as u8]
    } else if n <= u64::from(u16::MAX) {
        let mut v = vec![0x19];
        v.extend_from_slice(&(n as u16).to_be_bytes());
        v
    } else if n <= u64::from(u32::MAX) {
        let mut v = vec![0x1a];
        v.extend_from_slice(&(n as u32).to_be_bytes());
        v
    } else {
        let mut v = vec![0x1b];
        v.extend_from_slice(&n.to_be_bytes());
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

/// Builds a minimal credential with one configurable secret_com item.
fn credential_with_item_fields(item_fields: &[(Vec<u8>, Vec<u8>)], digest_id: u64) -> Vec<u8> {
    let validity_info = cbor_map(&[
        (cbor_text("validFrom"), cbor_tag(0, &cbor_text("2020-01-01T00:00:00Z"))),
        (cbor_text("validUntil"), cbor_tag(0, &cbor_text("2030-01-01T00:00:00Z"))),
    ]);
    let ns_table = cbor_map(&[(cbor_uint(digest_id), cbor_bytes(&[0x99; 32]))]);
    let value_digests = cbor_map(&[(cbor_text("com.example.mole"), ns_table)]);
    let mso_map = cbor_map(&[
        (cbor_text("docType"), cbor_text("org.example.mole.cred")),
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

    let item_map = cbor_map(item_fields);
    let item_tag24 = cbor_tag(24, &cbor_bytes(&item_map));

    let namespaces = cbor_map(&[(cbor_text("com.example.mole"), cbor_array(&[item_tag24]))]);

    let issuer_signed = cbor_map(&[
        (cbor_text("issuerAuth"), issuer_auth),
        (cbor_text("nameSpaces"), namespaces),
    ]);
    let issuer_signed_tag24 = cbor_tag(24, &cbor_bytes(&issuer_signed));

    cbor_map(&[(cbor_uint(2), issuer_signed_tag24)])
}

fn canonical_item_fields() -> Vec<(Vec<u8>, Vec<u8>)> {
    vec![
        (cbor_text("digestID"), cbor_uint(0)),
        (cbor_text("random"), cbor_bytes(&[0x01; 16])),
        (cbor_text("elementIdentifier"), cbor_text("secret_com")),
        (cbor_text("elementValue"), cbor_bytes(&[0x22; 32])),
    ]
}

fn honest_credential() -> Vec<u8> {
    credential_with_item_fields(&canonical_item_fields(), 0)
}

#[test]
fn honest_credential_parses_successfully() {
    let cred = honest_credential();
    let parsed = parse_mdoc_credential(&cred).expect("well-formed credential must parse");

    assert_eq!(parsed.secret_com_item.namespace, "com.example.mole");
    assert_eq!(parsed.secret_com_item.digest_id, 0);
    assert!(!parsed.mso_bytes.is_empty());
    assert_eq!(&parsed.mso_bytes[parsed.doc_type_offset..][..8], b"\x67docType");
    assert!(!parsed.issuer_auth.signature.is_empty());
    assert_eq!(parsed.secret_com_item.bytes[0], 0xd8);
    assert_eq!(parsed.secret_com_item.bytes[1], 0x18);

    let vf = parsed.valid_from_offset;
    assert_eq!(&parsed.mso_bytes[vf..vf + 10], b"\x69validFrom");
    let vu = parsed.valid_until_offset;
    assert_eq!(&parsed.mso_bytes[vu..vu + 11], b"\x6avalidUntil");
    let d = parsed.digest_offset;
    assert_eq!(&parsed.mso_bytes[d..d + 2], &[0x58, 0x20]);
    assert_eq!(&parsed.mso_bytes[d + 2..d + 34], &[0x99; 32]);

    let offsets = &parsed.secret_com_item.field_offsets;
    assert_eq!(offsets.permutation, [0, 1, 2, 3]);
    assert_eq!(offsets.slot_position[0], 5);
    for i in 1..4 {
        assert_eq!(
            offsets.slot_position[i],
            offsets.slot_position[i - 1] + offsets.length[i - 1]
        );
    }
    let total = offsets.slot_position[3] + offsets.length[3];
    assert_eq!(total, parsed.secret_com_item.bytes.len());
}

#[test]
fn reordered_item_fields_still_parse_with_correct_offsets() {
    let reordered = vec![
        (cbor_text("elementValue"), cbor_bytes(&[0x22; 32])),
        (cbor_text("elementIdentifier"), cbor_text("secret_com")),
        (cbor_text("digestID"), cbor_uint(7)),
        (cbor_text("random"), cbor_bytes(&[0x01; 16])),
    ];
    let cred = credential_with_item_fields(&reordered, 7);
    let parsed = parse_mdoc_credential(&cred).expect("reordered fields must still parse");

    assert_eq!(parsed.secret_com_item.digest_id, 7);
    let offsets = &parsed.secret_com_item.field_offsets;
    assert_eq!(offsets.permutation, [2, 3, 1, 0]);
    assert_eq!(offsets.slot_position[0], 5);
    for i in 1..4 {
        assert_eq!(
            offsets.slot_position[i],
            offsets.slot_position[i - 1] + offsets.length[i - 1]
        );
    }
}

#[test]
fn duplicate_item_field_is_rejected() {
    let fields = vec![
        (cbor_text("digestID"), cbor_uint(0)),
        (cbor_text("digestID"), cbor_uint(1)),
        (cbor_text("elementIdentifier"), cbor_text("secret_com")),
        (cbor_text("elementValue"), cbor_bytes(&[0x22; 32])),
    ];
    let cred = credential_with_item_fields(&fields, 0);
    let err = parse_mdoc_credential(&cred).expect_err("duplicate field must be rejected");
    assert!(matches!(err, MoleParseError::DuplicateField(_)), "{err:?}");
}

#[test]
fn missing_item_field_is_rejected() {
    let fields = vec![
        (cbor_text("digestID"), cbor_uint(0)),
        (cbor_text("elementIdentifier"), cbor_text("secret_com")),
        (cbor_text("elementValue"), cbor_bytes(&[0x22; 32])),
    ];
    let cred = credential_with_item_fields(&fields, 0);
    let err = parse_mdoc_credential(&cred).expect_err("missing field must be rejected");
    assert!(matches!(err, MoleParseError::MissingField(_)), "{err:?}");
}

#[test]
fn unknown_extra_item_field_is_rejected() {
    let mut fields = canonical_item_fields();
    fields.push((cbor_text("extra"), cbor_uint(0)));
    let cred = credential_with_item_fields(&fields, 0);
    let err = parse_mdoc_credential(&cred).expect_err("unknown extra field must be rejected");
    assert!(matches!(err, MoleParseError::InvalidValue(_)), "{err:?}");
}

#[test]
fn oversized_credential_returns_err_not_panic() {
    let oversized = vec![0u8; MAX_CREDENTIAL_BYTES + 1];
    let err =
        parse_mdoc_credential(&oversized).expect_err("oversized credential must be rejected");
    assert_eq!(
        err,
        MoleParseError::CredentialTooLarge {
            actual: MAX_CREDENTIAL_BYTES + 1,
            max: MAX_CREDENTIAL_BYTES,
        }
    );
}

#[test]
fn credential_at_size_limit_is_not_rejected_for_size_alone() {
    let at_limit = vec![0u8; MAX_CREDENTIAL_BYTES];
    let err = parse_mdoc_credential(&at_limit).expect_err("garbage bytes must not parse");
    assert_ne!(
        err,
        MoleParseError::CredentialTooLarge {
            actual: MAX_CREDENTIAL_BYTES,
            max: MAX_CREDENTIAL_BYTES,
        }
    );
}

fn nested_arrays(depth: usize) -> Vec<u8> {
    let mut bytes = vec![0x81u8; depth];
    bytes.push(0x00);
    bytes
}

#[test]
fn deeply_nested_cbor_returns_err_not_panic() {
    let cred = nested_arrays(MAX_CBOR_DEPTH + 1);
    let err = parse_mdoc_credential(&cred).expect_err("excessive nesting must be rejected");
    assert!(matches!(err, MoleParseError::Cbor { .. }), "{err:?}");
}

#[test]
fn deeply_nested_cbor_does_not_overflow_a_constrained_stack() {
    // Far beyond the accepted nesting depth.
    let cred = nested_arrays(100_000);
    let handle = std::thread::Builder::new()
        .stack_size(64 * 1024)
        .spawn(move || parse_mdoc_credential(&cred))
        .expect("failed to spawn constrained-stack thread");

    let result = handle.join().expect("parser must not crash the thread");
    assert!(result.is_err());
}
