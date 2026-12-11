// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

use ciborium::Value;
use lf_credential::cbor::{canonical_map, decode_exact, encode, tag24, untag24};

#[test]
fn tag24_known_layout() {
    let got = encode(&tag24(vec![0xA0])).unwrap();
    assert_eq!(got, vec![0xD8, 0x18, 0x41, 0xA0]);
}

#[test]
fn tag24_round_trip() {
    let content = vec![0x01, 0x02, 0x03];
    assert_eq!(untag24(&tag24(content.clone())).unwrap(), content);
}

#[test]
fn tag24_longer_content_uses_two_byte_length() {
    let got = encode(&tag24(vec![0u8; 300])).unwrap();
    assert_eq!(&got[..3], &[0xD8, 0x18, 0x59]);
    assert_eq!(u16::from_be_bytes([got[3], got[4]]), 300);
    assert_eq!(got.len(), 2 + 3 + 300);
}

#[test]
fn untag24_rejects_wrong_or_missing_tag() {
    assert!(untag24(&Value::Bytes(vec![0xAB])).is_err());
    let wrong_tag = Value::Tag(21, Box::new(Value::Bytes(vec![0xAB])));
    assert!(untag24(&wrong_tag).is_err());
    assert_eq!(untag24(&tag24(vec![0xAB])).unwrap(), vec![0xAB]);
}

#[test]
fn canonical_map_sorts_by_length_then_bytes() {
    let map = canonical_map(vec![
        (Value::from("version"), Value::from("1.0")),
        (Value::from("digestAlgorithm"), Value::from("SHA-256")),
        (Value::from("docType"), Value::from("x")),
        (Value::from("validityInfo"), Value::from(1u64)),
        (Value::from("valueDigests"), Value::from(2u64)),
        (Value::from("deviceKeyInfo"), Value::from(3u64)),
    ])
    .unwrap();
    let Value::Map(pairs) = map else {
        panic!("expected a map")
    };
    let keys: Vec<&str> = pairs
        .iter()
        .map(|(key, _)| key.as_text().unwrap())
        .collect();
    assert_eq!(
        keys,
        vec![
            "docType",
            "version",
            "validityInfo",
            "valueDigests",
            "deviceKeyInfo",
            "digestAlgorithm",
        ]
    );
}

#[test]
fn canonical_map_orders_integer_keys_by_encoded_byte_value() {
    let map = canonical_map(vec![
        (Value::from(-3i64), Value::from("y")),
        (Value::from(-2i64), Value::from("x")),
        (Value::from(-1i64), Value::from("crv")),
        (Value::from(1i64), Value::from("kty")),
    ])
    .unwrap();
    let Value::Map(pairs) = map else {
        panic!("expected a map")
    };
    let keys: Vec<i128> = pairs
        .iter()
        .map(|(key, _)| key.as_integer().unwrap().into())
        .collect();
    assert_eq!(keys, vec![1, -1, -2, -3]);
}

#[test]
fn decode_exact_rejects_trailing_garbage() {
    let data = encode(&Value::from(1u64)).unwrap();
    let mut with_trailer = data.clone();
    with_trailer.extend_from_slice(&[0xFF, 0xFF, 0xFF]);
    assert!(decode_exact(&data).is_ok());
    assert!(decode_exact(&with_trailer).is_err());
}

#[test]
fn decode_exact_rejects_duplicate_map_keys() {
    assert!(decode_exact(&[0xA2, 0x00, 0x01, 0x00, 0x02]).is_err());
}

#[test]
fn decode_exact_rejects_duplicate_keys_in_nested_maps() {
    let mut data = vec![0xA1, 0x00, 0xA2, 0x01];
    data.extend(encode(&Value::from("a")).unwrap());
    data.push(0x01);
    data.extend(encode(&Value::from("b")).unwrap());
    assert!(decode_exact(&data).is_err());
}

#[test]
fn decode_exact_rejects_truncated_input() {
    let data = encode(&Value::Bytes(vec![0u8; 10])).unwrap();
    assert!(decode_exact(&data[..data.len() - 3]).is_err());
}

#[test]
fn decode_exact_rejects_empty_input() {
    assert!(decode_exact(&[]).is_err());
}

#[test]
fn decode_exact_rejects_indefinite_length_bstr() {
    let mut data = vec![0x5F];
    data.extend(encode(&Value::Bytes(vec![1, 2, 3])).unwrap());
    data.push(0xFF);
    assert!(decode_exact(&data).is_err());
}

#[test]
fn decode_exact_rejects_indefinite_length_array() {
    assert!(decode_exact(&[0x9F, 0x01, 0xFF]).is_err());
}

#[test]
fn decode_exact_rejects_indefinite_length_map() {
    assert!(decode_exact(&[0xBF, 0x00, 0x01, 0xFF]).is_err());
}

#[test]
fn decode_exact_rejects_nested_indefinite_length_item() {
    assert!(decode_exact(&[0xA1, 0x00, 0x81, 0x9F, 0x01, 0xFF]).is_err());
}

#[test]
fn decode_exact_accepts_canonical_output() {
    let value = canonical_map(vec![
        (Value::from("a"), Value::from(1u64)),
        (Value::from("bb"), Value::Bytes(vec![0u8; 40])),
        (Value::from("c"), tag24(vec![0xA0])),
    ])
    .unwrap();
    assert!(decode_exact(&encode(&value).unwrap()).is_ok());
}

#[test]
fn decode_exact_rejects_huge_truncated_array_without_panicking() {
    let data = [0x9A, 0xFF, 0xFF, 0xFF, 0xFF];
    let result = std::panic::catch_unwind(|| decode_exact(&data));
    assert!(result.is_ok());
    assert!(result.unwrap().is_err());
}

#[test]
fn decode_exact_rejects_input_past_the_depth_limit() {
    let mut data = vec![0x00u8];
    for _ in 0..40 {
        data.insert(0, 0x81);
    }
    let result = std::panic::catch_unwind(|| decode_exact(&data));
    assert!(result.is_ok());
    assert!(result.unwrap().is_err());
}
