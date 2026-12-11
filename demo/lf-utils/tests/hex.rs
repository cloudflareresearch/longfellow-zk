// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

use lf_credential::{hex_decode as decode, hex_encode as encode};
#[test]
fn encode_known_values() {
    assert_eq!(encode(&[]), "");
    assert_eq!(encode(&[0x00]), "00");
    assert_eq!(encode(&[0xAB, 0xCD, 0xEF]), "abcdef");
    assert_eq!(encode(&[0x00, 0xFF, 0x10]), "00ff10");
}

#[test]
fn decode_known_values() {
    assert_eq!(decode("").unwrap(), Vec::<u8>::new());
    assert_eq!(decode("00").unwrap(), vec![0x00]);
    assert_eq!(decode("abcdef").unwrap(), vec![0xAB, 0xCD, 0xEF]);
    assert_eq!(decode("ABCDEF").unwrap(), vec![0xAB, 0xCD, 0xEF]);
}

#[test]
fn round_trip_all_byte_values() {
    let data: Vec<u8> = (0..=255).collect();
    assert_eq!(decode(&encode(&data)).unwrap(), data);
}

#[test]
fn decode_rejects_odd_length() {
    assert!(decode("abc").is_err());
}

#[test]
fn decode_rejects_non_hex_characters() {
    assert!(decode("zz").is_err());
    assert!(decode("0g").is_err());
}
