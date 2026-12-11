// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

use ciborium::Value;
use lf_credential::mso::{build_mso, build_validity_info, parse_validity_info, ValidityInfo};
use lf_credential::time::parse_rfc3339_utc;

#[test]
fn validity_info_round_trips() {
    let validity = ValidityInfo {
        signed: parse_rfc3339_utc("2026-01-01T00:00:00Z").unwrap(),
        valid_from: parse_rfc3339_utc("2026-01-01T00:00:00Z").unwrap(),
        valid_until: parse_rfc3339_utc("2027-01-01T00:00:00Z").unwrap(),
    };
    let parsed = parse_validity_info(&build_validity_info(&validity).unwrap()).unwrap();
    assert_eq!(parsed.signed, validity.signed);
    assert_eq!(parsed.valid_from, validity.valid_from);
    assert_eq!(parsed.valid_until, validity.valid_until);
}

#[test]
fn mso_field_order_is_canonical() {
    let validity = ValidityInfo {
        signed: 0,
        valid_from: 0,
        valid_until: 0,
    };
    let Value::Map(pairs) = build_mso(&[0u8; 32], &validity).unwrap() else {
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
