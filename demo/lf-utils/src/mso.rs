// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

//! Mobile Security Object helpers and profile identifiers.

use crate::cbor::{canonical_map, map_get_text};
use crate::error::{Error, Result};
use crate::time::{format_rfc3339_utc, parse_rfc3339_utc, UnixSeconds};
use ciborium::Value;

/// Identifies this credential profile and wire format.
pub const PROFILE: &str = "org.example.mole.cred";

/// This demo's document type and namespace.
pub const DOC_TYPE: &str = "org.example.mole.cred";
pub const NAMESPACE: &str = DOC_TYPE;

/// This profile's single claim.
pub const ELEMENT_IDENTIFIER: &str = "secret_com";

/// Byte length of the `secret_com` commitment.
pub const COMMITMENT_LEN: usize = 32;

/// Byte length of the issuer-generated digest salt.
pub const ISSUER_RANDOM_LEN: usize = 16;

pub const DIGEST_ALGORITHM: &str = "SHA-256";
const MSO_VERSION: &str = "1.0";

// COSE EC2/P-256 identifiers.
const COSE_KTY_EC2: i64 = 2;
const COSE_CRV_P256: i64 = 1;

/// Fixed placeholder required by the mdoc-shaped MSO and presentation circuit.
/// It is not used to authorize a device signature in this demo.
const PLACEHOLDER_DEVICE_KEY_X: [u8; 32] = [
    0x82, 0x2b, 0xec, 0x99, 0x9f, 0x73, 0x26, 0x94, 0x52, 0x9c, 0x5c, 0x09, 0x56, 0xf9, 0xac, 0x6c,
    0xa7, 0xfc, 0xfc, 0xd9, 0xed, 0xf2, 0x96, 0xb2, 0x7f, 0xec, 0xc9, 0x32, 0x84, 0x7b, 0x79, 0xd2,
];
const PLACEHOLDER_DEVICE_KEY_Y: [u8; 32] = [
    0x82, 0xfc, 0x40, 0xb7, 0x9d, 0x1f, 0x78, 0x56, 0xa0, 0x65, 0x7d, 0x01, 0x67, 0x58, 0xf0, 0x31,
    0xd8, 0xd4, 0xf4, 0xad, 0x14, 0xeb, 0xcd, 0x51, 0xa2, 0x8a, 0xb9, 0x0c, 0xc0, 0xa6, 0x7a, 0x6d,
];

/// Builds the fixed `deviceKeyInfo` value.
pub fn placeholder_device_key_info() -> Result<Value> {
    let cose_key = canonical_map(vec![
        (Value::from(1i64), Value::from(COSE_KTY_EC2)),
        (Value::from(-1i64), Value::from(COSE_CRV_P256)),
        (
            Value::from(-2i64),
            Value::from(PLACEHOLDER_DEVICE_KEY_X.to_vec()),
        ),
        (
            Value::from(-3i64),
            Value::from(PLACEHOLDER_DEVICE_KEY_Y.to_vec()),
        ),
    ])?;
    canonical_map(vec![(Value::from("deviceKey"), cose_key)])
}

/// Extracts device-key coordinates for inspection.
pub fn parse_device_key_info(device_key_info: &Value) -> Result<(Vec<u8>, Vec<u8>)> {
    let device_key = map_get_text(device_key_info, "deviceKey")?;
    let x = crate::cbor::map_get(device_key, &Value::from(-2i64))
        .ok()
        .and_then(|v| v.as_bytes())
        .ok_or_else(|| Error::msg("deviceKey missing x coordinate"))?;
    let y = crate::cbor::map_get(device_key, &Value::from(-3i64))
        .ok()
        .and_then(|v| v.as_bytes())
        .ok_or_else(|| Error::msg("deviceKey missing y coordinate"))?;
    Ok((x.clone(), y.clone()))
}

/// `tdate` (CBOR tag 0, RFC 3339 UTC text, no fractional seconds).
fn tdate(t: UnixSeconds) -> Value {
    Value::Tag(0, Box::new(Value::Text(format_rfc3339_utc(t))))
}

fn parse_tdate(value: &Value) -> Result<UnixSeconds> {
    match value {
        Value::Tag(0, inner) => match inner.as_text() {
            Some(s) => parse_rfc3339_utc(s),
            None => Err(Error::msg("tdate content is not a text string")),
        },
        Value::Tag(n, _) => Err(Error::msg(format!("expected tdate (tag 0), got tag {n}"))),
        other => Err(Error::msg(format!("expected a CBOR tag, got {other:?}"))),
    }
}

/// MSO validity timestamps.
pub struct ValidityInfo {
    pub signed: UnixSeconds,
    pub valid_from: UnixSeconds,
    pub valid_until: UnixSeconds,
}

pub fn build_validity_info(v: &ValidityInfo) -> Result<Value> {
    canonical_map(vec![
        (Value::from("signed"), tdate(v.signed)),
        (Value::from("validFrom"), tdate(v.valid_from)),
        (Value::from("validUntil"), tdate(v.valid_until)),
    ])
}

pub fn parse_validity_info(value: &Value) -> Result<ValidityInfo> {
    Ok(ValidityInfo {
        signed: parse_tdate(map_get_text(value, "signed")?)?,
        valid_from: parse_tdate(map_get_text(value, "validFrom")?)?,
        valid_until: parse_tdate(map_get_text(value, "validUntil")?)?,
    })
}

/// Builds an MSO for an issuer-signed item digest.
pub fn build_mso(item_digest: &[u8; 32], validity: &ValidityInfo) -> Result<Value> {
    let value_digests = canonical_map(vec![(
        Value::from(NAMESPACE),
        canonical_map(vec![(Value::from(0u64), Value::from(item_digest.to_vec()))])?,
    )])?;
    canonical_map(vec![
        (Value::from("version"), Value::from(MSO_VERSION)),
        (
            Value::from("digestAlgorithm"),
            Value::from(DIGEST_ALGORITHM),
        ),
        (Value::from("valueDigests"), value_digests),
        (Value::from("deviceKeyInfo"), placeholder_device_key_info()?),
        (Value::from("docType"), Value::from(DOC_TYPE)),
        (Value::from("validityInfo"), build_validity_info(validity)?),
    ])
}

/// Fields extracted from a decoded MSO.
pub struct ParsedMso {
    pub version: String,
    pub digest_algorithm: String,
    pub value_digests: Value, // kept as a Value: its namespace key is data-dependent
    pub device_key_x: Vec<u8>,
    pub device_key_y: Vec<u8>,
    pub doc_type: String,
    pub validity: ValidityInfo,
}

pub fn parse_mso(value: &Value) -> Result<ParsedMso> {
    let (x, y) = parse_device_key_info(map_get_text(value, "deviceKeyInfo")?)?;
    Ok(ParsedMso {
        version: map_get_text(value, "version")?
            .as_text()
            .ok_or_else(|| Error::msg("mso.version is not a text string"))?
            .to_string(),
        digest_algorithm: map_get_text(value, "digestAlgorithm")?
            .as_text()
            .ok_or_else(|| Error::msg("mso.digestAlgorithm is not a text string"))?
            .to_string(),
        value_digests: map_get_text(value, "valueDigests")?.clone(),
        device_key_x: x,
        device_key_y: y,
        doc_type: map_get_text(value, "docType")?
            .as_text()
            .ok_or_else(|| Error::msg("mso.docType is not a text string"))?
            .to_string(),
        validity: parse_validity_info(map_get_text(value, "validityInfo")?)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cbor::encode;

    #[test]
    fn placeholder_key_is_stable() {
        assert_eq!(
            crate::hex_encode(&PLACEHOLDER_DEVICE_KEY_X),
            "822bec999f732694529c5c0956f9ac6ca7fcfcd9edf296b27fecc932847b79d2"
        );
        assert_eq!(
            crate::hex_encode(&PLACEHOLDER_DEVICE_KEY_Y),
            "82fc40b79d1f7856a0657d016758f031d8d4f4ad14ebcd51a28ab90cc0a67a6d"
        );
    }

    #[test]
    fn device_key_info_known_layout() {
        let got = encode(&placeholder_device_key_info().unwrap()).unwrap();
        let mut want = vec![0xA1];
        want.extend(encode(&Value::from("deviceKey")).unwrap());
        want.push(0xA4);
        want.extend([0x01, 0x02]);
        want.extend([0x20, 0x01]);
        want.push(0x21);
        want.extend(encode(&Value::from(PLACEHOLDER_DEVICE_KEY_X.to_vec())).unwrap());
        want.push(0x22);
        want.extend(encode(&Value::from(PLACEHOLDER_DEVICE_KEY_Y.to_vec())).unwrap());
        assert_eq!(got, want);
    }

    #[test]
    fn parse_tdate_rejects_wrong_tag_number() {
        let wrong = Value::Tag(1, Box::new(Value::Text("2026-01-01T00:00:00Z".into())));
        assert!(parse_tdate(&wrong).is_err());
    }
}
