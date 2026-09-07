// Copyright 2026 Google LLC.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use core_algebra::Nat;

use crate::{
    cbor::{
        append_bytes_len, append_text_len,
        constants::{
            K_COSE1_PREFIX_LEN, K_COSE_SIGN1_SIGNING_HEADER, K_DEVICE_AUTHENTICATION_HEADER,
            K_TAG24,
        },
        parse::{CborElement, CborIndexVal, CborParser, CborValue},
    },
    mso_attribute::concrete::FieldLocator,
};

// Enforced before CBOR decoding to bound credential parsing work.
pub const MAX_CREDENTIAL_BYTES: usize = 8192;

#[derive(Clone, Debug)]
pub struct ParsedAttr {
    pub name: Vec<u8>,
    pub cbor_value: Vec<u8>,
    pub cbor_issuer_signed_item: Vec<u8>,
    pub mso_digest_offset_in_preimage: usize,
    pub field_locator: FieldLocator,
}

#[derive(Clone, Debug)]
pub struct DeviceKeyInfo {
    pub key_type: i64,
    pub crv: i64,
    pub x: Vec<u8>,
    pub y: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct ParsedMdoc<N> {
    pub issuer_sig_digest: N,
    pub issuer_sig_r: N,
    pub issuer_sig_s: N,
    pub device_pk: (N, N),
    pub device_sig_digest: N,
    pub device_sig_r: N,
    pub device_sig_s: N,
    pub doc_type: String,
    pub doc_type_offset_in_mso: usize,
    pub valid_from_offset_in_mso: usize,
    pub valid_until_offset_in_mso: usize,
    pub device_key_info_offset_in_mso: usize,
    pub value_digests_offset_in_mso: usize,
    pub attrs: Vec<ParsedAttr>,
    pub cbor_mso: Vec<u8>,
}

impl<N> ParsedMdoc<N> {
    pub fn all_attr_ids(&self) -> Vec<&[u8]> {
        self.attrs.iter().map(|a| a.name.as_slice()).collect()
    }

    pub fn get_attribute(&self, name: &[u8]) -> Option<&ParsedAttr> {
        self.attrs.iter().find(|a| a.name == name)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MdocParseError {
    Cbor {
        context: &'static str,
        message: String,
    },
    MissingField(&'static str),
    DuplicateField(&'static str),
    UnexpectedType(&'static str),
    InvalidLength {
        field: &'static str,
        expected: usize,
        actual: usize,
    },
    InvalidValue(&'static str),
    UnknownField(String),
    UnsupportedEncoding,
    TooBig,
    CredentialTooLarge {
        actual: usize,
        max: usize,
    },
    ArithmeticOverflow(&'static str),
}

impl core::fmt::Display for MdocParseError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Cbor { context, message } => {
                write!(f, "failed to decode {context}: {message}")
            }
            Self::MissingField(field) => write!(f, "missing field: {field}"),
            Self::DuplicateField(field) => write!(f, "duplicate field: {field}"),
            Self::UnexpectedType(field) => write!(f, "unexpected CBOR type for {field}"),
            Self::InvalidLength {
                field,
                expected,
                actual,
            } => write!(
                f,
                "invalid length for {field}: expected {expected}, got {actual}"
            ),
            Self::InvalidValue(field) => write!(f, "invalid value for {field}"),
            Self::UnknownField(field) => write!(f, "unknown field: {field}"),
            Self::UnsupportedEncoding => {
                write!(f, "MSO encoding is not supported by the circuit")
            }
            Self::TooBig => write!(f, "MSO exceeds the circuit's SHA-256 capacity"),
            Self::CredentialTooLarge { actual, max } => write!(
                f,
                "credential is {actual} bytes, exceeding the {max}-byte limit"
            ),
            Self::ArithmeticOverflow(context) => {
                write!(f, "arithmetic overflow while computing {context}")
            }
        }
    }
}

impl std::error::Error for MdocParseError {}

pub fn parse_mdoc<N: Nat<4>>(
    mdoc: &[u8],
    transcript: &[u8],
    doc_type: &str,
) -> Result<ParsedMdoc<N>, MdocParseError> {
    use sha2::{Digest, Sha256};

    if mdoc.len() > MAX_CREDENTIAL_BYTES {
        return Err(MdocParseError::CredentialTooLarge {
            actual: mdoc.len(),
            max: MAX_CREDENTIAL_BYTES,
        });
    }

    let mut root_parser = CborParser::new(mdoc);
    let root = root_parser
        .parse_exact()
        .map_err(|message| MdocParseError::Cbor {
            context: "root mdoc",
            message,
        })?;

    let docs_el = required_map_value(&root, "documents", "root.documents")?;
    let docs_arr = required_array(&docs_el, "root.documents")?;
    let doc0 = docs_arr
        .first()
        .ok_or(MdocParseError::MissingField("root.documents[0]"))?;

    // Traverse issuerSigned -> issuerAuth to find MSO and issuer signature
    let issuer_signed = required_map_value(doc0, "issuerSigned", "documents[0].issuerSigned")?;
    let issuer_auth = required_map_value(
        &issuer_signed,
        "issuerAuth",
        "documents[0].issuerSigned.issuerAuth",
    )?;
    let issuer_auth_arr =
        required_cose_sign1_array(&issuer_auth, "documents[0].issuerSigned.issuerAuth")?;

    // MSO is the third element of the COSE_Sign1 structure in issuerAuth
    let cbor_mso_wrapped = required_bytes(
        issuer_auth_arr
            .get(2)
            .ok_or(MdocParseError::MissingField("issuerAuth payload"))?,
        "issuerAuth payload",
    )?
    .clone();

    // Unwrap the Tag 24 wrapping the MSO Map
    let mut mso_unwrap_parser = CborParser::new(&cbor_mso_wrapped);
    let mso_val = mso_unwrap_parser
        .parse_exact()
        .map_err(|message| MdocParseError::Cbor {
            context: "wrapped MSO",
            message,
        })?;
    let cbor_mso_map_bytes = if let CborValue::Tag(24, ref bstr_el) = mso_val.value {
        if let CborValue::Bytes(ref b) = bstr_el.value {
            b.clone()
        } else {
            return Err(MdocParseError::UnexpectedType("tag-24 MSO payload"));
        }
    } else {
        return Err(MdocParseError::InvalidValue("MSO tag"));
    };

    validate_mso_layout(&cbor_mso_wrapped, &cbor_mso_map_bytes)?;

    // Calculate signed message hash `issuer_sig_digest` on the MSO bytes
    let cbor_mso = format_cose_sign1_message(&cbor_mso_wrapped);
    let mut hasher = Sha256::new();
    hasher.update(&cbor_mso);
    let issuer_sig_digest = N::from_bytes_be(&hasher.finalize());

    let mut map_parser = CborParser::new(&cbor_mso_map_bytes);
    let mso_map = map_parser
        .parse_exact()
        .map_err(|message| MdocParseError::Cbor {
            context: "MSO map",
            message,
        })?;
    let dev_key_info_el = required_map_value(&mso_map, "deviceKeyInfo", "MSO.deviceKeyInfo")?;
    let dev_key_el =
        required_map_value(&dev_key_info_el, "deviceKey", "MSO.deviceKeyInfo.deviceKey")?;

    // Extract device public key coordinates (keep original big-endian
    // coordinates)
    let dpkx_bytes = required_device_coordinate(&dev_key_el, -2, "MSO.deviceKeyInfo.deviceKey.x")?;
    let dpkx = N::from_bytes_be(&dpkx_bytes);
    let dpky_bytes = required_device_coordinate(&dev_key_el, -3, "MSO.deviceKeyInfo.deviceKey.y")?;
    let dpky = N::from_bytes_be(&dpky_bytes);

    // Issuer signature is the fourth element of issuerAuth COSE_Sign1 structure
    let issuer_sig_bytes = required_bytes(
        issuer_auth_arr
            .get(3)
            .ok_or(MdocParseError::MissingField("issuer signature"))?,
        "issuer signature",
    )?;
    let (issuer_sig_r, issuer_sig_s) = parse_signature(issuer_sig_bytes, "issuer signature")?;

    // Traverse deviceSigned -> deviceAuth -> deviceSignature to get device
    // signature
    let device_signed = required_map_value(doc0, "deviceSigned", "documents[0].deviceSigned")?;
    let device_auth = required_map_value(
        &device_signed,
        "deviceAuth",
        "documents[0].deviceSigned.deviceAuth",
    )?;
    let device_signature = required_map_value(
        &device_auth,
        "deviceSignature",
        "documents[0].deviceSigned.deviceAuth.deviceSignature",
    )?;
    let device_signature_arr = required_cose_sign1_array(
        &device_signature,
        "documents[0].deviceSigned.deviceAuth.deviceSignature",
    )?;

    // Device signature is the fourth element of deviceSignature COSE_Sign1
    // structure
    let device_sig_bytes = required_bytes(
        device_signature_arr
            .get(3)
            .ok_or(MdocParseError::MissingField("device signature"))?,
        "device signature",
    )?;
    let (device_sig_r, device_sig_s) = parse_signature(device_sig_bytes, "device signature")?;

    let hash_tr_bytes = compute_transcript_hash(transcript, doc_type);
    let device_sig_digest = N::from_bytes_be(&hash_tr_bytes);

    // Locate offset indices in raw CBOR map_bytes for MSO fields
    let doc_type_entry = required_map_key(&mso_map, "docType", "MSO.docType")?;
    let validity_info = required_map_value(&mso_map, "validityInfo", "MSO.validityInfo")?;
    let valid_from = required_map_key(&validity_info, "validFrom", "MSO.validityInfo.validFrom")?;
    let valid_until =
        required_map_key(&validity_info, "validUntil", "MSO.validityInfo.validUntil")?;
    let device_key_info = required_map_key(&mso_map, "deviceKeyInfo", "MSO.deviceKeyInfo")?;
    let value_digests = required_map_key(&mso_map, "valueDigests", "MSO.valueDigests")?;
    let value_digests_el = required_map_value(&mso_map, "valueDigests", "MSO.valueDigests")?;

    let attrs = extract_attrs(&issuer_signed, mdoc, &value_digests_el)?;

    Ok(ParsedMdoc {
        cbor_mso,
        issuer_sig_digest,
        issuer_sig_r,
        issuer_sig_s,
        device_pk: (dpkx, dpky),
        device_sig_digest,
        device_sig_r,
        device_sig_s,
        doc_type: doc_type.to_string(),
        doc_type_offset_in_mso: doc_type_entry.k,
        valid_from_offset_in_mso: valid_from.k,
        valid_until_offset_in_mso: valid_until.k,
        device_key_info_offset_in_mso: device_key_info.k,
        value_digests_offset_in_mso: value_digests.k,
        attrs,
    })
}

fn map_entry_unique<'a>(
    map: &'a CborElement,
    key: &str,
    path: &'static str,
) -> Result<(&'a CborElement, &'a CborElement), MdocParseError> {
    let pairs = if let CborValue::Map(pairs) = &map.value {
        pairs
    } else {
        return Err(MdocParseError::UnexpectedType(path));
    };

    let mut found = None;
    for (candidate_key, value) in pairs {
        if matches!(&candidate_key.value, CborValue::Text(text) if text == key) {
            if found.is_some() {
                return Err(MdocParseError::DuplicateField(path));
            }
            found = Some((candidate_key, value));
        }
    }
    found.ok_or(MdocParseError::MissingField(path))
}

fn required_map_value(
    map: &CborElement,
    key: &str,
    path: &'static str,
) -> Result<CborElement, MdocParseError> {
    let (_, value) = map_entry_unique(map, key, path)?;
    Ok(value.clone())
}

fn required_map_key(
    map: &CborElement,
    key: &str,
    path: &'static str,
) -> Result<CborIndexVal, MdocParseError> {
    let (key_element, value) = map_entry_unique(map, key, path)?;
    Ok(CborIndexVal {
        k: key_element.start,
        v: value.start,
    })
}

fn required_array<'a>(
    element: &'a CborElement,
    field: &'static str,
) -> Result<&'a Vec<CborElement>, MdocParseError> {
    if let CborValue::Array(array) = &element.value {
        Ok(array)
    } else {
        Err(MdocParseError::UnexpectedType(field))
    }
}

fn required_cose_sign1_array<'a>(
    element: &'a CborElement,
    field: &'static str,
) -> Result<&'a Vec<CborElement>, MdocParseError> {
    match &element.value {
        CborValue::Array(array) => Ok(array),
        CborValue::Tag(18, inner) => required_array(inner, field),
        _ => Err(MdocParseError::UnexpectedType(field)),
    }
}

fn required_bytes<'a>(
    element: &'a CborElement,
    field: &'static str,
) -> Result<&'a Vec<u8>, MdocParseError> {
    if let CborValue::Bytes(bytes) = &element.value {
        Ok(bytes)
    } else {
        Err(MdocParseError::UnexpectedType(field))
    }
}

fn required_tagged_bytes<'a>(
    element: &'a CborElement,
    tag: u64,
    field: &'static str,
) -> Result<&'a Vec<u8>, MdocParseError> {
    if let CborValue::Tag(actual_tag, inner) = &element.value {
        if *actual_tag == tag {
            return required_bytes(inner, field);
        }
    }
    Err(MdocParseError::UnexpectedType(field))
}

fn required_device_coordinate(
    device_key: &CborElement,
    coordinate_key: i128,
    field: &'static str,
) -> Result<Vec<u8>, MdocParseError> {
    let pairs = if let CborValue::Map(pairs) = &device_key.value {
        pairs
    } else {
        return Err(MdocParseError::UnexpectedType(
            "MSO.deviceKeyInfo.deviceKey",
        ));
    };

    let mut found = None;
    for (key, value) in pairs {
        if matches!(key.value, CborValue::Integer(parsed_key) if parsed_key == coordinate_key) {
            if found.is_some() {
                return Err(MdocParseError::DuplicateField(field));
            }
            found = Some(required_bytes(value, field)?.clone());
        }
    }
    found.ok_or(MdocParseError::MissingField(field))
}

fn required_digest_offset(
    value_digests: &CborElement,
    namespace: &str,
    digest_id: u64,
) -> Result<usize, MdocParseError> {
    let namespace_map = required_map_value(value_digests, namespace, "MSO.valueDigests namespace")?;
    let pairs = if let CborValue::Map(pairs) = &namespace_map.value {
        pairs
    } else {
        return Err(MdocParseError::UnexpectedType("MSO.valueDigests namespace"));
    };

    let mut found = None;
    for (key, value) in pairs {
        if matches!(key.value, CborValue::Integer(id) if id == i128::from(digest_id)) {
            if found.is_some() {
                return Err(MdocParseError::DuplicateField("attribute digest in MSO"));
            }
            found = Some(value.start);
        }
    }
    found.ok_or(MdocParseError::MissingField("attribute digest in MSO"))
}

fn parse_signature<N: Nat<4>>(bytes: &[u8], field: &'static str) -> Result<(N, N), MdocParseError> {
    if bytes.len() != 64 {
        return Err(MdocParseError::InvalidLength {
            field,
            expected: 64,
            actual: bytes.len(),
        });
    }
    let (r, s) = bytes.split_at(32);
    Ok((N::from_bytes_be(r), N::from_bytes_be(s)))
}

fn validate_mso_layout(
    cbor_mso_wrapped: &[u8],
    cbor_mso_map_bytes: &[u8],
) -> Result<(), MdocParseError> {
    // SHA-256 padding needs one marker byte and an eight-byte length suffix.
    let max_preimage_len = crate::hash::constants::K_MSO_PREIMAGE_LEN - 9;
    let formatted_len = K_COSE1_PREFIX_LEN
        .checked_add(2)
        .and_then(|len| len.checked_add(cbor_mso_wrapped.len()))
        .ok_or(MdocParseError::TooBig)?;
    if formatted_len > max_preimage_len || cbor_mso_wrapped.len() > u16::MAX as usize {
        return Err(MdocParseError::TooBig);
    }

    // Current circuits assume the deterministic encoding
    // tag(24) + bytes(u16 length) + MSO map bytes.
    if cbor_mso_map_bytes.len() < 256
        || cbor_mso_wrapped.get(..3) != Some(&[0xd8, 0x18, 0x59])
        || cbor_mso_wrapped.len() != cbor_mso_map_bytes.len() + 5
    {
        return Err(MdocParseError::UnsupportedEncoding);
    }

    let encoded_map_len = u16::from_be_bytes([cbor_mso_wrapped[3], cbor_mso_wrapped[4]]) as usize;
    if encoded_map_len != cbor_mso_map_bytes.len() {
        return Err(MdocParseError::UnsupportedEncoding);
    }

    Ok(())
}

fn extract_attrs(
    issuer_signed: &CborElement,
    mdoc_bytes: &[u8],
    value_digests: &CborElement,
) -> Result<Vec<ParsedAttr>, MdocParseError> {
    let mut attrs = Vec::new();
    let namespaces_el = required_map_value(
        issuer_signed,
        "nameSpaces",
        "documents[0].issuerSigned.nameSpaces",
    )?;
    let ns_pairs = if let CborValue::Map(ns_pairs) = &namespaces_el.value {
        ns_pairs
    } else {
        return Err(MdocParseError::UnexpectedType("nameSpaces"));
    };

    let mut namespace_names = std::collections::HashSet::new();
    for (ns_key, ns_val) in ns_pairs {
        let ns_name = if let CborValue::Text(name) = &ns_key.value {
            name.as_str()
        } else {
            return Err(MdocParseError::UnexpectedType("namespace name"));
        };
        if !namespace_names.insert(ns_name) {
            return Err(MdocParseError::DuplicateField(
                "documents[0].issuerSigned.nameSpaces namespace",
            ));
        }
        let items_arr = required_array(ns_val, "namespace items")?;
        for signed_item_el in items_arr {
            // Extracts the raw IssuerSignedItem bytes wrapped in Tag 24.
            let cbor_issuer_signed_item_wrapped = mdoc_bytes
                .get(signed_item_el.start..signed_item_el.end)
                .ok_or(MdocParseError::InvalidValue("IssuerSignedItem byte range"))?;
            let cbor_issuer_signed_item_map =
                required_tagged_bytes(signed_item_el, 24, "IssuerSignedItem tag-24 payload")?;
            let mut attr_parser = CborParser::new(cbor_issuer_signed_item_map);
            let signed_item =
                attr_parser
                    .parse_exact()
                    .map_err(|message| MdocParseError::Cbor {
                        context: "IssuerSignedItem map",
                        message,
                    })?;

            let element_id_el = required_map_value(
                &signed_item,
                "elementIdentifier",
                "IssuerSignedItem.elementIdentifier",
            )?;
            let element_id = if let CborValue::Text(id) = &element_id_el.value {
                id
            } else {
                return Err(MdocParseError::UnexpectedType("elementIdentifier"));
            };
            let element_value_el = required_map_value(
                &signed_item,
                "elementValue",
                "IssuerSignedItem.elementValue",
            )?;
            let cbor_value = cbor_issuer_signed_item_map
                .get(element_value_el.start..element_value_el.end)
                .ok_or(MdocParseError::InvalidValue("elementValue byte range"))?;

            let witness = compute_witness(
                element_id.as_bytes().to_vec(),
                cbor_value.to_vec(),
                cbor_issuer_signed_item_wrapped,
                &signed_item,
                value_digests,
                ns_name,
            )?;

            attrs.push(witness);
        }
    }
    Ok(attrs)
}

fn compute_witness(
    name: Vec<u8>,
    cbor_value: Vec<u8>,
    cbor_issuer_signed_item: &[u8],
    inner_map: &CborElement,
    value_digests: &CborElement,
    namespace: &str,
) -> Result<ParsedAttr, MdocParseError> {
    let pairs = if let CborValue::Map(pairs) = &inner_map.value {
        pairs
    } else {
        return Err(MdocParseError::UnexpectedType("IssuerSignedItem map"));
    };
    if pairs.len() != 4 {
        return Err(MdocParseError::InvalidLength {
            field: "IssuerSignedItem map",
            expected: 4,
            actual: pairs.len(),
        });
    }

    let mut slots = [None; 4];

    let mut length = [0usize; 4];
    let mut digest_id = None;

    for (i, (k, v)) in pairs.iter().enumerate() {
        let key_str = if let CborValue::Text(s) = &k.value {
            s
        } else {
            return Err(MdocParseError::UnexpectedType("IssuerSignedItem key"));
        };

        length[i] = v
            .end
            .checked_sub(k.start)
            .ok_or(MdocParseError::ArithmeticOverflow(
                "IssuerSignedItem field length",
            ))?;

        match key_str.as_str() {
            "digestID" => {
                if slots[0].is_some() {
                    return Err(MdocParseError::DuplicateField("IssuerSignedItem.digestID"));
                }
                slots[0] = Some(i);
                if let CborValue::Integer(n) = v.value {
                    digest_id = Some(
                        u64::try_from(n).map_err(|_| MdocParseError::InvalidValue("digestID"))?,
                    );
                } else {
                    return Err(MdocParseError::UnexpectedType("digestID"));
                }
            }
            "random" => {
                if slots[1].replace(i).is_some() {
                    return Err(MdocParseError::DuplicateField("IssuerSignedItem.random"));
                }
            }
            "elementIdentifier" => {
                if slots[2].replace(i).is_some() {
                    return Err(MdocParseError::DuplicateField(
                        "IssuerSignedItem.elementIdentifier",
                    ));
                }
            }
            "elementValue" => {
                if slots[3].replace(i).is_some() {
                    return Err(MdocParseError::DuplicateField(
                        "IssuerSignedItem.elementValue",
                    ));
                }
            }
            _ => return Err(MdocParseError::UnknownField(key_str.clone())),
        }
    }

    let slot0 = slots[0].ok_or(MdocParseError::MissingField("digestID"))?;
    let slot1 = slots[1].ok_or(MdocParseError::MissingField("random"))?;
    let slot2 = slots[2].ok_or(MdocParseError::MissingField("elementIdentifier"))?;
    let slot3 = slots[3].ok_or(MdocParseError::MissingField("elementValue"))?;

    let permutation = (slot3 << 6) | (slot2 << 4) | (slot1 << 2) | slot0;

    let mut offsets = [0usize; 4];
    // The bytes before the parsed map are the Tag 24 and byte-string headers;
    // the first key's offset additionally includes the map header itself.
    let prefix_len = cbor_issuer_signed_item
        .len()
        .checked_sub(inner_map.end)
        .ok_or(MdocParseError::ArithmeticOverflow(
            "IssuerSignedItem prefix length",
        ))?;
    offsets[0] =
        prefix_len
            .checked_add(pairs[0].0.start)
            .ok_or(MdocParseError::ArithmeticOverflow(
                "IssuerSignedItem first field offset",
            ))?;
    for i in 1..4 {
        offsets[i] =
            offsets[i - 1]
                .checked_add(length[i - 1])
                .ok_or(MdocParseError::ArithmeticOverflow(
                    "IssuerSignedItem field offset",
                ))?;
    }

    let digest_id_val = digest_id.ok_or(MdocParseError::MissingField("digestID"))?;

    let mso_digest_offset_in_preimage =
        required_digest_offset(value_digests, namespace, digest_id_val)?;

    Ok(ParsedAttr {
        name,
        cbor_value,
        cbor_issuer_signed_item: cbor_issuer_signed_item.to_vec(),
        mso_digest_offset_in_preimage,
        field_locator: FieldLocator {
            slot_position: offsets,
            length,
            permutation,
        },
    })
}

#[must_use]
pub fn compute_transcript_hash(transcript: &[u8], doc_type: &str) -> Vec<u8> {
    // Construct the DeviceAuthentication structure:
    // DeviceAuthentication = [
    //   "DeviceAuthentication",
    //   SessionTranscript,
    //   docType,
    //   deviceNameSpaces
    // ]
    let device_authentication_header = K_DEVICE_AUTHENTICATION_HEADER.to_vec();
    let mut doc_type_bytes = Vec::new();
    append_text_len(&mut doc_type_bytes, doc_type.len());
    doc_type_bytes.extend_from_slice(doc_type.as_bytes());

    let device_name_spaces_bytes = vec![0xD8, 0x18, 0x41, 0xA0]; // Tag 24 wrapping an empty map

    let mut device_authentication_cbor = device_authentication_header;
    device_authentication_cbor.extend_from_slice(transcript);
    device_authentication_cbor.extend_from_slice(&doc_type_bytes);
    device_authentication_cbor.extend_from_slice(&device_name_spaces_bytes);

    // Construct the COSE_Sign1 structure:
    // COSE_Sign1 = [
    //   protected,
    //   unprotected,
    //   payload,
    //   signature
    // ]
    let mut cose_sign1_bytes = K_COSE_SIGN1_SIGNING_HEADER.to_vec();

    let mut payload = K_TAG24.to_vec();
    append_bytes_len(&mut payload, device_authentication_cbor.len());
    payload.extend_from_slice(&device_authentication_cbor);

    append_bytes_len(&mut cose_sign1_bytes, payload.len());
    cose_sign1_bytes.extend_from_slice(&payload);

    use sha2::Digest;
    let mut hasher = sha2::Sha256::new();
    hasher.update(&cose_sign1_bytes);
    hasher.finalize().to_vec()
}

fn format_cose_sign1_message(cbor_mso: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(K_COSE_SIGN1_SIGNING_HEADER.len() + 3 + cbor_mso.len());
    buf.extend_from_slice(&K_COSE_SIGN1_SIGNING_HEADER);
    append_bytes_len(&mut buf, cbor_mso.len());
    buf.extend_from_slice(cbor_mso);
    buf
}

#[cfg(test)]
mod tests {
    use compile_algebra::CompileNat;
    use sha2::{Digest, Sha256};

    use super::{
        compute_transcript_hash, compute_witness, extract_attrs, parse_mdoc, parse_signature,
        required_map_value, validate_mso_layout, MdocParseError, MAX_CREDENTIAL_BYTES,
    };
    use crate::cbor::{
        append_bytes_len, append_text_len,
        constants::{K_COSE_SIGN1_SIGNING_HEADER, K_DEVICE_AUTHENTICATION_HEADER},
        parse::CborParser,
    };

    fn wrapped_mso(map_len: usize) -> (Vec<u8>, Vec<u8>) {
        let map = vec![0; map_len];
        let mut wrapped = vec![0xd8, 0x18, 0x59];
        wrapped.extend_from_slice(&(map_len as u16).to_be_bytes());
        wrapped.extend_from_slice(&map);
        (wrapped, map)
    }

    #[test]
    fn validates_fixed_mso_layout() {
        let (valid_wrapped, valid_map) = wrapped_mso(256);
        assert_eq!(validate_mso_layout(&valid_wrapped, &valid_map), Ok(()));

        let (short_wrapped, short_map) = wrapped_mso(255);
        assert_eq!(
            validate_mso_layout(&short_wrapped, &short_map),
            Err(MdocParseError::UnsupportedEncoding)
        );

        let (mut wrong_len_wrapped, wrong_len_map) = wrapped_mso(256);
        wrong_len_wrapped[4] = 1;
        assert_eq!(
            validate_mso_layout(&wrong_len_wrapped, &wrong_len_map),
            Err(MdocParseError::UnsupportedEncoding)
        );

        let (mut trailing_wrapped, trailing_map) = wrapped_mso(256);
        trailing_wrapped.push(0);
        assert_eq!(
            validate_mso_layout(&trailing_wrapped, &trailing_map),
            Err(MdocParseError::UnsupportedEncoding)
        );
    }

    #[test]
    fn rejects_mso_that_exceeds_sha_capacity() {
        let (wrapped, map) = wrapped_mso(2527);
        assert_eq!(
            validate_mso_layout(&wrapped, &map),
            Err(MdocParseError::TooBig)
        );
    }

    #[test]
    fn malformed_mdoc_returns_an_error() {
        assert!(matches!(
            parse_mdoc::<CompileNat<4>>(&[], &[], ""),
            Err(MdocParseError::Cbor {
                context: "root mdoc",
                ..
            })
        ));
    }

    #[test]
    fn truncated_mdoc_returns_an_error() {
        // A map header claiming one entry with nothing following it.
        assert!(matches!(
            parse_mdoc::<CompileNat<4>>(&[0xa1], &[], ""),
            Err(MdocParseError::Cbor {
                context: "root mdoc",
                ..
            })
        ));
    }

    #[test]
    fn oversized_credential_is_rejected_before_decoding() {
        let oversized = vec![0u8; MAX_CREDENTIAL_BYTES + 1];
        assert_eq!(
            parse_mdoc::<CompileNat<4>>(&oversized, &[], "").unwrap_err(),
            MdocParseError::CredentialTooLarge {
                actual: MAX_CREDENTIAL_BYTES + 1,
                max: MAX_CREDENTIAL_BYTES,
            }
        );
    }

    #[test]
    fn credential_at_the_size_limit_is_not_rejected_for_size() {
        // Not a valid mdoc, but it must fail CBOR decoding rather than the
        // size check, proving the boundary itself (== max) is accepted.
        let at_limit = vec![0u8; MAX_CREDENTIAL_BYTES];
        assert!(!matches!(
            parse_mdoc::<CompileNat<4>>(&at_limit, &[], ""),
            Err(MdocParseError::CredentialTooLarge { .. })
        ));
    }

    #[test]
    fn nested_decoy_key_does_not_satisfy_schema() {
        let encoded = [
            0xa1, 0x65, b'o', b'u', b't', b'e', b'r', 0xa1, 0x69, b'd', b'o', b'c', b'u', b'm',
            b'e', b'n', b't', b's', 0x80,
        ];
        let mut parser = CborParser::new(&encoded);
        let root = parser.parse_exact().expect("test CBOR must be valid");

        assert!(matches!(
            required_map_value(&root, "documents", "root.documents"),
            Err(MdocParseError::MissingField("root.documents"))
        ));
    }

    #[test]
    fn duplicate_schema_key_is_rejected() {
        let encoded = [
            0xa2, 0x69, b'd', b'o', b'c', b'u', b'm', b'e', b'n', b't', b's', 0x80, 0x69, b'd',
            b'o', b'c', b'u', b'm', b'e', b'n', b't', b's', 0x80,
        ];
        let mut parser = CborParser::new(&encoded);
        let root = parser.parse_exact().expect("test CBOR must be valid");

        assert!(matches!(
            required_map_value(&root, "documents", "root.documents"),
            Err(MdocParseError::DuplicateField("root.documents"))
        ));
    }

    #[test]
    fn wrong_schema_container_type_is_rejected() {
        let encoded = [
            0xa1, 0x69, b'd', b'o', b'c', b'u', b'm', b'e', b'n', b't', b's', 0x00,
        ];
        assert!(matches!(
            parse_mdoc::<CompileNat<4>>(&encoded, &[], ""),
            Err(MdocParseError::UnexpectedType("root.documents"))
        ));
    }

    #[test]
    fn trailing_cbor_data_is_rejected() {
        assert!(matches!(
            parse_mdoc::<CompileNat<4>>(&[0xa0, 0x00], &[], ""),
            Err(MdocParseError::Cbor {
                context: "root mdoc",
                message,
            }) if message.starts_with("Trailing data after CBOR item")
        ));
    }

    #[test]
    fn malformed_signature_returns_an_error() {
        assert_eq!(
            parse_signature::<CompileNat<4>>(&[0; 63], "issuer signature"),
            Err(MdocParseError::InvalidLength {
                field: "issuer signature",
                expected: 64,
                actual: 63,
            })
        );
    }

    #[test]
    fn short_issuer_auth_array_is_rejected() {
        // issuerAuth with only 2 elements: no payload or signature slot.
        let mut issuer_auth = vec![0x82u8]; // array(2)
        issuer_auth.push(0x40); // bytes(0)
        issuer_auth.push(0x40); // bytes(0)

        let mut issuer_signed = vec![0xa1u8]; // map(1)
        issuer_signed.extend_from_slice(&encoded_text("issuerAuth"));
        issuer_signed.extend_from_slice(&issuer_auth);

        let mut doc0 = vec![0xa1u8]; // map(1)
        doc0.extend_from_slice(&encoded_text("issuerSigned"));
        doc0.extend_from_slice(&issuer_signed);

        let mut root = vec![0xa1u8]; // map(1)
        root.extend_from_slice(&encoded_text("documents"));
        root.push(0x81); // array(1)
        root.extend_from_slice(&doc0);

        assert!(matches!(
            parse_mdoc::<CompileNat<4>>(&root, &[], ""),
            Err(MdocParseError::MissingField("issuerAuth payload"))
        ));
    }

    #[test]
    fn transcript_hash_uses_u32_lengths() {
        // An empty docType gives a fixed 27-byte overhead in DeviceAuthentication.
        let transcript = vec![0; 65_536 - 27];
        let actual = compute_transcript_hash(&transcript, "");

        let mut device_authentication = K_DEVICE_AUTHENTICATION_HEADER.to_vec();
        device_authentication.extend_from_slice(&transcript);
        device_authentication.push(0x60);
        device_authentication.extend_from_slice(&[0xd8, 0x18, 0x41, 0xa0]);
        assert_eq!(device_authentication.len(), 65_536);

        let mut expected_preimage = K_COSE_SIGN1_SIGNING_HEADER.to_vec();
        expected_preimage.extend_from_slice(&[0x5a, 0x00, 0x01, 0x00, 0x07]);
        expected_preimage.extend_from_slice(&[0xd8, 0x18, 0x5a, 0x00, 0x01, 0x00, 0x00]);
        expected_preimage.extend_from_slice(&device_authentication);
        let expected = Sha256::digest(&expected_preimage).to_vec();

        assert_eq!(actual, expected);
    }

    // Builds one IssuerSignedItem field (a text key plus an arbitrary
    // pre-encoded CBOR value) at the end of `buf`, returning the key's start
    // offset and the pair's total byte length. Offsets/lengths are read back
    // from `buf.len()` as they are built, independent of the parser under
    // test, so they serve as a trustworthy expectation for compute_witness.
    fn push_field(buf: &mut Vec<u8>, key: &str, encoded_value: &[u8]) -> (usize, usize) {
        let start = buf.len();
        append_text_len(buf, key.len());
        buf.extend_from_slice(key.as_bytes());
        buf.extend_from_slice(encoded_value);
        (start, buf.len() - start)
    }

    fn encoded_bytes(content: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        append_bytes_len(&mut out, content.len());
        out.extend_from_slice(content);
        out
    }

    fn encoded_text(content: &str) -> Vec<u8> {
        let mut out = Vec::new();
        append_text_len(&mut out, content.len());
        out.extend_from_slice(content.as_bytes());
        out
    }

    #[test]
    fn compute_witness_supports_non_canonical_field_order() {
        // Physical order is the reverse of canonical order
        // (digestID, random, elementIdentifier, elementValue), proving
        // compute_witness locates fields by name instead of position.
        let mut item_map = vec![0xa4u8]; // map(4)
        let (ev_start, ev_len) = push_field(&mut item_map, "elementValue", &encoded_bytes(&[1, 2]));
        let (ei_start, ei_len) =
            push_field(&mut item_map, "elementIdentifier", &encoded_text("attr"));
        let (rand_start, rand_len) =
            push_field(&mut item_map, "random", &encoded_bytes(&[0xaa; 8]));
        let (did_start, did_len) = push_field(&mut item_map, "digestID", &[0x00]);

        let mut item_tag_bytes = vec![0xd8, 0x18];
        append_bytes_len(&mut item_tag_bytes, item_map.len());
        item_tag_bytes.extend_from_slice(&item_map);

        let mut inner_parser = CborParser::new(&item_map);
        let inner_map = inner_parser
            .parse_exact()
            .expect("hand-built item map must parse");

        let mut value_digests_bytes = vec![0xa1u8];
        value_digests_bytes.extend_from_slice(&encoded_text("ns1"));
        value_digests_bytes.push(0xa1); // map(1): {0: bstr(32)}
        value_digests_bytes.push(0x00);
        value_digests_bytes.extend_from_slice(&encoded_bytes(&[0xbb; 32]));
        let mut vd_parser = CborParser::new(&value_digests_bytes);
        let value_digests = vd_parser
            .parse_exact()
            .expect("hand-built value_digests must parse");

        let witness = compute_witness(
            b"attr".to_vec(),
            vec![1, 2],
            &item_tag_bytes,
            &inner_map,
            &value_digests,
            "ns1",
        )
        .expect("non-canonical field order must still parse");

        assert_eq!(witness.name, b"attr");
        // permutation packs (slot3<<6 | slot2<<4 | slot1<<2 | slot0), where
        // each slotN is the physical position of canonical field N. Here
        // digestID is physically last (3), random third (2),
        // elementIdentifier second (1), elementValue first (0):
        // (0<<6)|(1<<4)|(2<<2)|3 = 0x1b.
        assert_eq!(witness.field_locator.permutation, 0x1b);

        let prefix_len = item_tag_bytes.len() - item_map.len();
        let expected_offsets = [
            prefix_len + ev_start,
            prefix_len + ei_start,
            prefix_len + rand_start,
            prefix_len + did_start,
        ];
        let expected_lengths = [ev_len, ei_len, rand_len, did_len];
        assert_eq!(witness.field_locator.slot_position, expected_offsets);
        assert_eq!(witness.field_locator.length, expected_lengths);

        // Independent structural check: the fields tile the item exactly.
        let last = expected_offsets[3] + expected_lengths[3];
        assert_eq!(last, item_tag_bytes.len());
    }

    #[test]
    fn duplicate_field_inside_issuer_signed_item_is_rejected() {
        // Exactly 4 pairs (so the length check passes), but "digestID"
        // appears twice and "random" is missing.
        let mut item_map = vec![0xa4u8];
        push_field(&mut item_map, "digestID", &[0x00]);
        push_field(&mut item_map, "digestID", &[0x01]);
        push_field(&mut item_map, "elementIdentifier", &encoded_text("attr"));
        push_field(&mut item_map, "elementValue", &encoded_bytes(&[1, 2]));

        let mut item_tag_bytes = vec![0xd8, 0x18];
        append_bytes_len(&mut item_tag_bytes, item_map.len());
        item_tag_bytes.extend_from_slice(&item_map);

        let mut inner_parser = CborParser::new(&item_map);
        let inner_map = inner_parser
            .parse_exact()
            .expect("hand-built item map must parse");
        let mut vd_parser = CborParser::new(&[0xa0]);
        let value_digests = vd_parser.parse_exact().expect("empty map must parse");

        assert_eq!(
            compute_witness(
                b"attr".to_vec(),
                vec![1, 2],
                &item_tag_bytes,
                &inner_map,
                &value_digests,
                "ns1",
            )
            .unwrap_err(),
            MdocParseError::DuplicateField("IssuerSignedItem.digestID")
        );
    }

    #[test]
    fn unknown_field_inside_issuer_signed_item_is_rejected() {
        let mut item_map = vec![0xa4u8];
        push_field(&mut item_map, "digestID", &[0x00]);
        push_field(&mut item_map, "random", &encoded_bytes(&[0xaa; 8]));
        push_field(&mut item_map, "elementIdentifier", &encoded_text("attr"));
        push_field(&mut item_map, "somethingElse", &encoded_bytes(&[1, 2]));

        let mut item_tag_bytes = vec![0xd8, 0x18];
        append_bytes_len(&mut item_tag_bytes, item_map.len());
        item_tag_bytes.extend_from_slice(&item_map);

        let mut inner_parser = CborParser::new(&item_map);
        let inner_map = inner_parser
            .parse_exact()
            .expect("hand-built item map must parse");
        let mut vd_parser = CborParser::new(&[0xa0]);
        let value_digests = vd_parser.parse_exact().expect("empty map must parse");

        assert_eq!(
            compute_witness(
                b"attr".to_vec(),
                vec![1, 2],
                &item_tag_bytes,
                &inner_map,
                &value_digests,
                "ns1",
            )
            .unwrap_err(),
            MdocParseError::UnknownField("somethingElse".to_string())
        );
    }

    #[test]
    fn duplicate_namespace_is_rejected() {
        // issuerSigned.nameSpaces with the same namespace key twice.
        let mut name_spaces = vec![0xa2u8];
        name_spaces.extend_from_slice(&encoded_text("ns1"));
        name_spaces.push(0x80); // empty array
        name_spaces.extend_from_slice(&encoded_text("ns1"));
        name_spaces.push(0x80); // empty array

        let mut issuer_signed_bytes = vec![0xa1u8];
        issuer_signed_bytes.extend_from_slice(&encoded_text("nameSpaces"));
        issuer_signed_bytes.extend_from_slice(&name_spaces);

        let mut is_parser = CborParser::new(&issuer_signed_bytes);
        let issuer_signed = is_parser
            .parse_exact()
            .expect("hand-built issuerSigned must parse");
        let mut vd_parser = CborParser::new(&[0xa0]);
        let value_digests = vd_parser.parse_exact().expect("empty map must parse");

        assert_eq!(
            extract_attrs(&issuer_signed, &issuer_signed_bytes, &value_digests).unwrap_err(),
            MdocParseError::DuplicateField("documents[0].issuerSigned.nameSpaces namespace")
        );
    }

    #[test]
    fn missing_digest_in_value_digests_is_rejected() {
        // A well-formed item whose digestID has no corresponding entry in
        // the (empty) valueDigests table for its namespace.
        let mut item_map = vec![0xa4u8];
        push_field(&mut item_map, "digestID", &[0x00]);
        push_field(&mut item_map, "random", &encoded_bytes(&[0xaa; 8]));
        push_field(&mut item_map, "elementIdentifier", &encoded_text("attr"));
        push_field(&mut item_map, "elementValue", &encoded_bytes(&[1, 2]));

        let mut item_tag_bytes = vec![0xd8, 0x18];
        append_bytes_len(&mut item_tag_bytes, item_map.len());
        item_tag_bytes.extend_from_slice(&item_map);

        let mut inner_parser = CborParser::new(&item_map);
        let inner_map = inner_parser
            .parse_exact()
            .expect("hand-built item map must parse");
        // value_digests has namespace "ns1" but no digestID 0 entry.
        let mut value_digests_bytes = vec![0xa1u8];
        value_digests_bytes.extend_from_slice(&encoded_text("ns1"));
        value_digests_bytes.push(0xa0);
        let mut vd_parser = CborParser::new(&value_digests_bytes);
        let value_digests = vd_parser
            .parse_exact()
            .expect("hand-built value_digests must parse");

        assert_eq!(
            compute_witness(
                b"attr".to_vec(),
                vec![1, 2],
                &item_tag_bytes,
                &inner_map,
                &value_digests,
                "ns1",
            )
            .unwrap_err(),
            MdocParseError::MissingField("attribute digest in MSO")
        );
    }
}
