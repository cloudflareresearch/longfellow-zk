// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

// Parses a MdocCredential and locates the MSO, issuerAuth, secret_com item,
// and circuit offsets. Size and nesting limits bound work on untrusted input.
//
// The parser only locates structure. The circuits verify the signature, hash,
// and attribute relation.

use crate::error::MoleParseError;

// Enforced before CBOR decoding to bound work on untrusted credentials.
pub const MAX_CREDENTIAL_BYTES: usize = 8192;

// Bounds recursive CBOR parsing on constrained stacks.
pub const MAX_CBOR_DEPTH: usize = 32;

// Unused CBOR values are retained so parsing consumes their full encoding.
#[derive(Debug, Clone)]
#[allow(dead_code)]
enum CborValue {
    Integer(i128),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<CborElement>),
    Map(Vec<(CborElement, CborElement)>),
    Tag(u64, Box<CborElement>),
    Simple(u8),
    Float16(u16),
    Float32(u32),
    Float64(u64),
}

#[derive(Debug, Clone)]
struct CborElement {
    value: CborValue,
    start: usize,
    end: usize,
}

struct CborParser<'a> {
    data: &'a [u8],
    offset: usize,
}

impl<'a> CborParser<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, offset: 0 }
    }

    fn read_byte(&mut self) -> Result<u8, String> {
        if self.offset >= self.data.len() {
            return Err("Unexpected EOF".to_string());
        }
        let b = self.data[self.offset];
        self.offset += 1;
        Ok(b)
    }

    fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], String> {
        let end = self
            .offset
            .checked_add(len)
            .ok_or_else(|| "CBOR length overflow".to_string())?;
        let res = self
            .data
            .get(self.offset..end)
            .ok_or_else(|| "Unexpected EOF".to_string())?;
        self.offset = end;
        Ok(res)
    }

    fn remaining(&self) -> u64 {
        (self.data.len() - self.offset) as u64
    }

    fn parse_val(&mut self, depth: usize) -> Result<CborElement, String> {
        let start = self.offset;
        let b = self.read_byte()?;
        let major = b >> 5;
        let info = b & 0x1f;

        let val = match info {
            0..=23 => u64::from(info),
            24 => u64::from(self.read_byte()?),
            25 => {
                let bytes = self.read_bytes(2)?;
                u64::from(u16::from_be_bytes([bytes[0], bytes[1]]))
            }
            26 => {
                let bytes = self.read_bytes(4)?;
                u64::from(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
            }
            27 => {
                let bytes = self.read_bytes(8)?;
                u64::from_be_bytes([
                    bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
                ])
            }
            31 => return Err("Indefinite-length CBOR encoding is not supported".to_string()),
            _ => return Err(format!("Unsupported length info: {info}")),
        };

        let value = match major {
            0 => CborValue::Integer(i128::from(val)),
            1 => CborValue::Integer(-1 - i128::from(val)),
            2 => {
                let len = usize::try_from(val)
                    .map_err(|_| "CBOR byte string length does not fit usize".to_string())?;
                CborValue::Bytes(self.read_bytes(len)?.to_vec())
            }
            3 => {
                let len = usize::try_from(val)
                    .map_err(|_| "CBOR text string length does not fit usize".to_string())?;
                let bytes = self.read_bytes(len)?;
                CborValue::Text(String::from_utf8(bytes.to_vec()).map_err(|e| e.to_string())?)
            }
            4 => {
                if depth >= MAX_CBOR_DEPTH {
                    return Err("CBOR nesting depth limit exceeded".to_string());
                }
                if val > self.remaining() {
                    return Err("CBOR array length exceeds remaining input".to_string());
                }
                let count = usize::try_from(val)
                    .map_err(|_| "CBOR array length does not fit usize".to_string())?;
                let mut arr = Vec::new();
                for _ in 0..count {
                    arr.push(self.parse_val(depth + 1)?);
                }
                CborValue::Array(arr)
            }
            5 => {
                if depth >= MAX_CBOR_DEPTH {
                    return Err("CBOR nesting depth limit exceeded".to_string());
                }
                let pair_bytes = val
                    .checked_mul(2)
                    .ok_or_else(|| "CBOR map length overflow".to_string())?;
                if pair_bytes > self.remaining() {
                    return Err("CBOR map length exceeds remaining input".to_string());
                }
                let count = usize::try_from(val)
                    .map_err(|_| "CBOR map length does not fit usize".to_string())?;
                let mut map = Vec::new();
                for _ in 0..count {
                    let k = self.parse_val(depth + 1)?;
                    let v = self.parse_val(depth + 1)?;
                    map.push((k, v));
                }
                CborValue::Map(map)
            }
            6 => {
                if depth >= MAX_CBOR_DEPTH {
                    return Err("CBOR nesting depth limit exceeded".to_string());
                }
                CborValue::Tag(val, Box::new(self.parse_val(depth + 1)?))
            }
            7 => match info {
                0..=23 => CborValue::Simple(info),
                24 => CborValue::Simple(
                    u8::try_from(val)
                        .map_err(|_| "CBOR simple value does not fit u8".to_string())?,
                ),
                25 => CborValue::Float16(
                    u16::try_from(val)
                        .map_err(|_| "CBOR half-float bits do not fit u16".to_string())?,
                ),
                26 => CborValue::Float32(
                    u32::try_from(val).map_err(|_| "CBOR float bits do not fit u32".to_string())?,
                ),
                27 => CborValue::Float64(val),
                _ => return Err(format!("Unsupported simple value info: {info}")),
            },
            _ => return Err(format!("Unsupported major type: {major}")),
        };

        Ok(CborElement {
            value,
            start,
            end: self.offset,
        })
    }

    /// Parses one CBOR item and rejects any trailing bytes after it.
    fn parse_exact(&mut self) -> Result<CborElement, String> {
        let element = self.parse_val(0)?;
        if self.offset != self.data.len() {
            return Err(format!(
                "Trailing data after CBOR item: {} bytes",
                self.data.len() - self.offset
            ));
        }
        Ok(element)
    }
}

/// Parsed issuerAuth fields.
#[derive(Clone, Debug)]
pub struct IssuerAuth {
    pub protected_header: Vec<u8>,
    pub signature: Vec<u8>,
}

/// The secret_com `IssuerSignedItem`.
#[derive(Clone, Debug)]
pub struct SecretComItem {
    pub namespace: String,
    pub digest_id: u64,
    /// Raw item bytes as encoded in the credential.
    pub bytes: Vec<u8>,
    /// CBOR field locations for the predicate witness.
    pub field_offsets: mole_zk_circuits::predicate::concrete::ItemFieldOffsets,
}

/// Parsed credential data and offsets used by the predicate circuit.
#[derive(Clone, Debug)]
pub struct MdocCredential {
    pub issuer_auth: IssuerAuth,
    pub mso_bytes: Vec<u8>,
    /// Byte offset, within `mso_bytes`, of the `docType` key.
    pub doc_type_offset: usize,
    /// Byte offset, within `mso_bytes`, of the `validFrom` key.
    pub valid_from_offset: usize,
    /// Byte offset, within `mso_bytes`, of the `validUntil` key.
    pub valid_until_offset: usize,
    /// Offset of the item's digest entry in `valueDigests`.
    pub digest_offset: usize,
    pub secret_com_item: SecretComItem,
}

fn require_map<'a>(
    el: &'a CborElement,
    field: &'static str,
) -> Result<&'a [(CborElement, CborElement)], MoleParseError> {
    match &el.value {
        CborValue::Map(pairs) => Ok(pairs),
        _ => Err(MoleParseError::UnexpectedType(field)),
    }
}

fn require_array<'a>(
    el: &'a CborElement,
    field: &'static str,
) -> Result<&'a [CborElement], MoleParseError> {
    match &el.value {
        CborValue::Array(items) => Ok(items),
        _ => Err(MoleParseError::UnexpectedType(field)),
    }
}

fn require_bytes<'a>(
    el: &'a CborElement,
    field: &'static str,
) -> Result<&'a [u8], MoleParseError> {
    match &el.value {
        CborValue::Bytes(b) => Ok(b),
        _ => Err(MoleParseError::UnexpectedType(field)),
    }
}

fn require_text<'a>(
    el: &'a CborElement,
    field: &'static str,
) -> Result<&'a str, MoleParseError> {
    match &el.value {
        CborValue::Text(s) => Ok(s),
        _ => Err(MoleParseError::UnexpectedType(field)),
    }
}

/// Returns the byte string wrapped by `tag(24, bstr(...))`.
fn unwrap_tag24<'a>(
    el: &'a CborElement,
    field: &'static str,
) -> Result<&'a [u8], MoleParseError> {
    match &el.value {
        CborValue::Tag(24, inner) => require_bytes(inner, field),
        _ => Err(MoleParseError::UnexpectedType(field)),
    }
}

/// Looks up a text key in a decoded CBOR map, rejecting ambiguous duplicate
/// keys rather than silently returning the first or last match.
fn map_lookup_text<'a>(
    pairs: &'a [(CborElement, CborElement)],
    key: &str,
    field: &'static str,
) -> Result<Option<&'a CborElement>, MoleParseError> {
    let mut found = None;
    for (k, v) in pairs {
        if matches!(&k.value, CborValue::Text(s) if s == key) {
            if found.is_some() {
                return Err(MoleParseError::DuplicateField(field));
            }
            found = Some(v);
        }
    }
    Ok(found)
}

fn require_map_text<'a>(
    el: &'a CborElement,
    key: &str,
    field: &'static str,
) -> Result<&'a CborElement, MoleParseError> {
    map_lookup_text(require_map(el, field)?, key, field)?
        .ok_or(MoleParseError::MissingField(field))
}

/// Like `map_lookup_text`, also returning the matching key and its offset.
fn map_lookup_text_kv<'a>(
    pairs: &'a [(CborElement, CborElement)],
    key: &str,
    field: &'static str,
) -> Result<Option<(&'a CborElement, &'a CborElement)>, MoleParseError> {
    let mut found = None;
    for (k, v) in pairs {
        if matches!(&k.value, CborValue::Text(s) if s == key) {
            if found.is_some() {
                return Err(MoleParseError::DuplicateField(field));
            }
            found = Some((k, v));
        }
    }
    Ok(found)
}

/// Looks up an unsigned-integer key in a decoded CBOR map, rejecting
/// ambiguous duplicate keys.
fn map_lookup_unsigned<'a>(
    pairs: &'a [(CborElement, CborElement)],
    key: i128,
    field: &'static str,
) -> Result<Option<&'a CborElement>, MoleParseError> {
    let mut found = None;
    for (k, v) in pairs {
        if matches!(&k.value, CborValue::Integer(n) if *n == key) {
            if found.is_some() {
                return Err(MoleParseError::DuplicateField(field));
            }
            found = Some(v);
        }
    }
    Ok(found)
}

/// Computes the predicate circuit's field locations for a four-field item map.
fn compute_item_field_offsets(
    item_pairs: &[(CborElement, CborElement)],
    header_len: usize,
) -> Result<mole_zk_circuits::predicate::concrete::ItemFieldOffsets, MoleParseError> {
    if item_pairs.len() != 4 {
        return Err(MoleParseError::InvalidValue(
            "IssuerSignedItem must have exactly 4 fields",
        ));
    }

    let mut slots: [Option<usize>; 4] = [None; 4];
    let mut length = [0usize; 4];

    for (physical_idx, (k, v)) in item_pairs.iter().enumerate() {
        let key_str = match &k.value {
            CborValue::Text(s) => s.as_str(),
            _ => return Err(MoleParseError::UnexpectedType("IssuerSignedItem key")),
        };
        let logical_slot = match key_str {
            "digestID" => 0,
            "random" => 1,
            "elementIdentifier" => 2,
            "elementValue" => 3,
            _ => return Err(MoleParseError::InvalidValue("IssuerSignedItem key")),
        };
        if slots[logical_slot].is_some() {
            return Err(MoleParseError::DuplicateField("IssuerSignedItem field"));
        }
        slots[logical_slot] = Some(physical_idx);

        length[physical_idx] = v
            .end
            .checked_sub(k.start)
            .ok_or(MoleParseError::InvalidValue(
                "IssuerSignedItem field length",
            ))?;
    }

    // Physical slot 0 starts right after the item's header (Tag-24 +
    // byte-string length prefix); each subsequent physical slot starts
    // exactly where the previous one ends (no gaps, no overlaps).
    let mut slot_position = [0usize; 4];
    slot_position[0] = header_len
        .checked_add(item_pairs[0].0.start)
        .ok_or(MoleParseError::InvalidValue(
            "IssuerSignedItem offset overflow",
        ))?;
    for i in 1..4 {
        slot_position[i] = slot_position[i - 1]
            .checked_add(length[i - 1])
            .ok_or(MoleParseError::InvalidValue(
                "IssuerSignedItem offset overflow",
            ))?;
    }

    let permutation = [
        slots[0].ok_or(MoleParseError::MissingField("IssuerSignedItem.digestID"))?,
        slots[1].ok_or(MoleParseError::MissingField("IssuerSignedItem.random"))?,
        slots[2].ok_or(MoleParseError::MissingField(
            "IssuerSignedItem.elementIdentifier",
        ))?,
        slots[3].ok_or(MoleParseError::MissingField(
            "IssuerSignedItem.elementValue",
        ))?,
    ];

    Ok(mole_zk_circuits::predicate::concrete::ItemFieldOffsets {
        slot_position,
        length,
        permutation,
    })
}

/// True for a fixed-width `tag(0, text(20))` date-time value.
fn is_tdate20(el: &CborElement) -> bool {
    matches!(
        &el.value,
        CborValue::Tag(0, inner) if matches!(&inner.value, CborValue::Text(s) if s.len() == 20)
    )
}

/// Parses a MdocCredential into the data needed by the predicate circuit.
pub fn parse_mdoc_credential(cred: &[u8]) -> Result<MdocCredential, MoleParseError> {
    if cred.len() > MAX_CREDENTIAL_BYTES {
        return Err(MoleParseError::CredentialTooLarge {
            actual: cred.len(),
            max: MAX_CREDENTIAL_BYTES,
        });
    }

    let mut root_parser = CborParser::new(cred);
    let root = root_parser
        .parse_exact()
        .map_err(|message| MoleParseError::Cbor {
            context: "root MdocCredential",
            message,
        })?;

    // Step 1: top-level MdocCredential map, key 2 -> tag-24 IssuerSigned.
    let root_pairs = require_map(&root, "root MdocCredential")?;
    let issuer_signed_tag = map_lookup_unsigned(root_pairs, 2, "root[2] (IssuerSigned)")?
        .ok_or(MoleParseError::MissingField("root[2] (IssuerSigned)"))?;
    let issuer_signed_bytes = unwrap_tag24(issuer_signed_tag, "root[2] tag-24 payload")?.to_vec();

    let mut issuer_signed_parser = CborParser::new(&issuer_signed_bytes);
    let issuer_signed =
        issuer_signed_parser
            .parse_exact()
            .map_err(|message| MoleParseError::Cbor {
                context: "IssuerSigned",
                message,
            })?;

    // Step 2: issuerAuth (COSE_Sign1: [protected, unprotected, payload,
    // signature]) and the tag-24 MSO it carries as its payload.
    let issuer_auth_el = require_map_text(&issuer_signed, "issuerAuth", "IssuerSigned.issuerAuth")?;
    let issuer_auth_arr = require_array(issuer_auth_el, "IssuerSigned.issuerAuth")?;
    let [protected, _unprotected, payload, signature_el, ..] = issuer_auth_arr else {
        return Err(MoleParseError::InvalidValue(
            "IssuerSigned.issuerAuth (COSE_Sign1)",
        ));
    };
    let protected_header = require_bytes(protected, "issuerAuth.protected")?.to_vec();
    let signature = require_bytes(signature_el, "issuerAuth.signature")?.to_vec();
    let payload_wrapped = require_bytes(payload, "issuerAuth.payload")?;

    let mut mso_tag_parser = CborParser::new(payload_wrapped);
    let mso_tag = mso_tag_parser
        .parse_exact()
        .map_err(|message| MoleParseError::Cbor {
            context: "issuerAuth payload",
            message,
        })?;
    let mso_bytes = unwrap_tag24(&mso_tag, "issuerAuth payload tag-24")?.to_vec();
    let issuer_auth = IssuerAuth {
        protected_header,
        signature,
    };

    // Step 3: exactly one secret_com IssuerSignedItem, across all namespaces.
    let namespaces_el = require_map_text(&issuer_signed, "nameSpaces", "IssuerSigned.nameSpaces")?;
    let namespace_pairs = require_map(namespaces_el, "IssuerSigned.nameSpaces")?;

    let mut seen_namespaces = std::collections::HashSet::new();
    let mut secret_com_item: Option<SecretComItem> = None;
    let mut match_count = 0usize;

    for (ns_key, ns_val) in namespace_pairs {
        let namespace = require_text(ns_key, "nameSpaces key")?;
        if !seen_namespaces.insert(namespace) {
            return Err(MoleParseError::DuplicateField("nameSpaces namespace"));
        }
        let items = require_array(ns_val, "nameSpaces value")?;

        for item_el in items {
            let item_map_bytes = unwrap_tag24(item_el, "IssuerSignedItem tag-24 payload")?;
            let mut item_parser = CborParser::new(item_map_bytes);
            let item_map =
                item_parser
                    .parse_exact()
                    .map_err(|message| MoleParseError::Cbor {
                        context: "IssuerSignedItem",
                        message,
                    })?;
            let item_pairs = require_map(&item_map, "IssuerSignedItem")?;

            let element_id = map_lookup_text(
                item_pairs,
                "elementIdentifier",
                "IssuerSignedItem.elementIdentifier",
            )?;
            let is_secret_com = matches!(
                element_id,
                Some(el) if matches!(&el.value, CborValue::Text(s) if s == "secret_com")
            );
            if !is_secret_com {
                continue;
            }

            match_count += 1;
            if match_count > 1 {
                return Err(MoleParseError::DuplicateField(
                    "secret_com IssuerSignedItem",
                ));
            }

            let digest_id_el =
                map_lookup_text(item_pairs, "digestID", "IssuerSignedItem.digestID")?
                    .ok_or(MoleParseError::MissingField("IssuerSignedItem.digestID"))?;
            let digest_id = match &digest_id_el.value {
                CborValue::Integer(n) if *n >= 0 => u64::try_from(*n)
                    .map_err(|_| MoleParseError::InvalidValue("IssuerSignedItem.digestID"))?,
                _ => {
                    return Err(MoleParseError::UnexpectedType(
                        "IssuerSignedItem.digestID",
                    ))
                }
            };
            map_lookup_text(item_pairs, "random", "IssuerSignedItem.random")?
                .ok_or(MoleParseError::MissingField("IssuerSignedItem.random"))?;
            map_lookup_text(item_pairs, "elementValue", "IssuerSignedItem.elementValue")?.ok_or(
                MoleParseError::MissingField("IssuerSignedItem.elementValue"),
            )?;

            let secret_com_item_bytes = issuer_signed_bytes
                .get(item_el.start..item_el.end)
                .ok_or(MoleParseError::InvalidValue(
                    "IssuerSignedItem byte range",
                ))?
                .to_vec();
            // The predicate circuit only supports a 4-byte Tag-24 +
            // byte-string-length header (0xD8 0x18 0x58 <len>), which
            // encodes byte-string lengths 24..=255.
            let header_len = secret_com_item_bytes
                .len()
                .checked_sub(item_map_bytes.len())
                .ok_or(MoleParseError::InvalidValue(
                    "IssuerSignedItem header length",
                ))?;
            if header_len != 4 {
                return Err(MoleParseError::InvalidValue(
                    "IssuerSignedItem length encoding unsupported by the predicate circuit",
                ));
            }
            let field_offsets = compute_item_field_offsets(item_pairs, header_len)?;

            secret_com_item = Some(SecretComItem {
                namespace: namespace.to_string(),
                digest_id,
                bytes: secret_com_item_bytes,
                field_offsets,
            });
        }
    }

    let secret_com_item =
        secret_com_item.ok_or(MoleParseError::MissingField("secret_com IssuerSignedItem"))?;

    // Step 4: locate validFrom/validUntil and the winning item's digest
    // entry within the MSO itself. mso_bytes is parsed standalone here
    // (offset 0 == the start of mso_bytes), so every element's `.start`
    // below is already relative to mso_bytes, matching what the
    // predicate circuit's offset wires expect.
    let mut mso_parser = CborParser::new(&mso_bytes);
    let mso_root = mso_parser
        .parse_exact()
        .map_err(|message| MoleParseError::Cbor { context: "MSO", message })?;

    let (doc_type_key, doc_type_value) = map_lookup_text_kv(&require_map(&mso_root, "MSO")?, "docType", "MSO.docType")?
        .ok_or(MoleParseError::MissingField("MSO.docType"))?;
    require_text(doc_type_value, "MSO.docType")?;

    let validity_info = require_map_text(&mso_root, "validityInfo", "MSO.validityInfo")?;
    let validity_pairs = require_map(validity_info, "MSO.validityInfo")?;
    let (valid_from_key, valid_from_value) =
        map_lookup_text_kv(validity_pairs, "validFrom", "MSO.validityInfo.validFrom")?
            .ok_or(MoleParseError::MissingField("MSO.validityInfo.validFrom"))?;
    if !is_tdate20(valid_from_value) {
        return Err(MoleParseError::InvalidValue("MSO.validityInfo.validFrom"));
    }
    let (valid_until_key, valid_until_value) =
        map_lookup_text_kv(validity_pairs, "validUntil", "MSO.validityInfo.validUntil")?
            .ok_or(MoleParseError::MissingField("MSO.validityInfo.validUntil"))?;
    if !is_tdate20(valid_until_value) {
        return Err(MoleParseError::InvalidValue("MSO.validityInfo.validUntil"));
    }

    let value_digests = require_map_text(&mso_root, "valueDigests", "MSO.valueDigests")?;
    let value_digests_pairs = require_map(value_digests, "MSO.valueDigests")?;
    let digest_table = map_lookup_text(
        value_digests_pairs,
        &secret_com_item.namespace,
        "MSO.valueDigests[namespace]",
    )?
    .ok_or(MoleParseError::MissingField("MSO.valueDigests[namespace]"))?;
    let digest_table_pairs = require_map(digest_table, "MSO.valueDigests[namespace]")?;
    let digest_value = map_lookup_unsigned(
        digest_table_pairs,
        i128::from(secret_com_item.digest_id),
        "MSO.valueDigests[namespace][digestID]",
    )?
    .ok_or(MoleParseError::MissingField(
        "MSO.valueDigests[namespace][digestID]",
    ))?;
    match &digest_value.value {
        CborValue::Bytes(b) if b.len() == 32 => {}
        _ => {
            return Err(MoleParseError::InvalidValue(
                "MSO.valueDigests[namespace][digestID] must be a 32-byte digest",
            ))
        }
    }

    Ok(MdocCredential {
        issuer_auth,
        mso_bytes,
        doc_type_offset: doc_type_key.start,
        valid_from_offset: valid_from_key.start,
        valid_until_offset: valid_until_key.start,
        digest_offset: digest_value.start,
        secret_com_item,
    })
}
