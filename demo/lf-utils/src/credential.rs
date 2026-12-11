// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

//! Credential issuance, parsing, and verification.

use crate::cbor::{self, canonical_map};
use crate::cose;
use crate::error::{Context, Error, Result};
use crate::mso::{self, ValidityInfo};
use crate::time::UnixSeconds;
use ciborium::Value;
use getrandom::rand_core::TryRng;
use getrandom::SysRng;
use p256::ecdsa::{SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};

/// Parameters for credential issuance.
pub struct IssueParams<'a> {
    /// The holder-provided `secret_com` commitment.
    pub commitment: [u8; 32],
    pub issuer_key: &'a SigningKey,
    /// Whole-second UTC timestamps.
    pub signed: UnixSeconds,
    pub valid_from: UnixSeconds,
    pub valid_until: UnixSeconds,
}

/// Credential issuance output.
pub struct IssueResult {
    pub credential_cbor: Vec<u8>,
    pub issuer_public_key: VerifyingKey,
    pub key_id: String,
    /// Tag-24-wrapped issuer-signed item.
    pub tagged_item_bytes: Vec<u8>,
    /// Tag-24-wrapped MSO.
    pub tagged_mso_bytes: Vec<u8>,
    /// Issuer-generated digest salt.
    pub item_random: [u8; mso::ISSUER_RANDOM_LEN],
}

/// Issues a credential with one `secret_com` claim.
pub fn issue(params: &IssueParams) -> Result<IssueResult> {
    if params.valid_from >= params.valid_until {
        return Err(Error::msg(format!(
            "validFrom ({}) must be before validUntil ({})",
            params.valid_from, params.valid_until
        )));
    }

    let mut item_random = [0u8; mso::ISSUER_RANDOM_LEN];
    SysRng
        .try_fill_bytes(&mut item_random)
        .context("generate IssuerSignedItem.random")?;

    let item_value = canonical_map(vec![
        (Value::from("digestID"), Value::from(0u64)),
        (Value::from("random"), Value::from(item_random.to_vec())),
        (
            Value::from("elementIdentifier"),
            Value::from(mso::ELEMENT_IDENTIFIER),
        ),
        (
            Value::from("elementValue"),
            Value::from(params.commitment.to_vec()),
        ),
    ])
    .context("encode IssuerSignedItem")?;
    let item_bytes = cbor::encode(&item_value)?;
    let tagged_item_bytes = cbor::encode(&cbor::tag24(item_bytes.clone()))?;
    let item_digest: [u8; 32] = Sha256::digest(&tagged_item_bytes).into();

    let validity = ValidityInfo {
        signed: params.signed,
        valid_from: params.valid_from,
        valid_until: params.valid_until,
    };
    let mso_bytes =
        cbor::encode(&mso::build_mso(&item_digest, &validity)?).context("encode MSO")?;
    let tagged_mso_bytes = cbor::encode(&cbor::tag24(mso_bytes))?;

    let issuer_auth_value = cose::sign_mso(params.issuer_key, &tagged_mso_bytes)?;

    let name_spaces = canonical_map(vec![(
        Value::from(mso::NAMESPACE),
        Value::Array(vec![cbor::tag24(item_bytes)]),
    )])?;
    let issuer_signed_value = canonical_map(vec![
        (Value::from("issuerAuth"), issuer_auth_value),
        (Value::from("nameSpaces"), name_spaces),
    ])
    .context("encode IssuerSigned")?;
    let issuer_signed_bytes = cbor::encode(&issuer_signed_value)?;

    let envelope_value = canonical_map(vec![
        (Value::from(0u64), Value::from(mso::PROFILE)),
        (Value::from(1u64), Value::from(mso::DOC_TYPE)),
        (Value::from(2u64), cbor::tag24(issuer_signed_bytes)),
    ])
    .context("encode MdocCredential")?;
    let credential_cbor = cbor::encode(&envelope_value)?;

    let issuer_public_key = VerifyingKey::from(params.issuer_key);
    Ok(IssueResult {
        credential_cbor,
        key_id: crate::keys::key_id(&issuer_public_key),
        issuer_public_key,
        tagged_item_bytes,
        tagged_mso_bytes,
        item_random,
    })
}

/// Parsed credential fields.
pub struct ParsedCredential {
    pub profile: String,
    pub doc_type: String,
    pub namespace: String,
    pub element_identifier: String,
    pub element_value: Vec<u8>,
    pub digest_id: u64,
    /// Public issuer-generated digest salt.
    pub item_random: Vec<u8>,

    pub mso_version: String,
    pub mso_digest_algorithm: String,
    pub signed: UnixSeconds,
    pub valid_from: UnixSeconds,
    pub valid_until: UnixSeconds,
    pub device_key_x: Vec<u8>,
    pub device_key_y: Vec<u8>,

    pub issuer_auth_protected: Vec<u8>,
    pub issuer_auth_signature: Vec<u8>,

    value_digests: Value,
    tagged_item_bytes: Vec<u8>,
    issuer_auth: Value,
}

/// Parses a credential without verifying its issuer signature.
pub fn parse(credential_cbor: &[u8]) -> Result<ParsedCredential> {
    let envelope = cbor::decode_exact(credential_cbor).context("decode MdocCredential")?;
    let profile = text_field(&envelope, &Value::from(0u64), "MdocCredential[0] (profile)")?;
    let doc_type = text_field(&envelope, &Value::from(1u64), "MdocCredential[1] (docType)")?;

    let issuer_signed_tagged = cbor::map_get(&envelope, &Value::from(2u64))?;
    let issuer_signed_bytes = cbor::untag24(issuer_signed_tagged).context("MdocCredential[2]")?;
    let issuer_signed = cbor::decode_exact(&issuer_signed_bytes).context("decode IssuerSigned")?;

    let name_spaces = cbor::map_get_text(&issuer_signed, "nameSpaces")?;
    let Value::Map(ns_pairs) = name_spaces else {
        return Err(Error::msg("IssuerSigned.nameSpaces is not a map"));
    };
    if ns_pairs.len() != 1 {
        return Err(Error::msg(format!(
            "IssuerSigned.nameSpaces has {} namespaces, want 1",
            ns_pairs.len()
        )));
    }
    let (namespace_key, items_value) = &ns_pairs[0];
    let namespace = namespace_key
        .as_text()
        .ok_or_else(|| Error::msg("namespace key is not a text string"))?
        .to_string();
    let Value::Array(items) = items_value else {
        return Err(Error::msg(format!(
            "namespace {namespace:?} value is not an array"
        )));
    };
    if items.len() != 1 {
        return Err(Error::msg(format!(
            "namespace {namespace:?} has {} items, want 1",
            items.len()
        )));
    }
    let tagged_item_bytes = cbor::encode(&items[0])?;
    let item_bytes = cbor::untag24(&items[0]).context("issuer-signed item")?;
    let item = cbor::decode_exact(&item_bytes).context("decode IssuerSignedItem")?;

    let issuer_auth = cbor::map_get_text(&issuer_signed, "issuerAuth")?.clone();
    let dec = cose::decode_cose_sign1(&issuer_auth).context("decode issuerAuth")?;
    let tagged_mso_value = cbor::decode_exact(&dec.payload).context("issuerAuth payload")?;
    let mso_bytes = cbor::untag24(&tagged_mso_value).context("issuerAuth payload")?;
    let mso_value = cbor::decode_exact(&mso_bytes).context("decode MSO")?;
    let parsed_mso = mso::parse_mso(&mso_value)?;

    Ok(ParsedCredential {
        profile,
        doc_type,
        namespace,
        element_identifier: text_field(
            &item,
            &Value::from("elementIdentifier"),
            "elementIdentifier",
        )?,
        element_value: bytes_field(&item, "elementValue")?,
        digest_id: u64_field(&item, "digestID")?,
        item_random: bytes_field(&item, "random")?,
        mso_version: parsed_mso.version,
        mso_digest_algorithm: parsed_mso.digest_algorithm,
        signed: parsed_mso.validity.signed,
        valid_from: parsed_mso.validity.valid_from,
        valid_until: parsed_mso.validity.valid_until,
        device_key_x: parsed_mso.device_key_x,
        device_key_y: parsed_mso.device_key_y,
        issuer_auth_protected: dec.protected,
        issuer_auth_signature: dec.signature,
        value_digests: parsed_mso.value_digests,
        tagged_item_bytes,
        issuer_auth,
    })
}

fn text_field(map: &Value, key: &Value, what: &str) -> Result<String> {
    cbor::map_get(map, key)?
        .as_text()
        .map(str::to_string)
        .ok_or_else(|| Error::msg(format!("{what} is not a text string")))
}

fn bytes_field(map: &Value, key: &str) -> Result<Vec<u8>> {
    cbor::map_get_text(map, key)?
        .as_bytes()
        .cloned()
        .ok_or_else(|| Error::msg(format!("{key} is not a byte string")))
}

fn u64_field(map: &Value, key: &str) -> Result<u64> {
    cbor::map_get_text(map, key)?
        .as_integer()
        .and_then(|i| i.try_into().ok())
        .ok_or_else(|| Error::msg(format!("{key} is not a non-negative integer")))
}

/// Results of independent verification checks.
pub struct VerifyResult {
    pub parsed: Option<ParsedCredential>,
    pub signature_ok: bool,
    pub digest_table_ok: bool,
    pub validity_ok: bool,
    pub profile_ok: bool,
    pub commitment_ok: bool,
    pub errors: Vec<String>,
}

impl VerifyResult {
    /// Reports whether every check passed.
    pub fn ok(&self) -> bool {
        self.signature_ok
            && self.digest_table_ok
            && self.validity_ok
            && self.profile_ok
            && self.commitment_ok
    }
}

/// Verifies a credential and reports every failed check.
pub fn verify(credential_cbor: &[u8], issuer_pub: &VerifyingKey) -> VerifyResult {
    let mut res = VerifyResult {
        parsed: None,
        signature_ok: false,
        digest_table_ok: false,
        validity_ok: false,
        profile_ok: false,
        commitment_ok: false,
        errors: Vec::new(),
    };

    let parsed = match parse(credential_cbor) {
        Ok(p) => p,
        Err(e) => {
            res.errors.push(format!("parse: {e}"));
            return res;
        }
    };

    match cose::verify_mso_signature(issuer_pub, &parsed.issuer_auth) {
        Ok(()) => res.signature_ok = true,
        Err(e) => res.errors.push(format!("issuer signature: {e}")),
    }

    let item_digest: [u8; 32] = Sha256::digest(&parsed.tagged_item_bytes).into();
    match lookup_digest(&parsed.value_digests, &parsed.namespace, parsed.digest_id) {
        Err(e) => res.errors.push(format!("digest table: {e}")),
        Ok(got) if got != item_digest => res.errors.push(format!(
            "digest table: entry for digestID {} does not match the issuer-signed item's own digest",
            parsed.digest_id
        )),
        Ok(_) => res.digest_table_ok = true,
    }

    if parsed.valid_from > parsed.valid_until {
        res.errors.push(format!(
            "validity: validFrom ({}) is after validUntil ({})",
            parsed.valid_from, parsed.valid_until
        ));
    } else if parsed.mso_digest_algorithm != mso::DIGEST_ALGORITHM {
        res.errors.push(format!(
            "validity: digestAlgorithm is {:?}, want {:?}",
            parsed.mso_digest_algorithm,
            mso::DIGEST_ALGORITHM
        ));
    } else {
        res.validity_ok = true;
    }

    if parsed.profile != mso::PROFILE {
        res.errors.push(format!(
            "profile: got {:?}, want {:?}",
            parsed.profile,
            mso::PROFILE
        ));
    } else if parsed.doc_type != mso::DOC_TYPE {
        res.errors.push(format!(
            "docType: got {:?}, want {:?}",
            parsed.doc_type,
            mso::DOC_TYPE
        ));
    } else if parsed.namespace != mso::NAMESPACE {
        res.errors.push(format!(
            "namespace: got {:?}, want {:?}",
            parsed.namespace,
            mso::NAMESPACE
        ));
    } else {
        res.profile_ok = true;
    }

    if parsed.element_identifier != mso::ELEMENT_IDENTIFIER {
        res.errors.push(format!(
            "claim identifier: got {:?}, want {:?}",
            parsed.element_identifier,
            mso::ELEMENT_IDENTIFIER
        ));
    } else if parsed.element_value.len() != mso::COMMITMENT_LEN {
        res.errors.push(format!(
            "claim value: got {} bytes, want {} (a commitment digest)",
            parsed.element_value.len(),
            mso::COMMITMENT_LEN
        ));
    } else {
        res.commitment_ok = true;
    }

    res.parsed = Some(parsed);
    res
}

fn lookup_digest(value_digests: &Value, namespace: &str, digest_id: u64) -> Result<[u8; 32]> {
    let per_ns = cbor::map_get_text(value_digests, namespace)
        .map_err(|_| Error::msg(format!("no entry for namespace {namespace:?}")))?;
    let entry = cbor::map_get(per_ns, &Value::from(digest_id))
        .map_err(|_| Error::msg(format!("no entry for digestID {digest_id}")))?;
    let bytes = entry
        .as_bytes()
        .ok_or_else(|| Error::msg("digest table entry is not a byte string"))?;
    <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| {
        Error::msg(format!(
            "digest table entry is {} bytes, want 32",
            bytes.len()
        ))
    })
}
