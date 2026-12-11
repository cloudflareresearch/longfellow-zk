// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

//! COSE_Sign1 issuer signing and verification.

use crate::error::{Error, Result};
use ciborium::Value;
use p256::ecdsa::signature::hazmat::{PrehashSigner, PrehashVerifier};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};

/// Fixed COSE_Sign1 prefix required by the presentation circuit.
const COSE1_PREFIX_ES256: [u8; 18] = [
    0x84, 0x6A, 0x53, 0x69, 0x67, 0x6E, 0x61, 0x74, 0x75, 0x72, 0x65, 0x31, 0x43, 0xA1, 0x01, 0x26,
    0x40, 0x59,
];

/// CBOR encoding of the fixed ES256 protected header.
const PROTECTED_HEADER_ES256: [u8; 3] = [0xA1, 0x01, 0x26];

/// Builds the bytes signed for `issuerAuth`.
pub fn sig1_preimage(tagged_mso: &[u8]) -> Result<Vec<u8>> {
    if tagged_mso.len() >= 1 << 16 {
        return Err(Error::msg(format!(
            "tagged MSO too large for COSE's fixed 2-byte length field: {} bytes",
            tagged_mso.len()
        )));
    }
    let mut out = Vec::with_capacity(COSE1_PREFIX_ES256.len() + 2 + tagged_mso.len());
    out.extend_from_slice(&COSE1_PREFIX_ES256);
    out.extend_from_slice(&(tagged_mso.len() as u16).to_be_bytes());
    out.extend_from_slice(tagged_mso);
    Ok(out)
}

/// Signs a tag-24 MSO with ES256.
pub fn sign_mso(key: &SigningKey, tagged_mso: &[u8]) -> Result<Value> {
    let preimage = sig1_preimage(tagged_mso)?;
    let digest = Sha256::digest(&preimage);
    let sig: Signature = key
        .sign_prehash(&digest)
        .map_err(|e| Error::msg(format!("sign MSO: {e}")))?;
    Ok(Value::Array(vec![
        Value::Bytes(PROTECTED_HEADER_ES256.to_vec()),
        Value::Map(vec![]),
        Value::Bytes(tagged_mso.to_vec()),
        Value::Bytes(sig.to_bytes().to_vec()),
    ]))
}

/// Structurally decoded COSE_Sign1 fields.
pub struct DecodedCoseSign1 {
    pub protected: Vec<u8>,
    pub unprotected: Value,
    pub payload: Vec<u8>,
    pub signature: Vec<u8>,
}

/// Decodes a COSE_Sign1 array.
pub fn decode_cose_sign1(value: &Value) -> Result<DecodedCoseSign1> {
    let Value::Array(parts) = value else {
        return Err(Error::msg("issuerAuth is not a CBOR array"));
    };
    if parts.len() != 4 {
        return Err(Error::msg(format!(
            "issuerAuth array has {} elements, want 4",
            parts.len()
        )));
    }
    let protected = parts[0]
        .as_bytes()
        .ok_or_else(|| Error::msg("issuerAuth.protected is not a byte string"))?
        .clone();
    if !matches!(&parts[1], Value::Map(_)) {
        return Err(Error::msg("issuerAuth.unprotected is not a map"));
    }
    let payload = parts[2]
        .as_bytes()
        .ok_or_else(|| Error::msg("issuerAuth.payload is not a byte string"))?
        .clone();
    let signature = parts[3]
        .as_bytes()
        .ok_or_else(|| Error::msg("issuerAuth.signature is not a byte string"))?
        .clone();
    Ok(DecodedCoseSign1 {
        protected,
        unprotected: parts[1].clone(),
        payload,
        signature,
    })
}

/// Verifies an `issuerAuth` message with the fixed ES256 framing.
pub fn verify_mso_signature(pub_key: &VerifyingKey, issuer_auth: &Value) -> Result<()> {
    let dec = decode_cose_sign1(issuer_auth)?;
    if dec.protected.as_slice() != PROTECTED_HEADER_ES256 {
        return Err(Error::msg(format!(
            "unexpected protected header {}, want ES256 {{1:-7}} ({})",
            crate::hex_encode(&dec.protected),
            crate::hex_encode(&PROTECTED_HEADER_ES256)
        )));
    }
    if !matches!(&dec.unprotected, Value::Map(m) if m.is_empty()) {
        return Err(Error::msg("unexpected non-empty unprotected header"));
    }
    if dec.signature.len() != 64 {
        return Err(Error::msg(format!(
            "signature is {} bytes, want 64 (raw r||s)",
            dec.signature.len()
        )));
    }
    let preimage = sig1_preimage(&dec.payload)?;
    let digest = Sha256::digest(&preimage);
    let sig = Signature::from_slice(&dec.signature)
        .map_err(|e| Error::msg(format!("malformed signature: {e}")))?;
    pub_key
        .verify_prehash(&digest, &sig)
        .map_err(|_| Error::msg("ES256 signature verification failed"))
}
