// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

//! Issuer P-256 key generation, PEM import/export, and key IDs.

use crate::error::{Context, Error, Result};
use getrandom::SysRng;
use p256::ecdsa::{SigningKey, VerifyingKey};
use p256::elliptic_curve::zeroize::Zeroizing;
use p256::elliptic_curve::Generate;
use p256::pkcs8::{DecodePrivateKey, EncodePrivateKey};
use p256::pkcs8::{DecodePublicKey, EncodePublicKey};
use sha2::{Digest, Sha256};

/// Generates a P-256 issuer signing key.
pub fn generate_issuer_key() -> Result<SigningKey> {
    SigningKey::try_generate_from_rng(&mut SysRng)
        .map_err(|e| Error::msg(format!("generate issuer key: {e}")))
}

/// Imports a P-256 private key from PKCS#8 or SEC1 PEM.
pub fn parse_issuer_key_pem(pem: &str) -> Result<SigningKey> {
    let label = pem_label(pem)?;
    match label.as_str() {
        "PRIVATE KEY" => SigningKey::from_pkcs8_pem(pem).context("parse PKCS#8 private key"),
        "EC PRIVATE KEY" => {
            let secret =
                p256::SecretKey::from_sec1_pem(pem).context("parse SEC1 EC private key")?;
            Ok(SigningKey::from(secret))
        }
        other => Err(Error::msg(format!(
            "unsupported PEM block type {other:?}, want \"PRIVATE KEY\" or \"EC PRIVATE KEY\""
        ))),
    }
}

/// Encodes a private key as zeroizing PKCS#8 PEM.
pub fn marshal_issuer_key_pkcs8_pem(key: &SigningKey) -> Result<Zeroizing<String>> {
    key.to_pkcs8_pem(Default::default())
        .context("marshal PKCS#8 private key")
}

/// Encodes a public key as PKIX PEM.
pub fn marshal_public_key_pem(key: &VerifyingKey) -> Result<String> {
    key.to_public_key_pem(Default::default())
        .context("marshal public key")
}

/// Imports a P-256 public key from PKIX PEM.
pub fn parse_public_key_pem(pem: &str) -> Result<VerifyingKey> {
    let label = pem_label(pem)?;
    if label != "PUBLIC KEY" {
        return Err(Error::msg(format!(
            "unsupported PEM block type {label:?}, want \"PUBLIC KEY\""
        )));
    }
    VerifyingKey::from_public_key_pem(pem).context("parse PKIX public key")
}

/// Reads a PEM block label.
fn pem_label(pem: &str) -> Result<String> {
    let line = pem
        .lines()
        .find(|l| l.starts_with("-----BEGIN "))
        .ok_or_else(|| Error::msg("no PEM block found"))?;
    line.strip_prefix("-----BEGIN ")
        .and_then(|s| s.strip_suffix("-----"))
        .map(str::to_string)
        .ok_or_else(|| Error::msg("malformed PEM header line"))
}

/// Returns a stable, non-authoritative issuer key identifier.
pub fn key_id(key: &VerifyingKey) -> String {
    let point = key.to_sec1_point(false);
    let digest = Sha256::digest(&point.as_bytes()[1..]);
    crate::hex_encode(&digest[..16])
}
