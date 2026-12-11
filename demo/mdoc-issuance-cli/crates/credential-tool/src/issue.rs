// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

use crate::args::{FlagSet, ParseOutcome};
use crate::io_helpers::{parse_rfc3339_field, read_json, write_file, write_json};
use lf_credential::time;
use p256::ecdsa::SigningKey;
use serde::{Deserialize, Serialize};

/// JSON input for `issue`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ClaimProfile {
    commitment_hex: String,
    #[serde(default)]
    signed: Option<String>,
    valid_from: String,
    valid_until: String,
}

#[derive(Serialize)]
struct IssueMetadata {
    profile: String,
    doc_type: String,
    namespace: String,
    key_id: String,
    signed: String,
    valid_from: String,
    valid_until: String,
}

pub fn run(args: &[String]) -> i32 {
    let mut fs = FlagSet::new("credential-tool", "issue");
    fs.string("claims", "", "path to the claim profile JSON (required)");
    fs.string(
        "key",
        "",
        "path to the issuer P-256 private key PEM (required)",
    );
    fs.boolean(
        "generate-key",
        false,
        "generate a new issuer key and write it to -key instead of importing one",
    );
    fs.boolean(
        "force-key",
        false,
        "allow -generate-key to overwrite an existing file at -key",
    );
    fs.string(
        "out-credential",
        "credential.cbor",
        "output path for the credential CBOR",
    );
    fs.string(
        "out-pubkey",
        "issuer-pubkey.pem",
        "output path for the issuer public key PEM",
    );
    fs.string(
        "out-metadata",
        "credential-metadata.json",
        "output path for public issuance metadata (key ID, validity, etc.)",
    );
    fs.boolean(
        "force",
        false,
        "overwrite existing -out-credential/-out-pubkey/-out-metadata files",
    );
    match fs.parse(args) {
        ParseOutcome::HelpRequested => {
            fs.print_usage();
            return 0;
        }
        ParseOutcome::Error(e) => {
            eprintln!("credential-tool issue: {e}\n");
            fs.print_usage();
            return 2;
        }
        ParseOutcome::Ok => {}
    }

    let claims_path = fs.get_str("claims");
    let key_path = fs.get_str("key");
    if claims_path.is_empty() {
        eprintln!("credential-tool issue: -claims is required");
        return 2;
    }
    if key_path.is_empty() {
        eprintln!("credential-tool issue: -key is required");
        return 2;
    }

    let profile: ClaimProfile = match read_json(&claims_path) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("credential-tool issue: {e}");
            return 1;
        }
    };

    let commitment_bytes = match lf_credential::hex_decode(&profile.commitment_hex) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("credential-tool issue: commitment_hex is not valid hex: {e}");
            return 1;
        }
    };
    if commitment_bytes.len() != lf_credential::mso::COMMITMENT_LEN {
        eprintln!(
            "credential-tool issue: commitment_hex decodes to {} bytes, want {}",
            commitment_bytes.len(),
            lf_credential::mso::COMMITMENT_LEN
        );
        return 1;
    }
    let mut commitment = [0u8; 32];
    commitment.copy_from_slice(&commitment_bytes);

    let valid_from = match parse_rfc3339_field(&profile.valid_from, "valid_from") {
        Ok(t) => t,
        Err(e) => {
            eprintln!("credential-tool issue: {e}");
            return 1;
        }
    };
    let valid_until = match parse_rfc3339_field(&profile.valid_until, "valid_until") {
        Ok(t) => t,
        Err(e) => {
            eprintln!("credential-tool issue: {e}");
            return 1;
        }
    };
    let signed = match profile.signed.as_deref().filter(|s| !s.is_empty()) {
        Some(s) => match parse_rfc3339_field(s, "signed") {
            Ok(t) => t,
            Err(e) => {
                eprintln!("credential-tool issue: {e}");
                return 1;
            }
        },
        None => time::now(),
    };

    let issuer_key = match load_or_generate_issuer_key(
        &key_path,
        fs.get_bool("generate-key"),
        fs.get_bool("force-key"),
    ) {
        Ok(k) => k,
        Err(e) => {
            eprintln!("credential-tool issue: {e}");
            return 1;
        }
    };

    let res = match lf_credential::credential::issue(&lf_credential::credential::IssueParams {
        commitment,
        issuer_key: &issuer_key,
        signed,
        valid_from,
        valid_until,
    }) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("credential-tool issue: {e}");
            return 1;
        }
    };

    let out_credential = fs.get_str("out-credential");
    let out_pubkey = fs.get_str("out-pubkey");
    let out_metadata = fs.get_str("out-metadata");
    let force = fs.get_bool("force");

    if let Err(e) = write_file(&out_credential, &res.credential_cbor, 0o644, force) {
        eprintln!("credential-tool issue: {e}");
        return 1;
    }
    let pub_pem = match lf_credential::keys::marshal_public_key_pem(&res.issuer_public_key) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("credential-tool issue: {e}");
            return 1;
        }
    };
    if let Err(e) = write_file(&out_pubkey, pub_pem.as_bytes(), 0o644, force) {
        eprintln!("credential-tool issue: {e}");
        return 1;
    }
    let meta = IssueMetadata {
        profile: lf_credential::mso::PROFILE.to_string(),
        doc_type: lf_credential::mso::DOC_TYPE.to_string(),
        namespace: lf_credential::mso::NAMESPACE.to_string(),
        key_id: res.key_id.clone(),
        signed: time::format_rfc3339_utc(signed),
        valid_from: time::format_rfc3339_utc(valid_from),
        valid_until: time::format_rfc3339_utc(valid_until),
    };
    if let Err(e) = write_json(&out_metadata, &meta, 0o644, force) {
        eprintln!("credential-tool issue: {e}");
        return 1;
    }

    println!("issued credential to {out_credential}");
    println!(
        "issuer public key written to {out_pubkey} (key_id={})",
        res.key_id
    );
    println!("public metadata written to {out_metadata}");
    0
}

fn load_or_generate_issuer_key(
    key_path: &str,
    generate: bool,
    force: bool,
) -> Result<SigningKey, String> {
    if generate {
        if !force && std::path::Path::new(key_path).exists() {
            return Err(format!(
                "{key_path} already exists (use -force-key to overwrite)"
            ));
        }
        let key = lf_credential::keys::generate_issuer_key()
            .map_err(|e| format!("generate issuer key: {e}"))?;
        let pem =
            lf_credential::keys::marshal_issuer_key_pkcs8_pem(&key).map_err(|e| e.to_string())?;
        write_file(key_path, pem.as_bytes(), 0o600, force)?;
        return Ok(key);
    }

    let pem = std::fs::read_to_string(key_path)
        .map_err(|e| format!("read issuer key {key_path}: {e}"))?;
    lf_credential::keys::parse_issuer_key_pem(&pem)
        .map_err(|e| format!("parse issuer key {key_path}: {e}"))
}
