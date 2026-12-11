// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

use crate::args::{FlagSet, ParseOutcome};
use lf_credential::credential::ParsedCredential;
use lf_credential::time::format_rfc3339_utc;
use serde::Serialize;

/// JSON output for `inspect`.
#[derive(Serialize)]
struct InspectSummary {
    profile: String,
    doc_type: String,
    namespace: String,
    element_identifier: String,
    element_value_hex: String,
    element_value_len: usize,
    digest_id: u64,
    item_random_hex: String,

    mso_version: String,
    mso_digest_algorithm: String,
    signed: String,
    valid_from: String,
    valid_until: String,
    device_key_x_hex: String,
    device_key_y_hex: String,

    issuer_auth_protected_hex: String,
    issuer_auth_signature_hex: String,
}

fn summarize(p: &ParsedCredential) -> InspectSummary {
    InspectSummary {
        profile: p.profile.clone(),
        doc_type: p.doc_type.clone(),
        namespace: p.namespace.clone(),
        element_identifier: p.element_identifier.clone(),
        element_value_hex: lf_credential::hex_encode(&p.element_value),
        element_value_len: p.element_value.len(),
        digest_id: p.digest_id,
        item_random_hex: lf_credential::hex_encode(&p.item_random),
        mso_version: p.mso_version.clone(),
        mso_digest_algorithm: p.mso_digest_algorithm.clone(),
        signed: format_rfc3339_utc(p.signed),
        valid_from: format_rfc3339_utc(p.valid_from),
        valid_until: format_rfc3339_utc(p.valid_until),
        device_key_x_hex: lf_credential::hex_encode(&p.device_key_x),
        device_key_y_hex: lf_credential::hex_encode(&p.device_key_y),
        issuer_auth_protected_hex: lf_credential::hex_encode(&p.issuer_auth_protected),
        issuer_auth_signature_hex: lf_credential::hex_encode(&p.issuer_auth_signature),
    }
}

pub fn run(args: &[String]) -> i32 {
    let mut fs = FlagSet::new("credential-tool", "inspect");
    fs.string("credential", "", "path to the credential CBOR (required)");
    fs.boolean("json", false, "print machine-readable JSON instead of text");
    match fs.parse(args) {
        ParseOutcome::HelpRequested => {
            fs.print_usage();
            return 0;
        }
        ParseOutcome::Error(e) => {
            eprintln!("credential-tool inspect: {e}\n");
            fs.print_usage();
            return 2;
        }
        ParseOutcome::Ok => {}
    }
    let credential_path = fs.get_str("credential");
    if credential_path.is_empty() {
        eprintln!("credential-tool inspect: -credential is required");
        return 2;
    }

    let data = match std::fs::read(&credential_path) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("credential-tool inspect: {e}");
            return 1;
        }
    };
    let parsed = match lf_credential::credential::parse(&data) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("credential-tool inspect: {e}");
            return 1;
        }
    };
    let summary = summarize(&parsed);

    if fs.get_bool("json") {
        match serde_json::to_writer_pretty(std::io::stdout(), &summary) {
            Ok(()) => {
                println!();
                return 0;
            }
            Err(_) => return 1,
        }
    }

    println!("profile:            {}", summary.profile);
    println!("docType:            {}", summary.doc_type);
    println!("namespace:          {}", summary.namespace);
    println!("claim identifier:   {}", summary.element_identifier);
    println!(
        "claim value:        {} ({} bytes)",
        summary.element_value_hex, summary.element_value_len
    );
    println!("digestID:           {}", summary.digest_id);
    println!("item random:        {}", summary.item_random_hex);
    println!("MSO version:        {}", summary.mso_version);
    println!("MSO digest alg:     {}", summary.mso_digest_algorithm);
    println!("signed:             {}", summary.signed);
    println!("validFrom:          {}", summary.valid_from);
    println!("validUntil:         {}", summary.valid_until);
    println!("placeholder deviceKey X: {}", summary.device_key_x_hex);
    println!("placeholder deviceKey Y: {}", summary.device_key_y_hex);
    println!(
        "issuerAuth protected header: {}",
        summary.issuer_auth_protected_hex
    );
    println!(
        "issuerAuth signature (raw r||s): {}",
        summary.issuer_auth_signature_hex
    );
    0
}
