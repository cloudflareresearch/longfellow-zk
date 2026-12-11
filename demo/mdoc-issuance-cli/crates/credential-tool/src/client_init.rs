// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

use crate::args::{FlagSet, ParseOutcome};
use crate::io_helpers::{same_path, write_json};
use getrandom::rand_core::TryRng;
use getrandom::SysRng;
use serde::Serialize;

/// Public issuance request.
#[derive(Serialize)]
struct ClientRequest {
    profile: String,
    commitment_hex: String,
}

/// Private commitment opening.
#[derive(Serialize)]
struct ClientOpening {
    profile: String,
    secret_hex: String,
    opening_randomness_hex: String,
    commitment_hex: String,
}

pub fn run(args: &[String]) -> i32 {
    let mut fs = FlagSet::new("credential-tool", "client-init");
    fs.string(
        "request",
        "client-request.json",
        "output path for the public mdoc credential issuance request",
    );
    fs.string(
        "opening",
        "client-opening.json",
        "output path for the private commitment opening (mode 0600; never send this anywhere)",
    );
    fs.boolean("force", false, "overwrite existing output files");
    fs.boolean(
        "fingerprint",
        false,
        "also print a short human-readable commitment fingerprint",
    );
    match fs.parse(args) {
        ParseOutcome::HelpRequested => {
            fs.print_usage();
            return 0;
        }
        ParseOutcome::Error(e) => {
            eprintln!("credential-tool client-init: {e}\n");
            fs.print_usage();
            return 2;
        }
        ParseOutcome::Ok => {}
    }
    let request_path = fs.get_str("request");
    let opening_path = fs.get_str("opening");
    let force = fs.get_bool("force");
    let fingerprint = fs.get_bool("fingerprint");

    if request_path == opening_path {
        eprintln!("credential-tool: -request and -opening must not be the same path");
        return 2;
    }
    match same_path(&request_path, &opening_path) {
        Ok(true) => {
            eprintln!("credential-tool: -request and -opening must not resolve to the same file");
            return 2;
        }
        Ok(false) => {}
        Err(e) => {
            eprintln!("credential-tool: {e}");
            return 1;
        }
    }

    let mut secret = [0u8; 32];
    let mut opening_randomness = [0u8; 32];
    if let Err(e) = SysRng.try_fill_bytes(&mut secret) {
        eprintln!("credential-tool: generate secret: {e}");
        return 1;
    }
    if let Err(e) = SysRng.try_fill_bytes(&mut opening_randomness) {
        eprintln!("credential-tool: generate opening_randomness: {e}");
        return 1;
    }
    let commitment = lf_credential::hashes::commitment(&secret, &opening_randomness);
    let commitment_hex = lf_credential::hex_encode(&commitment);

    let request = ClientRequest {
        profile: lf_credential::mso::PROFILE.to_string(),
        commitment_hex: commitment_hex.clone(),
    };
    if let Err(e) = write_json(&request_path, &request, 0o644, force) {
        eprintln!("credential-tool: {e}");
        return 1;
    }

    let opening = ClientOpening {
        profile: lf_credential::mso::PROFILE.to_string(),
        secret_hex: lf_credential::hex_encode(&secret),
        opening_randomness_hex: lf_credential::hex_encode(&opening_randomness),
        commitment_hex: commitment_hex.clone(),
    };
    if let Err(e) = write_json(&opening_path, &opening, 0o600, force) {
        eprintln!("credential-tool: {e}");
        return 1;
    }

    println!("wrote public issuance request to {request_path}");
    println!("wrote private commitment opening to {opening_path}");
    if fingerprint {
        println!("commitment fingerprint: {}", &commitment_hex[..16]);
    }
    0
}
