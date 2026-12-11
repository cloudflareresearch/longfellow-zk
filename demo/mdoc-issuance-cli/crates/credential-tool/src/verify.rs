// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

use crate::args::{FlagSet, ParseOutcome};
use crate::io_helpers::parse_rfc3339_field;
use lf_credential::time::{format_rfc3339_utc, now};
use serde::Serialize;

#[derive(Serialize)]
struct VerifySummary {
    ok: bool,
    signature_ok: bool,
    digest_table_ok: bool,
    validity_ok: bool,
    profile_ok: bool,
    commitment_ok: bool,
    as_of: String,
    currently_live: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    errors: Vec<String>,
}

pub fn run(args: &[String]) -> i32 {
    let mut fs = FlagSet::new("credential-tool", "verify");
    fs.string("credential", "", "path to the credential CBOR (required)");
    fs.string(
        "issuer-pubkey",
        "",
        "path to the issuer public key PEM (required)",
    );
    fs.boolean("json", false, "print machine-readable JSON instead of text");
    fs.string(
        "as-of",
        "",
        "RFC 3339 time to check the validity window against (default: now); informational unless -require-current-validity is set",
    );
    fs.boolean(
        "require-current-validity",
        false,
        "fail if -as-of falls outside [validFrom, validUntil]",
    );
    match fs.parse(args) {
        ParseOutcome::HelpRequested => {
            fs.print_usage();
            return 0;
        }
        ParseOutcome::Error(e) => {
            eprintln!("credential-tool verify: {e}\n");
            fs.print_usage();
            return 2;
        }
        ParseOutcome::Ok => {}
    }

    let credential_path = fs.get_str("credential");
    let issuer_pubkey_path = fs.get_str("issuer-pubkey");
    if credential_path.is_empty() {
        eprintln!("credential-tool verify: -credential is required");
        return 2;
    }
    if issuer_pubkey_path.is_empty() {
        eprintln!("credential-tool verify: -issuer-pubkey is required");
        return 2;
    }

    let data = match std::fs::read(&credential_path) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("credential-tool verify: {e}");
            return 1;
        }
    };
    let pub_pem = match std::fs::read_to_string(&issuer_pubkey_path) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("credential-tool verify: {e}");
            return 1;
        }
    };
    let pub_key = match lf_credential::keys::parse_public_key_pem(&pub_pem) {
        Ok(k) => k,
        Err(e) => {
            eprintln!("credential-tool verify: {e}");
            return 1;
        }
    };

    let as_of_flag = fs.get_str("as-of");
    let as_of = if as_of_flag.is_empty() {
        now()
    } else {
        match parse_rfc3339_field(&as_of_flag, "as-of") {
            Ok(t) => t,
            Err(e) => {
                eprintln!("credential-tool verify: {e}");
                return 1;
            }
        }
    };

    let report = lf_credential::credential::verify(&data, &pub_key);
    let currently_live = report
        .parsed
        .as_ref()
        .is_some_and(|p| as_of >= p.valid_from && as_of <= p.valid_until);
    let summary = VerifySummary {
        ok: report.ok(),
        signature_ok: report.signature_ok,
        digest_table_ok: report.digest_table_ok,
        validity_ok: report.validity_ok,
        profile_ok: report.profile_ok,
        commitment_ok: report.commitment_ok,
        as_of: format_rfc3339_utc(as_of),
        currently_live,
        errors: report.errors,
    };

    let require_current = fs.get_bool("require-current-validity");
    let overall_ok = summary.ok && (!require_current || summary.currently_live);

    if fs.get_bool("json") {
        let _ = serde_json::to_writer_pretty(std::io::stdout(), &summary);
        println!();
        return i32::from(!overall_ok);
    }

    println!("ordinary (non-ZK) verification:");
    print_check("signature", summary.signature_ok);
    print_check("digest table", summary.digest_table_ok);
    print_check("validity encoding", summary.validity_ok);
    print_check("profile/docType", summary.profile_ok);
    print_check("commitment claim", summary.commitment_ok);
    print!(
        "  as of {}, within validity window: {}",
        summary.as_of, summary.currently_live
    );
    if !require_current {
        print!(" (informational; pass -require-current-validity to make this fatal)");
    }
    println!();
    for e in &summary.errors {
        println!("  error: {e}");
    }
    if overall_ok {
        println!("VERIFIED");
    } else {
        println!("FAILED");
    }
    i32::from(!overall_ok)
}

fn print_check(name: &str, ok: bool) {
    println!(
        "  {:<16} {}",
        format!("{name}:"),
        if ok { "ok" } else { "FAIL" }
    );
}
