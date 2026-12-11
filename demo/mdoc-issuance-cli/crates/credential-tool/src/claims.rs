// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

use crate::args::{FlagSet, ParseOutcome};
use crate::io_helpers::{read_json, write_json};
use lf_credential::time;
use serde::{Deserialize, Serialize};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ClientRequest {
    profile: String,
    commitment_hex: String,
}

#[derive(Serialize)]
struct ClaimProfile {
    commitment_hex: String,
    valid_from: String,
    valid_until: String,
}

pub fn run(args: &[String]) -> i32 {
    let mut fs = FlagSet::new("credential-tool", "claims");
    fs.string(
        "client-request",
        "client-request.json",
        "path to the public Client request",
    );
    fs.string(
        "valid-for",
        "",
        "credential validity period with an s, m, h, or d suffix (required)",
    );
    fs.string(
        "out",
        "claims.json",
        "output path for the claim profile JSON",
    );
    fs.boolean("force", false, "overwrite an existing output file");
    match fs.parse(args) {
        ParseOutcome::HelpRequested => {
            fs.print_usage();
            return 0;
        }
        ParseOutcome::Error(e) => {
            eprintln!("credential-tool claims: {e}\n");
            fs.print_usage();
            return 2;
        }
        ParseOutcome::Ok => {}
    }

    let valid_for = fs.get_str("valid-for");
    if valid_for.is_empty() {
        eprintln!("credential-tool claims: -valid-for is required");
        return 2;
    }
    let validity_seconds = match parse_duration(&valid_for) {
        Ok(seconds) => seconds,
        Err(e) => {
            eprintln!("credential-tool claims: {e}");
            return 1;
        }
    };

    let request_path = fs.get_str("client-request");
    let request: ClientRequest = match read_json(&request_path) {
        Ok(request) => request,
        Err(e) => {
            eprintln!("credential-tool claims: {e}");
            return 1;
        }
    };
    if request.profile != lf_credential::mso::PROFILE {
        eprintln!(
            "credential-tool claims: Client request profile is {:?}, want {:?}",
            request.profile,
            lf_credential::mso::PROFILE
        );
        return 1;
    }
    let commitment = match lf_credential::hex_decode(&request.commitment_hex) {
        Ok(commitment) => commitment,
        Err(e) => {
            eprintln!("credential-tool claims: commitment_hex is not valid hex: {e}");
            return 1;
        }
    };
    if commitment.len() != lf_credential::mso::COMMITMENT_LEN {
        eprintln!(
            "credential-tool claims: commitment_hex decodes to {} bytes, want {}",
            commitment.len(),
            lf_credential::mso::COMMITMENT_LEN
        );
        return 1;
    }

    let valid_from = time::now();
    let Some(valid_until) = valid_from.checked_add(validity_seconds) else {
        eprintln!("credential-tool claims: -valid-for is too large");
        return 1;
    };
    let valid_until = time::format_rfc3339_utc(valid_until);
    if time::parse_rfc3339_utc(&valid_until).is_err() {
        eprintln!("credential-tool claims: -valid-for is too large");
        return 1;
    }
    let claims = ClaimProfile {
        commitment_hex: request.commitment_hex,
        valid_from: time::format_rfc3339_utc(valid_from),
        valid_until,
    };
    let out = fs.get_str("out");
    if let Err(e) = write_json(&out, &claims, 0o644, fs.get_bool("force")) {
        eprintln!("credential-tool claims: {e}");
        return 1;
    }

    println!("wrote claim profile to {out}");
    0
}

fn parse_duration(value: &str) -> Result<i64, String> {
    let (amount, unit) = value.split_at(value.len().saturating_sub(1));
    let multiplier = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 60 * 60,
        "d" => 24 * 60 * 60,
        _ => {
            return Err(format!(
                "invalid -valid-for {value:?}; use a suffix: s, m, h, or d"
            ))
        }
    };
    let amount: i64 = amount
        .parse()
        .map_err(|_| format!("invalid -valid-for {value:?}; amount must be a positive integer"))?;
    if amount <= 0 {
        return Err(format!(
            "invalid -valid-for {value:?}; amount must be positive"
        ));
    }
    amount
        .checked_mul(multiplier)
        .ok_or_else(|| format!("invalid -valid-for {value:?}; duration is too large"))
}

#[cfg(test)]
mod tests {
    use super::parse_duration;

    #[test]
    fn parses_supported_duration_units() {
        assert_eq!(parse_duration("30s").unwrap(), 30);
        assert_eq!(parse_duration("5m").unwrap(), 300);
        assert_eq!(parse_duration("2h").unwrap(), 7_200);
        assert_eq!(parse_duration("365d").unwrap(), 31_536_000);
    }

    #[test]
    fn rejects_invalid_durations() {
        for value in ["", "0d", "-1d", "1", "1w", "1.5h"] {
            assert!(parse_duration(value).is_err(), "accepted {value:?}");
        }
    }
}
