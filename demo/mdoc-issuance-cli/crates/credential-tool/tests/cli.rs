// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

//! CLI integration tests.

use std::path::Path;
use std::process::{Command, Output};

fn run(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_credential-tool"))
        .args(args)
        .current_dir(dir)
        .output()
        .expect("failed to run credential-tool")
}

fn write_claims_file(dir: &Path, commitment_hex: &str) -> String {
    let path = dir.join("claims.json");
    std::fs::write(
        &path,
        format!(
            "{{\n  \"commitment_hex\": \"{commitment_hex}\",\n  \"valid_from\": \"2026-01-01T00:00:00Z\",\n  \"valid_until\": \"2027-01-01T00:00:00Z\"\n}}"
        ),
    )
    .unwrap();
    path.to_string_lossy().to_string()
}

#[test]
fn full_pipeline_round_trip() {
    let dir = tempdir();

    let out = run(
        &dir,
        &[
            "client-init",
            "-request",
            "client-request.json",
            "-opening",
            "client-opening.json",
        ],
    );
    assert!(
        out.status.success(),
        "client-init failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let opening_meta = std::fs::metadata(dir.join("client-opening.json")).unwrap();
    assert_perm_0600(&opening_meta);

    let request: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join("client-request.json")).unwrap())
            .unwrap();
    let commitment_hex = request["commitment_hex"].as_str().unwrap();
    assert_eq!(commitment_hex.len(), 64);

    let out = run(
        &dir,
        &[
            "claims",
            "-client-request",
            "client-request.json",
            "-valid-for",
            "365d",
            "-out",
            "claims.json",
        ],
    );
    assert!(
        out.status.success(),
        "claims failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let claims: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join("claims.json")).unwrap()).unwrap();
    assert_eq!(claims["commitment_hex"], commitment_hex);
    assert!(claims.get("signed").is_none());
    let valid_from =
        lf_credential::time::parse_rfc3339_utc(claims["valid_from"].as_str().unwrap()).unwrap();
    let valid_until =
        lf_credential::time::parse_rfc3339_utc(claims["valid_until"].as_str().unwrap()).unwrap();
    assert_eq!(valid_until - valid_from, 365 * 24 * 60 * 60);

    let out = run(
        &dir,
        &[
            "issue",
            "-claims",
            "claims.json",
            "-key",
            "issuer-key.pem",
            "-generate-key",
            "-out-credential",
            "credential.cbor",
            "-out-pubkey",
            "issuer-pubkey.pem",
            "-out-metadata",
            "metadata.json",
        ],
    );
    assert!(
        out.status.success(),
        "issue failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let key_meta = std::fs::metadata(dir.join("issuer-key.pem")).unwrap();
    assert_perm_0600(&key_meta);

    let out = run(
        &dir,
        &["inspect", "-credential", "credential.cbor", "-json"],
    );
    assert!(
        out.status.success(),
        "inspect failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let summary: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("inspect -json produced invalid JSON");
    assert_eq!(summary["element_identifier"], "secret_com");
    assert_eq!(summary["element_value_hex"], commitment_hex);

    let out = run(
        &dir,
        &[
            "verify",
            "-credential",
            "credential.cbor",
            "-issuer-pubkey",
            "issuer-pubkey.pem",
            "-json",
        ],
    );
    assert!(
        out.status.success(),
        "verify failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let verify_summary: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("verify -json produced invalid JSON");
    assert_eq!(verify_summary["ok"], true);
}

#[test]
fn claims_rejects_wrong_holder_request_profile() {
    let dir = tempdir();
    std::fs::write(
        dir.join("client-request.json"),
        format!(
            "{{\n  \"profile\": \"wrong-profile\",\n  \"commitment_hex\": \"{}\"\n}}",
            "00".repeat(32)
        ),
    )
    .unwrap();

    let out = run(
        &dir,
        &[
            "claims",
            "-client-request",
            "client-request.json",
            "-valid-for",
            "1d",
        ],
    );
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("wrong-profile"));
}

#[test]
fn issue_refuses_to_overwrite_existing_key() {
    let dir = tempdir();
    std::fs::write(dir.join("issuer-key.pem"), "not a real key").unwrap();
    write_claims_file(&dir, &"00".repeat(32));

    let out = run(
        &dir,
        &[
            "issue",
            "-claims",
            "claims.json",
            "-key",
            "issuer-key.pem",
            "-generate-key",
            "-out-credential",
            "credential.cbor",
        ],
    );
    assert!(
        !out.status.success(),
        "issue succeeded despite an existing key file at -key"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("already exists"),
        "stderr = {stderr:?}, want a message about the existing key"
    );

    assert_eq!(
        std::fs::read_to_string(dir.join("issuer-key.pem")).unwrap(),
        "not a real key"
    );
}

#[test]
fn issue_rejects_unknown_json_field() {
    let dir = tempdir();
    std::fs::write(
        dir.join("claims.json"),
        format!(
            "{{\n  \"commitment_hex\": \"{}\",\n  \"valid_from\": \"2026-01-01T00:00:00Z\",\n  \"valid_until\": \"2027-01-01T00:00:00Z\",\n  \"secret_hex\": \"deadbeef\"\n}}",
            "00".repeat(32)
        ),
    )
    .unwrap();

    let out = run(
        &dir,
        &[
            "issue",
            "-claims",
            "claims.json",
            "-key",
            "issuer-key.pem",
            "-generate-key",
            "-out-credential",
            "credential.cbor",
        ],
    );
    assert!(
        !out.status.success(),
        "issue succeeded despite an unknown secret_hex field"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("secret_hex"),
        "stderr = {stderr:?}, want it to mention the offending field"
    );
}

#[test]
fn issue_rejects_wrong_commitment_length() {
    let dir = tempdir();
    write_claims_file(&dir, "0000");
    let out = run(
        &dir,
        &[
            "issue",
            "-claims",
            "claims.json",
            "-key",
            "issuer-key.pem",
            "-generate-key",
            "-out-credential",
            "credential.cbor",
        ],
    );
    assert!(
        !out.status.success(),
        "issue succeeded with a 2-byte commitment"
    );
}

#[test]
fn holder_init_refuses_same_request_and_opening_path() {
    let dir = tempdir();
    let out = run(
        &dir,
        &[
            "client-init",
            "-request",
            "same.json",
            "-opening",
            "same.json",
        ],
    );
    assert!(
        !out.status.success(),
        "client-init succeeded with -request == -opening"
    );
}

#[test]
fn verify_fails_on_tampered_credential() {
    let dir = tempdir();
    let out = run(
        &dir,
        &[
            "client-init",
            "-request",
            "client-request.json",
            "-opening",
            "client-opening.json",
        ],
    );
    assert!(out.status.success());
    let request: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join("client-request.json")).unwrap())
            .unwrap();
    write_claims_file(&dir, request["commitment_hex"].as_str().unwrap());

    let out = run(
        &dir,
        &[
            "issue",
            "-claims",
            "claims.json",
            "-key",
            "issuer-key.pem",
            "-generate-key",
            "-out-credential",
            "credential.cbor",
            "-out-pubkey",
            "issuer-pubkey.pem",
            "-out-metadata",
            "metadata.json",
        ],
    );
    assert!(
        out.status.success(),
        "issue failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let mut data = std::fs::read(dir.join("credential.cbor")).unwrap();
    let mid = data.len() / 2;
    data[mid] ^= 0x01;
    std::fs::write(dir.join("tampered.cbor"), &data).unwrap();

    let out = run(
        &dir,
        &[
            "verify",
            "-credential",
            "tampered.cbor",
            "-issuer-pubkey",
            "issuer-pubkey.pem",
        ],
    );
    assert!(
        !out.status.success(),
        "verify succeeded on a tampered credential"
    );
}

#[test]
fn no_args_prints_usage_and_exits_nonzero() {
    let dir = tempdir();
    let out = run(&dir, &[]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("Usage"));
}

#[test]
fn unknown_subcommand_is_rejected() {
    let dir = tempdir();
    let out = run(&dir, &["not-a-real-subcommand"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("unknown subcommand"));
}

#[cfg(unix)]
fn assert_perm_0600(meta: &std::fs::Metadata) {
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
}

#[cfg(not(unix))]
fn assert_perm_0600(_meta: &std::fs::Metadata) {}

/// Temporary directory guard.
fn tempdir() -> TempDir {
    let path = std::env::temp_dir().join(format!(
        "lf-credential-tool-test-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&path).unwrap();
    TempDir(path)
}

static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

struct TempDir(std::path::PathBuf);

impl std::ops::Deref for TempDir {
    type Target = Path;
    fn deref(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
