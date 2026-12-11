// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

//! CLI tests for validity-window behavior.

use std::path::Path;
use std::process::{Command, Output};

fn run(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_credential-tool"))
        .args(args)
        .current_dir(dir)
        .output()
        .expect("failed to run credential-tool")
}

fn write_claims_file(dir: &Path, commitment_hex: &str, valid_from: &str, valid_until: &str) {
    std::fs::write(
        dir.join("claims.json"),
        format!(
            "{{\n  \"commitment_hex\": \"{commitment_hex}\",\n  \"valid_from\": \"{valid_from}\",\n  \"valid_until\": \"{valid_until}\"\n}}"
        ),
    )
    .unwrap();
}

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
fn tempdir() -> TempDir {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let path = std::env::temp_dir().join(format!(
        "lf-credential-tool-qa-pass3-liveness-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&path).unwrap();
    TempDir(path)
}

fn issue_with_window(valid_from: &str, valid_until: &str) -> TempDir {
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
    assert!(out.status.success(), "client-init failed");
    let request: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join("client-request.json")).unwrap())
            .unwrap();
    let commitment_hex = request["commitment_hex"].as_str().unwrap();

    write_claims_file(&dir, commitment_hex, valid_from, valid_until);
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
    dir
}

#[test]
fn default_verify_succeeds_on_expired_credential() {
    let dir = issue_with_window("2020-01-01T00:00:00Z", "2020-06-01T00:00:00Z");
    let out = run(
        &dir,
        &[
            "verify",
            "-credential",
            "credential.cbor",
            "-issuer-pubkey",
            "issuer-pubkey.pem",
        ],
    );
    assert!(
        out.status.success(),
        "default verify rejected an expired credential; stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("within validity window: false"));
    assert!(
        stdout.contains("informational"),
        "default text output should note the check is informational: {stdout:?}"
    );
    assert!(stdout.contains("VERIFIED"));
}

#[test]
fn default_verify_succeeds_on_not_yet_valid_credential() {
    let dir = issue_with_window("2099-01-01T00:00:00Z", "2099-06-01T00:00:00Z");
    let out = run(
        &dir,
        &[
            "verify",
            "-credential",
            "credential.cbor",
            "-issuer-pubkey",
            "issuer-pubkey.pem",
        ],
    );
    assert!(
        out.status.success(),
        "default verify rejected a not-yet-valid credential; stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("within validity window: false"));
    assert!(stdout.contains("VERIFIED"));
}

#[test]
fn strict_flag_rejects_expired_credential() {
    let dir = issue_with_window("2020-01-01T00:00:00Z", "2020-06-01T00:00:00Z");
    let out = run(
        &dir,
        &[
            "verify",
            "-credential",
            "credential.cbor",
            "-issuer-pubkey",
            "issuer-pubkey.pem",
            "-require-current-validity",
        ],
    );
    assert!(
        !out.status.success(),
        "-require-current-validity did not reject an expired credential"
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("FAILED"));
    assert!(
        !stdout.contains("informational"),
        "strict mode should not print the informational hint once it is actually fatal: {stdout:?}"
    );
}

#[test]
fn strict_flag_rejects_not_yet_valid_credential() {
    let dir = issue_with_window("2099-01-01T00:00:00Z", "2099-06-01T00:00:00Z");
    let out = run(
        &dir,
        &[
            "verify",
            "-credential",
            "credential.cbor",
            "-issuer-pubkey",
            "issuer-pubkey.pem",
            "-require-current-validity",
        ],
    );
    assert!(
        !out.status.success(),
        "-require-current-validity did not reject a not-yet-valid credential"
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("FAILED"));
}

#[test]
fn strict_flag_accepts_credential_within_window() {
    let dir = issue_with_window("2020-01-01T00:00:00Z", "2099-01-01T00:00:00Z");
    let out = run(
        &dir,
        &[
            "verify",
            "-credential",
            "credential.cbor",
            "-issuer-pubkey",
            "issuer-pubkey.pem",
            "-require-current-validity",
        ],
    );
    assert!(
        out.status.success(),
        "-require-current-validity rejected a credential that is actually currently live; stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("VERIFIED"));
}

#[test]
fn strict_flag_boundary_instants_are_inclusive() {
    let dir = issue_with_window("2099-01-01T00:00:00Z", "2099-06-01T00:00:00Z");
    for as_of in ["2099-01-01T00:00:00Z", "2099-06-01T00:00:00Z"] {
        let out = run(
            &dir,
            &[
                "verify",
                "-credential",
                "credential.cbor",
                "-issuer-pubkey",
                "issuer-pubkey.pem",
                "-as-of",
                as_of,
                "-require-current-validity",
            ],
        );
        assert!(
            out.status.success(),
            "as-of {as_of} (a validity boundary instant) was rejected under the strict flag; stdout={}",
            String::from_utf8_lossy(&out.stdout)
        );
    }
}

#[test]
fn strict_flag_rejects_one_second_outside_either_boundary() {
    let dir = issue_with_window("2099-01-01T00:00:00Z", "2099-06-01T00:00:00Z");
    for as_of in ["2098-12-31T23:59:59Z", "2099-06-01T00:00:01Z"] {
        let out = run(
            &dir,
            &[
                "verify",
                "-credential",
                "credential.cbor",
                "-issuer-pubkey",
                "issuer-pubkey.pem",
                "-as-of",
                as_of,
                "-require-current-validity",
            ],
        );
        assert!(
            !out.status.success(),
            "as-of {as_of} (one second outside the window) was accepted under the strict flag"
        );
    }
}

#[test]
fn json_mode_ok_field_does_not_track_require_current_validity() {
    let dir = issue_with_window("2020-01-01T00:00:00Z", "2020-06-01T00:00:00Z");
    let out = run(
        &dir,
        &[
            "verify",
            "-credential",
            "credential.cbor",
            "-issuer-pubkey",
            "issuer-pubkey.pem",
            "-require-current-validity",
            "-json",
        ],
    );
    assert!(
        !out.status.success(),
        "process exit code should reflect the strict-mode rejection"
    );
    let summary: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("verify -json produced invalid JSON");
    assert_eq!(
        summary["currently_live"], false,
        "currently_live must still correctly report false"
    );
    assert_eq!(
        summary["ok"], true,
        "ok reflects structural checks, not the strict validity result"
    );
}

#[test]
fn json_mode_default_ok_field_matches_exit_code() {
    let dir = issue_with_window("2020-01-01T00:00:00Z", "2020-06-01T00:00:00Z");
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
    assert!(out.status.success());
    let summary: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("verify -json produced invalid JSON");
    assert_eq!(summary["ok"], true);
    assert_eq!(summary["currently_live"], false);
}
