// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

//! CLI tests for issuer key overwrite behavior.

use std::path::Path;
use std::process::{Command, Output};

fn run(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_credential-tool"))
        .args(args)
        .current_dir(dir)
        .output()
        .expect("failed to run credential-tool")
}

fn write_claims_file(dir: &Path, commitment_hex: &str) {
    std::fs::write(
        dir.join("claims.json"),
        format!(
            "{{\n  \"commitment_hex\": \"{commitment_hex}\",\n  \"valid_from\": \"2026-01-01T00:00:00Z\",\n  \"valid_until\": \"2027-01-01T00:00:00Z\"\n}}"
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
        "lf-credential-tool-qa-pass2-overwrite-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&path).unwrap();
    TempDir(path)
}

#[test]
fn force_key_actually_overwrites_the_existing_key_file() {
    let dir = tempdir();
    std::fs::write(
        dir.join("issuer-key.pem"),
        "PRE-EXISTING KEY CONTENT MARKER",
    )
    .unwrap();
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
            "-force-key",
            "-out-credential",
            "credential.cbor",
        ],
    );
    assert!(
        out.status.success(),
        "issue -force-key failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let key_contents = std::fs::read_to_string(dir.join("issuer-key.pem")).unwrap();
    assert!(
        key_contents.contains("BEGIN PRIVATE KEY"),
        "issuer-key.pem was not actually overwritten with a real key despite -force-key: {key_contents:?}"
    );
    assert!(
        !key_contents.contains("PRE-EXISTING KEY CONTENT MARKER"),
        "the marker content survived -force-key -- the file was not truly replaced"
    );

    let pub_pem = std::fs::read_to_string(dir.join("issuer-pubkey.pem")).unwrap();
    let credential_cbor = std::fs::read(dir.join("credential.cbor")).unwrap();
    let pub_key = lf_credential::keys::parse_public_key_pem(&pub_pem).expect("parse issuer pubkey");
    let report = lf_credential::credential::verify(&credential_cbor, &pub_key);
    assert!(
        report.ok(),
        "credential produced after -force-key overwrite does not verify: {:?}",
        report.errors
    );
}

#[test]
fn issue_without_force_key_leaves_existing_key_byte_for_byte_untouched() {
    let dir = tempdir();
    let marker = "PRE-EXISTING KEY CONTENT MARKER\n";
    std::fs::write(dir.join("issuer-key.pem"), marker).unwrap();
    write_claims_file(&dir, &"00".repeat(32));

    let before = std::fs::read(dir.join("issuer-key.pem")).unwrap();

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
        "issue succeeded despite an existing key file and no -force-key"
    );
    assert!(
        !dir.join("credential.cbor").exists(),
        "a credential was written despite the key-overwrite refusal"
    );

    let after = std::fs::read(dir.join("issuer-key.pem")).unwrap();
    assert_eq!(
        before, after,
        "existing key file's bytes changed despite issue refusing to proceed"
    );
}
