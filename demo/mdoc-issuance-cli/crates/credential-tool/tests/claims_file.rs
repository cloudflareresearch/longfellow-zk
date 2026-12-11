// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

//! Claims-file validation tests.

use std::path::Path;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

fn run(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_credential-tool"))
        .args(args)
        .current_dir(dir)
        .output()
        .expect("failed to run credential-tool")
}

static COUNTER: AtomicU64 = AtomicU64::new(0);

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
    let path = std::env::temp_dir().join(format!(
        "lf-credential-tool-claims-file-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&path).unwrap();
    TempDir(path)
}

#[test]
fn issue_rejects_holder_opening_as_claims_file() {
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

    let opening_before = std::fs::read_to_string(dir.join("client-opening.json")).unwrap();
    let out = run(
        &dir,
        &[
            "issue",
            "-claims",
            "client-opening.json",
            "-key",
            "issuer-key.pem",
            "-generate-key",
            "-out-credential",
            "credential.cbor",
        ],
    );

    assert!(!out.status.success());
    assert!(!dir.join("credential.cbor").exists());
    assert_eq!(
        std::fs::read_to_string(dir.join("client-opening.json")).unwrap(),
        opening_before
    );
}
