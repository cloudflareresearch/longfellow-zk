// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

//! Circuit artifact build and reuse tests.

use longfellow_demo::circuit::load_or_build;
use mole_zk_runtime::{Prover, VerifierContext, CURRENT_ZK_SPEC};
use std::path::PathBuf;

fn temp_artifact_path() -> PathBuf {
    std::env::temp_dir().join(format!(
        "longfellow_demo_circuit_artifact_test_{}_{}.bin",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ))
}

#[test]
fn build_then_reuse_produces_a_loadable_artifact() {
    let path = temp_artifact_path();
    assert!(!path.exists(), "must start with no artifact on disk");

    let built = load_or_build(&path).expect("must build a fresh artifact when none exists");
    assert!(!built.is_empty());
    assert!(
        path.is_file(),
        "building must write the artifact for next time"
    );

    // Reusing the artifact must return the exact bytes just written, not rebuild it.
    let reused = load_or_build(&path).expect("an existing artifact must be read back");
    assert_eq!(built, reused);

    // Either path's bytes must pass from_artifact's own hash/structural-ID
    // validation, regardless of how they were obtained.
    Prover::from_artifact(&reused, &CURRENT_ZK_SPEC).expect("the artifact must be valid");
    VerifierContext::from_artifact(&reused, &CURRENT_ZK_SPEC).expect("the artifact must be valid");

    let _ = std::fs::remove_file(&path);
}
