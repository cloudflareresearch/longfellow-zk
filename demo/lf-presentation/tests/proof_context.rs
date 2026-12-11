// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

//! Proof context file tests.

use longfellow_demo::proof_context::ProofContext;

fn sample() -> ProofContext {
    ProofContext {
        n: 4,
        verification_time: "2026-01-01T00:00:00Z".to_string(),
        nullifier_hex: "ab".repeat(32),
    }
}

fn temp_path(name: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!(
        "longfellow_demo_proof_context_test_{}_{}_{name}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ))
}

#[test]
fn proof_context_round_trips() {
    let path = temp_path("round_trip");
    let context = sample();
    context.write(&path, true).expect("write proof context");
    let read = ProofContext::read(&path).expect("read proof context");
    let _ = std::fs::remove_file(&path);

    assert_eq!(read.n, context.n);
    assert_eq!(read.verification_time, context.verification_time);
    assert_eq!(read.nullifier_hex, context.nullifier_hex);
}
