// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

//! Circuit artifact loading/building for `mole_zk_runtime`'s native Rust
//! backend. `prove` and `verify` each call [`load_or_build`] once and
//! build a `Prover`/`VerifierContext` from the returned bytes.

use crate::Result;
use std::path::Path;

/// Generous sanity cap on the artifact file's size, not a protocol limit.
const MAX_CIRCUIT_ARTIFACT_FILE_BYTES: u64 = 130_000_000;

/// Loads `artifact_path` if it holds a non-empty artifact, otherwise builds
/// one (several seconds) and writes it there for next time. Either way, the
/// caller must still validate the result via `from_artifact`, which this
/// does not do.
pub fn load_or_build(artifact_path: &Path) -> Result<Vec<u8>> {
    if let Ok(bytes) = crate::read_file_bounded(artifact_path, MAX_CIRCUIT_ARTIFACT_FILE_BYTES) {
        if !bytes.is_empty() {
            return Ok(bytes);
        }
    }
    let (bytes, _spec) = mole_zk_runtime::compile_and_package_artifact();
    // Create the artifact directory before writing it.
    if let Some(parent) = artifact_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }

    let err = std::fs::write(artifact_path, &bytes);
    if let Err(e) = err {
        eprintln!("Failed to write circuit artifact: {}", e);
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_path(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "longfellow_demo_circuit_test_{}_{}_{name}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }

    // The build path (real circuit generation) is covered once by
    // tests/circuit_artifact.rs instead of repeating it in a fast unit test.
    #[test]
    fn load_or_build_reuses_an_existing_nonempty_artifact_file() {
        let path = temp_path("reused");
        let sentinel = b"not a real artifact, but present and non-empty".to_vec();
        std::fs::write(&path, &sentinel).unwrap();

        let bytes = load_or_build(&path).expect("a present, non-empty artifact file is reused");
        let _ = std::fs::remove_file(&path);
        assert_eq!(
            bytes, sentinel,
            "an existing artifact must be returned unchanged, not rebuilt"
        );
    }
}
