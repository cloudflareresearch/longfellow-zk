// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

//! Local Rust demo for `mole-zk-runtime`'s native `Prover`/
//! `VerifierContext` API. `prove` takes
//! an `mdoc-issuance-cli` credential and generates a Longfellow proof; `verify`
//! checks it; both use local files only.

pub mod anchor_set;
pub mod args;
pub mod circuit;
pub mod client;
pub mod context;
pub mod proof_context;

/// Fiat-Shamir transcript domain-separation prefix; `prove` and `verify`
/// must pass identical bytes. Challenge binding (redemption context, challenge, N,
/// and time) travels separately through `ProveRequest`/`VerifyRequest`'s own fields.
pub const TRANSCRIPT_SEED: &[u8] = b"longfellow-demo mole_zk v1";

use std::fmt;

/// Error type shared by the crate's fallible operations.
#[derive(Debug)]
pub enum Error {
    Io {
        what: String,
        source: std::io::Error,
    },
    Credential(lf_credential::Error),
    Json {
        what: String,
        source: serde_json::Error,
    },
    Parse(mole_zk_runtime::MoleParseError),
    Prove(mole_zk_runtime::ProverError),
    Verify(mole_zk_runtime::VerifierError),
    /// A local-CLI-level input problem (bad flag value, refused overwrite,
    /// malformed local file) that does not correspond to a backend error.
    Message(String),
}

pub type Result<T> = std::result::Result<T, Error>;

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io { what, source } => write!(f, "{what}: {source}"),
            Error::Credential(e) => write!(f, "{e}"),
            Error::Json { what, source } => write!(f, "{what}: {source}"),
            Error::Parse(e) => write!(f, "credential parsing failed: {e}"),
            Error::Prove(e) => write!(f, "proving failed: {e}"),
            Error::Verify(e) => write!(f, "verification failed: {e}"),
            Error::Message(s) => write!(f, "{s}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<lf_credential::Error> for Error {
    fn from(e: lf_credential::Error) -> Self {
        Error::Credential(e)
    }
}

impl From<mole_zk_runtime::MoleParseError> for Error {
    fn from(e: mole_zk_runtime::MoleParseError) -> Self {
        Error::Parse(e)
    }
}

impl From<mole_zk_runtime::ProverError> for Error {
    fn from(e: mole_zk_runtime::ProverError) -> Self {
        Error::Prove(e)
    }
}

impl From<mole_zk_runtime::VerifierError> for Error {
    fn from(e: mole_zk_runtime::VerifierError) -> Self {
        Error::Verify(e)
    }
}

/// Reads a whole file, wrapping the path into the error so a caller sees
/// which of possibly several file arguments failed.
pub fn read_file(path: &std::path::Path) -> Result<Vec<u8>> {
    std::fs::read(path).map_err(|source| Error::Io {
        what: format!("read {}", path.display()),
        source,
    })
}

/// Rejects `path` if it exceeds `max_bytes` (checked via `stat`, before
/// reading it into memory).
pub fn read_file_bounded(path: &std::path::Path, max_bytes: u64) -> Result<Vec<u8>> {
    check_file_size(path, max_bytes)?;
    read_file(path)
}

/// The `String`-reading equivalent of [`read_file_bounded`], for the PEM
/// files this crate reads as text.
pub fn read_to_string_bounded(path: &std::path::Path, max_bytes: u64) -> Result<String> {
    check_file_size(path, max_bytes)?;
    std::fs::read_to_string(path).map_err(|source| Error::Io {
        what: format!("read {}", path.display()),
        source,
    })
}

fn check_file_size(path: &std::path::Path, max_bytes: u64) -> Result<()> {
    let len = std::fs::metadata(path)
        .map_err(|source| Error::Io {
            what: format!("stat {}", path.display()),
            source,
        })?
        .len();
    if len > max_bytes {
        return Err(Error::Message(format!(
            "{} is {len} bytes, larger than the {max_bytes}-byte sanity limit for this kind of file",
            path.display()
        )));
    }
    Ok(())
}

/// Writes `data` to `path`, refusing to overwrite an existing file unless
/// `force` is set.
pub fn write_file_no_clobber(path: &std::path::Path, data: &[u8], force: bool) -> Result<()> {
    if !force && path.exists() {
        return Err(Error::Message(format!(
            "{} already exists (pass --force to overwrite)",
            path.display()
        )));
    }
    std::fs::write(path, data).map_err(|source| Error::Io {
        what: format!("write {}", path.display()),
        source,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_file(name: &str, contents: &[u8]) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!(
            "longfellow_demo_lib_test_{}_{}_{name}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::write(&path, contents).unwrap();
        path
    }

    #[test]
    fn read_file_bounded_accepts_file_within_limit() {
        let path = temp_file("small", b"hello");
        let result = read_file_bounded(&path, 10);
        let _ = std::fs::remove_file(&path);
        assert_eq!(result.unwrap(), b"hello");
    }

    #[test]
    fn read_file_bounded_rejects_oversized_file_without_reading_it() {
        let path = temp_file("big", &[0u8; 100]);
        let result = read_file_bounded(&path, 10);
        let _ = std::fs::remove_file(&path);
        assert!(matches!(result, Err(Error::Message(_))));
    }

    #[test]
    fn read_file_bounded_rejects_missing_file_cleanly() {
        let path = std::env::temp_dir().join("longfellow_demo_lib_test_does_not_exist");
        let result = read_file_bounded(&path, 10);
        assert!(result.is_err());
    }

    #[test]
    fn read_to_string_bounded_accepts_file_within_limit() {
        let path = temp_file("small_str", b"hello");
        let result = read_to_string_bounded(&path, 10);
        let _ = std::fs::remove_file(&path);
        assert_eq!(result.unwrap(), "hello");
    }

    #[test]
    fn read_to_string_bounded_rejects_oversized_file() {
        let path = temp_file("big_str", &[b'a'; 100]);
        let result = read_to_string_bounded(&path, 10);
        let _ = std::fs::remove_file(&path);
        assert!(matches!(result, Err(Error::Message(_))));
    }

    #[test]
    fn write_file_no_clobber_refuses_overwrite_without_force() {
        let path = temp_file("existing", b"original");
        let result = write_file_no_clobber(&path, b"new", false);
        let contents = std::fs::read(&path).unwrap();
        let _ = std::fs::remove_file(&path);
        assert!(result.is_err());
        assert_eq!(contents, b"original");
    }

    #[test]
    fn write_file_no_clobber_overwrites_with_force() {
        let path = temp_file("existing_force", b"original");
        write_file_no_clobber(&path, b"new", true).unwrap();
        let contents = std::fs::read(&path).unwrap();
        let _ = std::fs::remove_file(&path);
        assert_eq!(contents, b"new");
    }
}
