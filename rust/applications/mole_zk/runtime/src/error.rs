// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

// Error type for MdocCredential parsing. Every parse failure is a typed
// `Result`, never a panic, so malformed credential bytes can only produce
// an `Err` here.

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MoleParseError {
    Cbor {
        context: &'static str,
        message: String,
    },
    MissingField(&'static str),
    DuplicateField(&'static str),
    UnexpectedType(&'static str),
    InvalidValue(&'static str),
    CredentialTooLarge {
        actual: usize,
        max: usize,
    },
}

impl core::fmt::Display for MoleParseError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Cbor { context, message } => write!(f, "failed to decode {context}: {message}"),
            Self::MissingField(field) => write!(f, "missing field: {field}"),
            Self::DuplicateField(field) => write!(f, "duplicate field: {field}"),
            Self::UnexpectedType(field) => write!(f, "unexpected CBOR type for {field}"),
            Self::InvalidValue(field) => write!(f, "invalid value for {field}"),
            Self::CredentialTooLarge { actual, max } => write!(
                f,
                "credential is {actual} bytes, exceeding the {max}-byte limit"
            ),
        }
    }
}

impl std::error::Error for MoleParseError {}

/// Errors preparing a prover or verifier context from a circuit artifact
/// (a compressed LFA2 archive). Every case here is a typed `Err`: no
/// corrupt, truncated, or wrong-family artifact byte string may panic.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ArtifactError {
    /// The artifact's SHA-256 hash does not match the pinned `ZkSpec` version.
    HashMismatch { expected: [u8; 32], actual: [u8; 32] },
    /// The artifact could not even be zstd-decompressed (truncated, or not
    /// zstd data at all).
    Decompression(String),
    /// The decompressed bytes are not a valid LFA2 circuit archive.
    Corrupt(String),
    /// The archive decoded, but its shape does not match this protocol:
    /// wrong circuit_version, missing entries, or an entry using a different
    /// field than expected.
    WrongFamily(String),
    /// An archive entry's structural circuit ID does not match the pinned
    /// `ZkSpec`, even though the artifact hash and archive shape checked
    /// out (this should only happen if the pinned spec itself is stale).
    StructuralIdMismatch { entry: &'static str },
}

impl core::fmt::Display for ArtifactError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::HashMismatch { expected, actual } => write!(
                f,
                "artifact hash mismatch: expected {}, got {}",
                hex(expected),
                hex(actual)
            ),
            Self::Decompression(message) => write!(f, "failed to decompress artifact: {message}"),
            Self::Corrupt(message) => write!(f, "corrupt circuit archive: {message}"),
            Self::WrongFamily(message) => write!(f, "wrong-family circuit archive: {message}"),
            Self::StructuralIdMismatch { entry } => {
                write!(f, "structural circuit ID mismatch for entry '{entry}'")
            }
        }
    }
}

impl std::error::Error for ArtifactError {}

fn hex(bytes: &[u8; 32]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(64);
    for b in bytes {
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

/// Errors from `prover::Prover::prove`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProverError {
    Artifact(ArtifactError),
    Parse(MoleParseError),
    /// `rate_limit == 0` or `rate_limit > 31`; see
    /// `mole_zk_circuits::constants::K_MOLE_N_MAX`.
    InvalidRateLimit(u32),
    /// `nf_idx > 31`, independent of `rate_limit`; see
    /// `predicate::concrete::validate_nf_idx`.
    NfIdxOutOfRange(u32),
    /// `nf_idx >= rate_limit`.
    NfIdxNotBelowRateLimit { nf_idx: u32, rate_limit: u32 },
    /// The MSO (`mso_bytes`) is empty or too large for the predicate
    /// circuit's fixed SHA-256 capacity.
    MsoTooLarge(String),
    /// The secret_com item's raw bytes are too large for the predicate
    /// circuit's fixed 2-block attribute preimage.
    ItemTooLarge(String),
    /// `valid_from_offset`, `valid_until_offset`, or `digest_offset` is out
    /// of bounds for `mso_bytes` or the circuit's offset wires.
    OffsetOutOfRange(String),
    /// `verification_time` is not the fixed "YYYY-MM-DDTHH:MM:SSZ" format.
    TimestampInvalid(String),
    /// The public Anchor set failed validation: a bad count, a
    /// malformed/off-curve entry, or a same-table Y-negation collision.
    AnchorSetInvalid(String),
    /// The issuer public key is not a canonical, on-curve P-256 point.
    IssuerKeyInvalid(String),
    /// The issuer public key is well-formed but is not in the Anchor set.
    IssuerNotInAnchorSet,
    /// The issuer signature does not verify against the MSO digest and
    /// issuer public key.
    SignatureInvalid,
    Proving(String),
}

impl core::fmt::Display for ProverError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Artifact(e) => write!(f, "{e}"),
            Self::Parse(e) => write!(f, "{e}"),
            Self::InvalidRateLimit(rate_limit) => {
                write!(f, "rate_limit={rate_limit} is out of range (must be 1..=31)")
            }
            Self::NfIdxOutOfRange(nf_idx) => {
                write!(f, "nf_idx={nf_idx} is out of range (must be 0..=31)")
            }
            Self::NfIdxNotBelowRateLimit { nf_idx, rate_limit } => {
                write!(f, "nf_idx {nf_idx} is not below rate_limit={rate_limit}")
            }
            Self::MsoTooLarge(message) => write!(f, "{message}"),
            Self::ItemTooLarge(message) => write!(f, "{message}"),
            Self::OffsetOutOfRange(message) => write!(f, "{message}"),
            Self::TimestampInvalid(message) => write!(f, "{message}"),
            Self::AnchorSetInvalid(message) => write!(f, "Anchor set invalid: {message}"),
            Self::IssuerKeyInvalid(message) => write!(f, "issuer public key invalid: {message}"),
            Self::IssuerNotInAnchorSet => {
                write!(f, "issuer public key is not in the Anchor set")
            }
            Self::SignatureInvalid => write!(f, "issuer signature does not verify"),
            Self::Proving(message) => write!(f, "proving failed: {message}"),
        }
    }
}

impl std::error::Error for ProverError {}

impl From<ArtifactError> for ProverError {
    fn from(e: ArtifactError) -> Self {
        Self::Artifact(e)
    }
}

impl From<MoleParseError> for ProverError {
    fn from(e: MoleParseError) -> Self {
        Self::Parse(e)
    }
}

/// Errors from `verifier::VerifierContext::verify`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VerifierError {
    Artifact(ArtifactError),
    /// `rate_limit == 0` or `rate_limit > 31`.
    InvalidRateLimit(u32),
    /// `verification_time` is not the fixed "YYYY-MM-DDTHH:MM:SSZ" format.
    TimestampInvalid(String),
    /// The public Anchor set failed validation: a bad count, a
    /// malformed/off-curve entry, or a same-table Y-negation collision.
    AnchorSetInvalid(String),
    /// Decoding the proof ran out of bytes before finishing.
    ProofTooShort,
    /// Bytes remained after reading both circuits' proofs.
    TrailingProofBytes { extra: usize },
    Verification(String),
}

impl core::fmt::Display for VerifierError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Artifact(e) => write!(f, "{e}"),
            Self::InvalidRateLimit(rate_limit) => {
                write!(f, "rate_limit={rate_limit} is out of range (must be 1..=31)")
            }
            Self::TimestampInvalid(message) => write!(f, "{message}"),
            Self::AnchorSetInvalid(message) => write!(f, "Anchor set invalid: {message}"),
            Self::ProofTooShort => write!(f, "proof ended before decoding finished"),
            Self::TrailingProofBytes { extra } => {
                write!(f, "proof has {extra} unexpected trailing bytes")
            }
            Self::Verification(message) => write!(f, "verification failed: {message}"),
        }
    }
}

impl std::error::Error for VerifierError {}

impl From<ArtifactError> for VerifierError {
    fn from(e: ArtifactError) -> Self {
        Self::Artifact(e)
    }
}
