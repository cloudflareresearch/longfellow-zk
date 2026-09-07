// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

pub mod error;
pub mod parser;
pub mod proof;
pub mod prover;
pub mod verifier;
pub mod zk_spec;

pub use error::{ArtifactError, ProverError, MoleParseError, VerifierError};
pub use parser::{
    parse_mdoc_credential, MdocCredential, IssuerAuth, SecretComItem, MAX_CBOR_DEPTH,
    MAX_CREDENTIAL_BYTES,
};
pub use prover::{Prover, ProveRequest, K_TIMESTAMP_LEN};
pub use verifier::{VerifierContext, VerifyRequest};
pub use zk_spec::{
    compile_and_package_artifact, hash_artifact, validate_artifact, ValidatedCircuits, ZkSpec,
    CURRENT_VERSION, CURRENT_ZK_SPEC,
};
