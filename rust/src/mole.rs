// SPDX-License-Identifier: Apache-2.0

//! MOLE endorsement proofs over ML-DSA-signed mdoc credentials.
//!
//! A Client proves in zero knowledge that its mdoc credential has the
//! `org.example.mole.cred` document type, is unexpired, contains a
//! `secret_com` commitment to its secret, and derives a rate-limited nullifier
//! for a public redemption context. The proof hides the credential, the
//! secret and the issuer public key; it reveals only that an issuer in the
//! Moderator's Anchor set signed the credential.
//!
//! Unlike the ECDSA version, signature verification and the predicate are
//! one circuit with one commitment.

pub mod proto;
cfg_compiler! { mod compile; }
#[cfg(any(test, feature = "prover", feature = "verifier"))]
pub mod runtime;
cfg_testonly! { pub mod testcases; }

#[cfg(all(
    feature = "compiler",
    any(test, feature = "prover", feature = "verifier")
))]
pub mod development_provider {
    use crate::mldsa::{
        compile::compile_hidden_with,
        development_provider::hidden_circuits,
        proto::{BinaryKeccak, KeccakBackend, MlDsaParams},
        runtime::hidden::Circuits,
    };

    /// Compiles and loads the circuits for a parameter set and Keccak backend.
    pub fn compile<P: MlDsaParams>(backend: KeccakBackend) -> Result<Circuits, String> {
        let keccak = BinaryKeccak {
            external_permutations: backend != KeccakBackend::Scalar,
            ..BinaryKeccak::default()
        };
        let archive = compile_hidden_with::<P, _>(keccak, &super::compile::MolePredicate)?;
        hidden_circuits(archive, backend)
    }
}
