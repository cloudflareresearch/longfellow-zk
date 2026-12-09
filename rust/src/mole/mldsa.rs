// SPDX-License-Identifier: Apache-2.0

//! MOLE over ML-DSA-signed credentials. Signature verification and the
//! MOLE checks are one circuit with one commitment.

#[cfg(all(feature = "compiler", any(test, feature = "_role")))]
mod compile;
pub mod proto;
#[cfg(any(test, feature = "prover", feature = "verifier"))]
pub mod runtime;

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
