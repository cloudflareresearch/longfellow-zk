// SPDX-License-Identifier: Apache-2.0

//! MOLE over ECDSA (P-256) signed credentials. A signature circuit over the
//! P-256 base field and a hash circuit over GF(2^128) share the digest of
//! the signed message and are proved under one joint commitment.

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
    use super::runtime::Circuits;
    use crate::{
        compile::algebra::{gf2_128::Gf2_128Field as CompileGf2, p256::P256Field as CompileP256},
        core::proto::v2::{CircuitReader, CircuitWriter},
        mdoc::v2::MDOC_JOINT_PROFILE,
        runtime::algebra::{gf2_128::Gf2_128Field, p256::P256Field},
    };

    /// Compiles and loads both circuits.
    pub fn compile() -> Result<Circuits, String> {
        let (cf, cp) = (CompileGf2::new(), CompileP256::new());
        let hash = CircuitWriter::new(&cf).to_bytes(&super::compile::hash_circuit(&cf));
        let signature = CircuitWriter::new(&cp).to_bytes(&super::compile::signature_circuit(&cp));
        let (f, p) = (Gf2_128Field::new(), P256Field::new());
        Ok(Circuits {
            hash: CircuitReader::new(&f).from_bytes(&hash)?.0,
            signature: CircuitReader::new(&p).from_bytes(&signature)?.0,
            config: MDOC_JOINT_PROFILE,
        })
    }
}
