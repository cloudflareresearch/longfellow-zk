// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

// Compiles and packages the secret_com signature and predicate circuits into
// one versioned LFA2 archive. The signature circuit runs over the P-256
// base field, the predicate circuit runs over GF(2^128).

use circuits_analog_adder::FieldWrappingSum;
use circuits_bitvec::BitvecLogic;
use compile_algebra::{field::CompileField, gf2_128::Gf2_128Field, p256::P256Field};
use core_algebra::SerializableField;
use core_proto::circuit::{Circuit, CircuitGeometry};
use mole_zk_circuits::{
    predicate::{allocate_predicate, MolePredicate},
    signature::{
        allocate_derived as allocate_signature_derived, allocate_given as allocate_signature_given,
        SignatureCompileField, MoleSignature,
    },
};

pub const CURRENT_VERSION: u32 = 1;

/// Names of the two archive entries `package_archive` writes and
/// `runtime::zk_spec` expects to find.
pub const SIGNATURE_ENTRY_NAME: &str = "signature";
pub const PREDICATE_ENTRY_NAME: &str = "predicate";

/// Compiles the signature circuit over the P-256 base field.
pub fn compile_signature_circuit<FC>(
    fc: &FC,
) -> (
    Circuit<FC>,
    CircuitGeometry,
    compile_compiler::debug::CircuitDebugSymbols,
)
where
    FC: SignatureCompileField,
{
    compile_compiler::compile(fc, |iologic| {
        let mut pos = compile_logic::K_FIRST_WIRE_POSITION;
        let bv = BitvecLogic::new(&iologic);
        let curve = compile_algebra::secp256r1::Secp256r1::new(fc);
        let (given, pub_inputs_count, subfield_boundary) =
            allocate_signature_given(&iologic, &bv, &mut pos);
        let derived = allocate_signature_derived(&iologic, &mut pos);
        let sig = MoleSignature::new(&iologic, &curve);
        (
            sig.assert_signature_and_mac(&given, &derived),
            pub_inputs_count,
            subfield_boundary,
        )
    })
}

/// Compiles the predicate circuit. `allocate_predicate` reports the real
/// public/private split after redemption_context_hash/rate_limit/nullifier/mac_tag/mac_av,
/// and the subfield boundary after the SHA-derived witness but before
/// `mac_ap`.
pub fn compile_predicate_circuit<FC>(
    fc: &FC,
) -> (
    Circuit<FC>,
    CircuitGeometry,
    compile_compiler::debug::CircuitDebugSymbols,
)
where
    FC: CompileField + SerializableField + FieldWrappingSum,
{
    compile_compiler::compile(fc, |iologic| {
        let mut pos = compile_logic::K_FIRST_WIRE_POSITION;
        let bv = BitvecLogic::new(&iologic);
        let (given, derived, pub_inputs_count, subfield_boundary) =
            allocate_predicate(&iologic, &bv, &mut pos);
        let predicate = MolePredicate::new(&iologic);
        (
            predicate.assert_predicate_and_mac(&given, &derived),
            pub_inputs_count,
            subfield_boundary,
        )
    })
}

/// Selects Ligero parameters for the P-256 signature circuit from its witness
/// and constraint counts, using the P-256 FFT interpolator.
fn signature_ligero_config(
    p256_compile: &P256Field,
    segmented: &Circuit<P256Field>,
) -> runtime_ligero::param::LigeroConfig {
    let (num_witness, num_quadratic_constraints) =
        runtime_proto::witness_and_constraint_count(segmented);
    let p256 = runtime_algebra::p256::P256Field::new();
    let p256_2 = runtime_algebra::fp2::Fp2Field::new(&p256);
    let make_interpolator = runtime_algebra::reed_solomon::FftInterpolatorFactory::new(
        &p256,
        &p256_2,
        runtime_algebra::SupportsFFT::omega(&p256_2),
        runtime_algebra::SupportsFFT::omega_order(&p256_2),
    );
    let block_enc = runtime_ligero::optimize_geometry(
        num_witness,
        num_quadratic_constraints,
        crate::config::K_RATEINV,
        crate::config::K_NREQ,
        p256_compile.serialized_size_bytes(),
        p256_compile.serialized_size_bytes(),
        &make_interpolator,
    );
    runtime_ligero::param::LigeroConfig {
        rateinv: crate::config::K_RATEINV,
        nreq: crate::config::K_NREQ,
        block_enc,
    }
}

/// Selects Ligero parameters for the GF(2^128) predicate circuit.
fn predicate_ligero_config(
    f128_compile: &Gf2_128Field,
    segmented: &Circuit<Gf2_128Field>,
) -> runtime_ligero::param::LigeroConfig {
    let (num_witness, num_quadratic_constraints) =
        runtime_proto::witness_and_constraint_count(segmented);
    // Remove the public-input positions, since Ligero only receives the private witness.
    let subfield_boundary = segmented
        .raw
        .subfield_boundary
        .saturating_sub(segmented.raw.npublic_input);
    let gf2 = runtime_algebra::gf2_128::Gf2_128Field::new();
    let sf = runtime_algebra::subfield::BinarySubfield::new(&core_algebra::proto::GF2_16_BASIS_V1);
    let make_interpolator =
        runtime_algebra::lch14_reed_solomon::Lch14InterpolatorFactory::new(&gf2, &sf);
    // Price compact and full-field rows separately when selecting geometry.
    let block_enc = runtime_ligero::optimize_geometry_with_boundary(
        num_witness,
        num_quadratic_constraints,
        subfield_boundary,
        crate::config::K_RATEINV,
        crate::config::K_NREQ,
        f128_compile.serialized_size_bytes(),
        2,
        &make_interpolator,
    );
    runtime_ligero::param::LigeroConfig {
        rateinv: crate::config::K_RATEINV,
        nreq: crate::config::K_NREQ,
        block_enc,
    }
}

/// Shared Ligero protocol parameters and packaging constants. Not part of
/// either circuit's structural ID; changing them changes the artifact hash
/// but not the structural IDs.
pub mod config {
    pub const K_RATEINV: usize = 7;
    pub const K_NREQ: usize = 132;
    /// zstd compression level for the packaged artifact. Matches the level
    /// mdoc_zk's own circuit artifacts use.
    pub const K_ZSTD_LEVEL: i32 = 16;
}

/// Both circuits, compiled, segmented, and their chosen Ligero geometry.
pub struct CompiledCircuits {
    pub signature: Circuit<P256Field>,
    pub predicate: Circuit<Gf2_128Field>,
    pub signature_config: runtime_ligero::param::LigeroConfig,
    pub predicate_config: runtime_ligero::param::LigeroConfig,
}

/// Compiles and segments both circuits and selects Ligero geometry for
/// each. Does not package or compress anything; see `package_archive`.
pub fn compile_circuits() -> CompiledCircuits {
    let p256_compile = P256Field::new();
    let f128_compile = Gf2_128Field::new();

    let (signature_comp, _, _) = compile_signature_circuit(&p256_compile);
    let signature = compile_compiler::segment_circuit(&p256_compile, &signature_comp);
    let signature_config = signature_ligero_config(&p256_compile, &signature);

    let (predicate_comp, _, _) = compile_predicate_circuit(&f128_compile);
    let predicate = compile_compiler::segment_circuit(&f128_compile, &predicate_comp);
    let predicate_config = predicate_ligero_config(&f128_compile, &predicate);

    CompiledCircuits {
        signature,
        predicate,
        signature_config,
        predicate_config,
    }
}

/// Packages both compiled circuits as named LFC2 entries in one LFA2
/// archive of uncompressed bytes. Callers that need a distributable
/// artifact compress this themselves.
#[must_use]
pub fn package_archive(circuits: &CompiledCircuits) -> Vec<u8> {
    let p256_compile = P256Field::new();
    let f128_compile = Gf2_128Field::new();

    let writer_signature =
        core_proto::writer::CircuitWriter::new(&p256_compile, core_proto::FieldID::P256);
    let signature_bytes = writer_signature.to_bytes_lfc2(&circuits.signature);

    let writer_predicate =
        core_proto::writer::CircuitWriter::new(&f128_compile, core_proto::FieldID::Gf2_128);
    let predicate_bytes = writer_predicate.to_bytes_lfc2(&circuits.predicate);

    let mut builder = core_proto::archive::CircuitArchiveBuilder::new();
    builder.set_circuit_version(CURRENT_VERSION);
    builder.add_entry(SIGNATURE_ENTRY_NAME, circuits.signature.id, signature_bytes);
    builder.add_entry(PREDICATE_ENTRY_NAME, circuits.predicate.id, predicate_bytes);
    builder.build().to_bytes()
}

#[cfg(test)]
mod tests {
    use compile_algebra::{gf2_128::Gf2_128Field, p256::P256Field};

    use super::{
        compile_circuits, compile_predicate_circuit, compile_signature_circuit, package_archive,
    };

    #[test]
    fn signature_circuit_compiles() {
        let f = P256Field::new();
        let (circuit, stats, symbols) = compile_signature_circuit(&f);
        assert!(stats.nwires > 0);
        assert!(stats.nassertions > 0);
        assert!(!circuit.id.iter().all(|&b| b == 0));
        assert!(symbols.assertion_count() > 0);
    }

    #[test]
    fn predicate_circuit_compiles() {
        let f = Gf2_128Field::new();
        let (circuit, stats, symbols) = compile_predicate_circuit(&f);
        assert!(stats.nwires > 0);
        assert!(stats.nassertions > 0);
        assert!(!circuit.id.iter().all(|&b| b == 0));
        assert!(symbols.assertion_count() > 0);
    }

    #[test]
    fn compile_circuits_produces_two_distinct_structural_ids() {
        let circuits = compile_circuits();
        assert!(!circuits.signature.id.iter().all(|&b| b == 0));
        assert!(!circuits.predicate.id.iter().all(|&b| b == 0));
        assert_ne!(circuits.signature.id, circuits.predicate.id);
    }

    #[test]
    fn compile_circuits_is_deterministic() {
        let a = compile_circuits();
        let b = compile_circuits();
        assert_eq!(a.predicate.id, b.predicate.id);
        assert_eq!(a.signature.id, b.signature.id);
    }

    #[test]
    fn package_archive_round_trips_through_core_proto() {
        let circuits = compile_circuits();
        let bytes = package_archive(&circuits);
        let archive = core_proto::archive::CircuitArchive::from_bytes(&bytes).unwrap();
        assert_eq!(archive.get("signature").unwrap().circuit_id, circuits.signature.id);
        assert_eq!(archive.get("predicate").unwrap().circuit_id, circuits.predicate.id);
    }

    /// Checks that SHA intermediate values precede the boundary and `mac_ap` follows it.
    #[test]
    fn predicate_boundary_places_sha_derived_before_mac_ap() {
        use circuits_bitvec::{BitvecIO, BitvecLogic};
        use compile_logic::LogicIO;
        use mole_zk_circuits::{
            constants::{K_PREIMAGE_SHA_BLOCKS, K_MOLE_INDEX_BITS},
            predicate::{allocate_predicate, MolePredicate},
        };

        let f = Gf2_128Field::new();
        compile_compiler::compile(&f, |iologic| {
            let mut pos = compile_logic::K_FIRST_WIRE_POSITION;
            let bv = BitvecLogic::new(&iologic);
            let bitvec_io = BitvecIO::new(&bv);
            let (given, derived, pub_inputs_count, subfield_boundary) =
                allocate_predicate(&iologic, &bv, &mut pos);

            // `nf_idx` is the final regular input before packed SHA values.
            let sha_derived_start =
                bitvec_io.position_in_input_array(&given.nf_idx) + K_MOLE_INDEX_BITS;
            // outw + oute + outa + h1 per SHA-256 block.
            const WORDS_PER_BLOCK: usize = 48 + 64 + 64 + 8;
            let raw_wires_per_word = 32 / mdoc_zk_circuits::K_SHA_BIT_PLUCKER;
            // mso + attribute + commitment + nullifier.
            let total_blocks =
                mdoc_zk_circuits::hash::constants::K_MAX_SHA_BLOCKS + 3 * K_PREIMAGE_SHA_BLOCKS;
            let expected_sha_derived_wires = total_blocks * WORDS_PER_BLOCK * raw_wires_per_word;

            assert_eq!(
                subfield_boundary,
                sha_derived_start + expected_sha_derived_wires,
                "SHA-derived witness must fill exactly the gap between `index` and the boundary"
            );
            assert!(subfield_boundary > pub_inputs_count);
            assert_eq!(
                iologic.position_in_input_array(&given.mac_ap[0]),
                subfield_boundary,
                "mac_ap must start at or after the subfield boundary"
            );
            assert_eq!(
                iologic.position_in_input_array(&given.mac_ap[1]),
                subfield_boundary + 1
            );

            let predicate = MolePredicate::new(&iologic);
            (
                predicate.assert_predicate_and_mac(&given, &derived),
                pub_inputs_count,
                subfield_boundary,
            )
        });
    }
}
