// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Compiles the statement benchmark circuits.

use compile_algebra::{gf2_128::Gf2_128Field, p256::P256Field};
use circuits_bit_plucker::BitPlucker;
use compile_compiler::CompilerLogic;
use core_algebra::SerializableField;
use core_proto::circuit::Circuit;
use mdoc_zk_circuits::{
    config::{
        K_HASH_V256_BIT_PLUCKER, K_HASH_V8_BIT_PLUCKER, K_NREQ, K_RATEINV, K_SHA_BIT_PLUCKER,
        K_SIG_MAC_BIT_PLUCKER,
    },
    hash::constants::{K_HASH_INDEX_BITS, K_MAX_SHA_BLOCKS, K_MSO_PREIMAGE_LEN, K_TIMESTAMP_LEN},
    statement_bench::{
        HashDerived, HashGiven, HashMac, SigDerived, SigGiven, SigMac, StatementHash,
        StatementSignature,
    },
    MdocHashCompileField, MdocSigCompileField,
};
use runtime_algebra::SupportsFFT;

use crate::allocator::WireAllocator;

/// Allocates signature wires in witness order.
pub fn allocate_statement_sig<'b, FC, C>(
    allocator: &mut WireAllocator<'_, 'b, FC>,
    plucker: &BitPlucker<'_, CompilerLogic<'b, FC>, { K_SIG_MAC_BIT_PLUCKER }>,
    _curve: &C,
    with_mac: bool,
) -> (SigGiven<CompilerLogic<'b, FC>>, SigDerived<CompilerLogic<'b, FC>>, usize, usize)
where
    FC: MdocSigCompileField,
    C: compile_algebra::Curve<4, F = FC, N = FC::N>,
{
    let issuer_pk = (allocator.allocate_wire(), allocator.allocate_wire());

    let mac_pub = with_mac.then(|| {
        let (tag, _) = allocator.allocate_tag_plucked(plucker);
        let (mac_av, _) = allocator.allocate_plucked_v128(plucker);
        (tag, mac_av)
    });

    let pub_inputs_count = allocator.pos;

    let issuer_sig_e = allocator.allocate_bitvec::<256>();
    let issuer_sig_given =
        circuits_ecdsa2::allocate_given_wires(allocator.iologic, &mut allocator.pos);
    let issuer_sig_derived =
        circuits_ecdsa2::allocate_derived_wires(allocator.iologic, &mut allocator.pos);

    let subfield_boundary_val = allocator.pos;

    let mac = mac_pub.map(|(tag, mac_av)| {
        let (mac_ap, _) = allocator.allocate_tag_plucked(plucker);
        SigMac {
            tag,
            mac_av,
            mac_ap,
        }
    });

    let given = SigGiven {
        issuer_pk,
        issuer_sig_e,
        issuer_sig_given,
        mac,
    };
    let derived = SigDerived { issuer_sig_derived };

    (given, derived, pub_inputs_count, subfield_boundary_val)
}

/// Allocates hash wires in witness order.
pub fn allocate_statement_hash<'b, FC>(
    allocator: &mut WireAllocator<'_, 'b, FC>,
    plucker_v8: &BitPlucker<'_, CompilerLogic<'b, FC>, { K_HASH_V8_BIT_PLUCKER }>,
    plucker_v256: &BitPlucker<'_, CompilerLogic<'b, FC>, { K_HASH_V256_BIT_PLUCKER }>,
    plucker_sha: &BitPlucker<'_, CompilerLogic<'b, FC>, { K_SHA_BIT_PLUCKER }>,
    with_mac: bool,
) -> (HashGiven<CompilerLogic<'b, FC>>, HashDerived<CompilerLogic<'b, FC>>, usize, usize)
where
    FC: MdocHashCompileField,
{
    let (now, _) = allocator
        .allocate_plucked_v8_array::<{ K_TIMESTAMP_LEN }, { K_HASH_V8_BIT_PLUCKER }>(plucker_v8);

    let mac_pub = with_mac.then(|| {
        let tag = [allocator.allocate_wire(), allocator.allocate_wire()];
        let mac_av = allocator.allocate_wire();
        (tag, mac_av)
    });

    let pub_inputs_count = allocator.pos;

    let (issuer_sig_e, _) =
        allocator.allocate_plucked_v256::<{ K_HASH_V256_BIT_PLUCKER }>(plucker_v256);
    let (preimage_value, _) = allocator
        .allocate_plucked_v8_array::<{ K_MSO_PREIMAGE_LEN }, { K_HASH_V8_BIT_PLUCKER }>(
        plucker_v8,
    );
    let len = allocator.allocate_bitvec::<{ K_HASH_INDEX_BITS }>();
    let preimage = mdoc_zk_circuits::hash::circuit::MsoPreimageBytes {
        value: preimage_value,
        len,
    };
    let (nblocks, _) = allocator.allocate_plucked_v8::<{ K_HASH_V8_BIT_PLUCKER }>(plucker_v8);

    let valid_from_offset_in_preimage = allocator.allocate_bitvec::<{ K_HASH_INDEX_BITS }>();
    let valid_until_offset_in_preimage = allocator.allocate_bitvec::<{ K_HASH_INDEX_BITS }>();

    let sha_derived =
        crate::allocate_hash::allocate_sha_derived(allocator, plucker_sha, K_MAX_SHA_BLOCKS);

    let subfield_boundary_val = allocator.pos;

    let mac = mac_pub.map(|(tag, mac_av)| {
        let mac_ap = [allocator.allocate_wire(), allocator.allocate_wire()];
        HashMac {
            tag,
            mac_av,
            mac_ap,
        }
    });

    let given = HashGiven {
        now,
        issuer_sig_e,
        preimage,
        nblocks,
        valid_from_offset_in_preimage,
        valid_until_offset_in_preimage,
        mac,
    };
    let derived = HashDerived { sha_derived };

    (given, derived, pub_inputs_count, subfield_boundary_val)
}

pub fn mdoc_zk_circuits_statement_sig<FC>(
    fc: &FC,
    with_mac: bool,
) -> (
    Circuit<FC>,
    core_proto::circuit::CircuitGeometry,
    compile_compiler::debug::CircuitDebugSymbols,
)
where
    FC: MdocSigCompileField,
{
    compile_compiler::compile(fc, |iologic| {
        let bv = circuits_bitvec::BitvecLogic::new(&iologic);
        let bitvec_io = circuits_bitvec::BitvecIO::new(&bv);
        let plucker =
            circuits_bit_plucker::BitPlucker::<_, { K_SIG_MAC_BIT_PLUCKER }>::new(&iologic);

        let mut allocator =
            WireAllocator::new(&iologic, &bitvec_io, compile_logic::K_FIRST_WIRE_POSITION);

        let curve = compile_algebra::secp256r1::Secp256r1::new(fc);
        let (given, derived, pub_inputs_count, subfield_boundary_val) =
            allocate_statement_sig(&mut allocator, &plucker, &curve, with_mac);

        let stmt = StatementSignature::new(&iologic, &curve);
        let assertion = stmt.assert_statement(&given, &derived);
        (assertion, pub_inputs_count, subfield_boundary_val)
    })
}

pub fn mdoc_zk_circuits_statement_hash<FC>(
    fc: &FC,
    with_mac: bool,
) -> (
    Circuit<FC>,
    core_proto::circuit::CircuitGeometry,
    compile_compiler::debug::CircuitDebugSymbols,
)
where
    FC: MdocHashCompileField,
{
    compile_compiler::compile(fc, |iologic| {
        let bv = circuits_bitvec::BitvecLogic::new(&iologic);
        let bitvec_io = circuits_bitvec::BitvecIO::new(&bv);
        let plucker_v8 =
            circuits_bit_plucker::BitPlucker::<_, { K_HASH_V8_BIT_PLUCKER }>::new(&iologic);
        let plucker_v256 =
            circuits_bit_plucker::BitPlucker::<_, { K_HASH_V256_BIT_PLUCKER }>::new(&iologic);
        let plucker_sha =
            circuits_bit_plucker::BitPlucker::<_, { K_SHA_BIT_PLUCKER }>::new(&iologic);

        let mut allocator =
            WireAllocator::new(&iologic, &bitvec_io, compile_logic::K_FIRST_WIRE_POSITION);

        let (given, derived, pub_inputs_count, subfield_boundary_val) = allocate_statement_hash(
            &mut allocator,
            &plucker_v8,
            &plucker_v256,
            &plucker_sha,
            with_mac,
        );

        let stmt = StatementHash::new(&iologic);
        let assertion = stmt.assert_statement(&given, &derived);
        (assertion, pub_inputs_count, subfield_boundary_val)
    })
}

pub fn generate_statement_sig_circuit(
    p256_compile: &P256Field,
    with_mac: bool,
) -> Result<(Circuit<P256Field>, runtime_ligero::param::LigeroConfig), String> {
    let (circuit_comp, _stats, _symbols) =
        mdoc_zk_circuits_statement_sig(p256_compile, with_mac);

    let segmented = compile_compiler::segment_circuit(p256_compile, &circuit_comp);
    let (num_witness, num_quadratic_constraints) =
        runtime_proto::witness_and_constraint_count(&segmented);
    let p256 = runtime_algebra::p256::P256Field::new();
    let p256_2 = runtime_algebra::fp2::Fp2Field::new(&p256);
    let make_interpolator = runtime_algebra::reed_solomon::FftInterpolatorFactory::new(
        &p256,
        &p256_2,
        p256_2.omega(),
        p256_2.omega_order(),
    );
    let best_block_enc = runtime_ligero::optimize_geometry(
        num_witness,
        num_quadratic_constraints,
        K_RATEINV,
        K_NREQ,
        p256_compile.serialized_size_bytes(),
        p256_compile.serialized_size_bytes(),
        &make_interpolator,
    );
    let config = runtime_ligero::param::LigeroConfig {
        rateinv: K_RATEINV,
        nreq: K_NREQ,
        block_enc: best_block_enc,
    };

    Ok((segmented, config))
}

pub fn generate_statement_hash_circuit(
    f128_compile: &Gf2_128Field,
    with_mac: bool,
) -> Result<(Circuit<Gf2_128Field>, runtime_ligero::param::LigeroConfig), String> {
    let (circuit_comp, _stats, _symbols) =
        mdoc_zk_circuits_statement_hash(f128_compile, with_mac);

    let segmented = compile_compiler::segment_circuit(f128_compile, &circuit_comp);
    let (num_witness, num_quadratic_constraints) =
        runtime_proto::witness_and_constraint_count(&segmented);
    let gf2 = runtime_algebra::gf2_128::Gf2_128Field::new();
    let sf_hash =
        runtime_algebra::subfield::BinarySubfield::new(&core_algebra::proto::GF2_16_BASIS_V1);
    let make_interpolator =
        runtime_algebra::lch14_reed_solomon::Lch14InterpolatorFactory::new(&gf2, &sf_hash);
    let best_block_enc = runtime_ligero::optimize_geometry(
        num_witness,
        num_quadratic_constraints,
        K_RATEINV,
        K_NREQ,
        f128_compile.serialized_size_bytes(),
        2,
        &make_interpolator,
    );
    let config = runtime_ligero::param::LigeroConfig {
        rateinv: K_RATEINV,
        nreq: K_NREQ,
        block_enc: best_block_enc,
    };

    Ok((segmented, config))
}
