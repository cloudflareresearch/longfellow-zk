// SPDX-License-Identifier: Apache-2.0

//! MoLE presentations over ML-DSA-signed credentials, with a full Anchor set (64).
use longfellow_zk::{
    core::proto::v2::CircuitWriter,
    mldsa::proto::{KeccakBackend, MlDsa44, MlDsa65, MlDsaParams},
    mole::{
        development_provider::compile,
        proto::ANCHORS,
        runtime::{prove, verify},
        testcases::presentation,
    },
    runtime::random::DeterministicRng,
};
mod support;
use support::memory;

fn run<P: MlDsaParams>(backend: KeccakBackend, backend_name: &str) {
    let compilation_started = std::time::Instant::now();
    let c = compile::<P>(backend).unwrap();
    eprintln!(
        "MoLE ML-DSA {}x{} {backend_name} compile_ms={:.3}",
        P::K,
        P::L,
        compilation_started.elapsed().as_secs_f64() * 1000.
    );
    let binary = &c.binary.raw;
    let arithmetic = &c.arithmetic.raw;
    eprintln!(
        "binary circuit total_wires={} terms={} layers={} inputs={} public={}",
        binary.layers.iter().map(|l| l.nw()).sum::<usize>() + binary.noutput,
        binary.layers.iter().map(|l| l.num_terms()).sum::<usize>(),
        binary.layers.len(),
        binary.ninput,
        binary.npublic_input,
    );
    eprintln!(
        "arithmetic circuit total_wires={} terms={} layers={} inputs={}",
        arithmetic.layers.iter().map(|l| l.nw()).sum::<usize>() + arithmetic.noutput,
        arithmetic
            .layers
            .iter()
            .map(|l| l.num_terms())
            .sum::<usize>(),
        arithmetic.layers.len(),
        arithmetic.ninput,
    );
    let mut archive =
        CircuitWriter::new(&longfellow_zk::runtime::algebra::gf2_128::Gf2_128Field::new())
            .to_bytes(&c.binary);
    archive.extend(
        CircuitWriter::new(&longfellow_zk::runtime::algebra::fp24_ext6::RuntimeFp24Ext6::new())
            .to_bytes(&c.arithmetic),
    );
    archive.extend(c.metadata_bytes());
    eprintln!(
        "all_circuit_information raw={} zstd16={} simd_permutations={}",
        archive.len(),
        zstd::bulk::compress(&archive, 16).unwrap().len(),
        c.simd_permutations(),
    );
    if std::env::var_os("MLDSA_BENCH_STATS_ONLY").is_some() {
        return;
    }
    let fixture = presentation::<P>(ANCHORS);
    let (statement, credential, client) = (
        &fixture.statement,
        &fixture.fixture.credential,
        &fixture.fixture.client,
    );
    let samples = std::env::var("MLDSA_BENCH_REPEATS")
        .unwrap_or("3".into())
        .parse::<usize>()
        .unwrap();
    assert!(samples >= 2);
    let (mut p, mut v) = (vec![], vec![]);
    println!("sample,prover_ms,verifier_ms,proof_bytes,prover_heap,verifier_heap");
    for i in 0..samples {
        memory::reset_peak();
        let base = memory::get_current_allocated();
        let proving_started = std::time::Instant::now();
        let proof = prove::<P>(
            &c,
            statement,
            credential,
            client,
            &mut DeterministicRng::new(42 + i as u64),
        )
        .unwrap();
        let pm = proving_started.elapsed().as_secs_f64() * 1000.;
        let prover_heap = memory::get_peak_allocated().saturating_sub(base);
        memory::reset_peak();
        let verifier_base = memory::get_current_allocated();
        let verifying_started = std::time::Instant::now();
        verify::<P>(&c, statement, &proof).unwrap();
        let vm = verifying_started.elapsed().as_secs_f64() * 1000.;
        let verifier_heap = memory::get_peak_allocated().saturating_sub(verifier_base);
        println!(
            "{i},{pm:.6},{vm:.6},{},{prover_heap},{verifier_heap}",
            proof.len()
        );
        if i > 0 {
            p.push(pm);
            v.push(vm);
        }
    }
    p.sort_by(f64::total_cmp);
    v.sort_by(f64::total_cmp);
    let median = |a: &[f64]| (a[(a.len() - 1) / 2] + a[a.len() / 2]) / 2.;
    eprintln!(
        "warm median prover_ms={:.6} verifier_ms={:.6}",
        median(&p),
        median(&v)
    );
}

fn main() {
    use KeccakBackend::{Permutations, Rounds, Scalar};
    let all_backends = [
        (Scalar, "scalar"),
        (Permutations, "permutations"),
        (Rounds, "simd"),
    ];
    let mut args = std::env::args().skip(1).filter(|arg| arg != "--bench");
    let levels: &[_] = match args.next().as_deref() {
        Some("--list") => {
            for level in [44, 65] {
                for (_, backend_name) in all_backends {
                    println!("mole_mldsa/{level}/{backend_name}: benchmark");
                }
            }
            return;
        }
        None | Some("all") => &[44, 65],
        Some("44") => &[44],
        Some("65") => &[65],
        _ => panic!("usage: mole_mldsa [44|65|all|--list] [scalar|permutations|simd|all]"),
    };
    let selected_backend = match args.next().as_deref() {
        Some("scalar") => Some(Scalar),
        Some("permutations") => Some(Permutations),
        Some("simd" | "rounds") => Some(Rounds),
        None | Some("all") => None,
        _ => panic!("Keccak backend must be scalar, permutations, simd or all"),
    };
    for &level in levels {
        for (backend, backend_name) in all_backends {
            if selected_backend.is_some_and(|selected| backend != selected) {
                continue;
            }
            eprintln!("MoLE ML-DSA-{level} {backend_name}");
            match level {
                44 => run::<MlDsa44>(backend, backend_name),
                65 => run::<MlDsa65>(backend, backend_name),
                _ => unreachable!(),
            }
        }
    }
}
