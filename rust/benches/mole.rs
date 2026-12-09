// SPDX-License-Identifier: Apache-2.0

//! MoLE presentations over ECDSA- and ML-DSA-signed credentials, with a full
//! Anchor set (64).
//!
//! Usage: `mole [ecdsa|ml-dsa-44|ml-dsa-65|all] [scalar|permutations|simd|all]`.
//! The Keccak backend applies to ML-DSA only. `MOLE_BENCH_REPEATS` sets the
//! number of samples (default 3, the first is warm-up), and
//! `MOLE_BENCH_STATS_ONLY` prints circuit sizes only.
use longfellow_zk::{
    core::proto::v2::{Circuit, CircuitWriter},
    core::algebra::SerializableField,
    mldsa::proto::{KeccakBackend, MlDsa44, MlDsa65, MlDsaParams},
    mole::{
        ecdsa, mldsa,
        proto::{Statement, ANCHORS},
        runtime::{ClientSecret, Credential},
        testcases,
    },
    runtime::{
        algebra::{fp24_ext6::RuntimeFp24Ext6, gf2_128::Gf2_128Field, p256::P256Field},
        random::DeterministicRng,
    },
};
mod support;
use support::memory;

fn print_circuit<F: SerializableField>(name: &str, c: &Circuit<F>) {
    let c = &c.raw;
    eprintln!(
        "{name} circuit total_wires={} terms={} layers={} inputs={} public={}",
        c.layers.iter().map(|l| l.nw()).sum::<usize>() + c.noutput,
        c.layers.iter().map(|l| l.num_terms()).sum::<usize>(),
        c.layers.len(),
        c.ninput,
        c.npublic_input,
    );
}

fn print_archive(archive: Vec<u8>, extra: &str) {
    eprintln!(
        "all_circuit_information raw={} zstd16={}{extra}",
        archive.len(),
        zstd::bulk::compress(&archive, 16).unwrap().len(),
    );
}

fn stats_only() -> bool {
    std::env::var_os("MOLE_BENCH_STATS_ONLY").is_some()
}

/// Proves and verifies `samples` times and prints the warm medians.
fn measure(
    statement: &Statement,
    credential: &Credential,
    client: &ClientSecret,
    prove: impl Fn(&Statement, &Credential, &ClientSecret, u64) -> Vec<u8>,
    verify: impl Fn(&Statement, &[u8]),
) {
    let samples = std::env::var("MOLE_BENCH_REPEATS")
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
        let proof = prove(statement, credential, client, 42 + i as u64);
        let pm = proving_started.elapsed().as_secs_f64() * 1000.;
        let prover_heap = memory::get_peak_allocated().saturating_sub(base);
        memory::reset_peak();
        let verifier_base = memory::get_current_allocated();
        let verifying_started = std::time::Instant::now();
        verify(statement, &proof);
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

fn run_ecdsa() {
    let compilation_started = std::time::Instant::now();
    let c = ecdsa::development_provider::compile().unwrap();
    eprintln!(
        "MoLE ECDSA P-256 compile_ms={:.3}",
        compilation_started.elapsed().as_secs_f64() * 1000.
    );
    print_circuit("hash", &c.hash);
    print_circuit("signature", &c.signature);
    let mut archive = CircuitWriter::new(&Gf2_128Field::new()).to_bytes(&c.hash);
    archive.extend(CircuitWriter::new(&P256Field::new()).to_bytes(&c.signature));
    print_archive(archive, "");
    if stats_only() {
        return;
    }
    let fixture = testcases::ecdsa::presentation(ANCHORS);
    measure(
        &fixture.statement,
        &fixture.fixture.credential,
        &fixture.fixture.client,
        |s, credential, client, seed| {
            ecdsa::runtime::prove(&c, s, credential, client, &mut DeterministicRng::new(seed))
                .unwrap()
        },
        |s, proof| ecdsa::runtime::verify(&c, s, proof).unwrap(),
    );
}

fn run_mldsa<P: MlDsaParams>(backend: KeccakBackend, backend_name: &str) {
    let compilation_started = std::time::Instant::now();
    let c = mldsa::development_provider::compile::<P>(backend).unwrap();
    eprintln!(
        "MoLE ML-DSA {}x{} {backend_name} compile_ms={:.3}",
        P::K,
        P::L,
        compilation_started.elapsed().as_secs_f64() * 1000.
    );
    print_circuit("binary", &c.binary);
    print_circuit("arithmetic", &c.arithmetic);
    let mut archive = CircuitWriter::new(&Gf2_128Field::new()).to_bytes(&c.binary);
    archive.extend(CircuitWriter::new(&RuntimeFp24Ext6::new()).to_bytes(&c.arithmetic));
    archive.extend(c.metadata_bytes());
    print_archive(
        archive,
        &format!(" simd_permutations={}", c.simd_permutations()),
    );
    if stats_only() {
        return;
    }
    let fixture = testcases::mldsa::presentation::<P>(ANCHORS);
    measure(
        &fixture.statement,
        &fixture.fixture.credential,
        &fixture.fixture.client,
        |s, credential, client, seed| {
            mldsa::runtime::prove::<P>(&c, s, credential, client, &mut DeterministicRng::new(seed))
                .unwrap()
        },
        |s, proof| mldsa::runtime::verify::<P>(&c, s, proof).unwrap(),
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
    let (ecdsa, levels): (bool, &[_]) = match args.next().as_deref() {
        Some("--list") => {
            println!("mole/ecdsa: benchmark");
            for level in [44, 65] {
                for (_, backend_name) in all_backends {
                    println!("mole/ml-dsa-{level}/{backend_name}: benchmark");
                }
            }
            return;
        }
        None | Some("all") => (true, &[44, 65]),
        Some("ecdsa") => (true, &[]),
        Some("ml-dsa-44") => (false, &[44]),
        Some("ml-dsa-65") => (false, &[65]),
        _ => panic!("usage: mole [ecdsa|ml-dsa-44|ml-dsa-65|all] [scalar|permutations|simd|all]"),
    };
    let selected_backend = match args.next().as_deref() {
        Some("scalar") => Some(Scalar),
        Some("permutations") => Some(Permutations),
        Some("simd" | "rounds") => Some(Rounds),
        None | Some("all") => None,
        _ => panic!("Keccak backend must be scalar, permutations, simd or all"),
    };
    if ecdsa {
        eprintln!("MoLE ECDSA P-256");
        run_ecdsa();
    }
    for &level in levels {
        for (backend, backend_name) in all_backends {
            if selected_backend.is_some_and(|selected| backend != selected) {
                continue;
            }
            eprintln!("MoLE ML-DSA-{level} {backend_name}");
            match level {
                44 => run_mldsa::<MlDsa44>(backend, backend_name),
                65 => run_mldsa::<MlDsa65>(backend, backend_name),
                _ => unreachable!(),
            }
        }
    }
}
