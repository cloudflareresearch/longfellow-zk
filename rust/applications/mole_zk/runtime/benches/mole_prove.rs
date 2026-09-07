// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

mod support;

use std::{error::Error, fs, time::Instant};

use support::{
    artifact_path, fixture, median, peak_rss_mib, spec_for_artifact, verifier_input_path,
    write_verifier_input, TRANSCRIPT_SEED,
};
use mole_zk_runtime::Prover;

const WARMUP: usize = 1;
const ITERS: usize = 5;

fn main() -> Result<(), Box<dyn Error>> {
    let artifact_path = artifact_path();
    let artifact = fs::read(&artifact_path)?;
    let spec = spec_for_artifact(&artifact);
    let mut prover = Prover::from_artifact(&artifact, &spec)?;
    let fixture = fixture();
    let mut timings = Vec::with_capacity(ITERS);
    let mut last_proof = Vec::new();
    let mut last_nullifier = [0; 32];

    for iteration in 0..WARMUP + ITERS {
        let started = Instant::now();
        let result = prover.prove(&fixture.prove_request, TRANSCRIPT_SEED);
        let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
        let (proof, nullifier) = result?;
        if iteration >= WARMUP {
            timings.push(elapsed_ms);
            last_proof = proof;
            last_nullifier = nullifier;
        }
    }

    assert_eq!(last_nullifier, fixture.verify_request.nullifier);
    let peak_rss_mib = peak_rss_mib();
    let verifier_input_path = verifier_input_path();
    write_verifier_input(&verifier_input_path, &fixture.verify_request, &last_proof)?;

    println!(
        "mole_prove_bench: prove_ms_median={:.3} iters={ITERS} warmup={WARMUP}",
        median(&timings)
    );
    println!("mole_prove_bench: proof_bytes={}", last_proof.len());
    println!("mole_prove_bench: peak_rss_mib={peak_rss_mib}");
    println!(
        "mole_prove_bench: artifact_path={}",
        artifact_path.display()
    );
    println!(
        "mole_prove_bench: verifier_input_path={}",
        verifier_input_path.display()
    );
    Ok(())
}
