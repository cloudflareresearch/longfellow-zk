// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

mod support;

use std::{error::Error, fs, time::Instant};

use support::{
    artifact_path, median, peak_rss_mib, read_verifier_input, spec_for_artifact,
    verifier_input_path, TRANSCRIPT_SEED,
};
use mole_zk_runtime::VerifierContext;

const WARMUP: usize = 2;
const ITERS: usize = 20;

fn main() -> Result<(), Box<dyn Error>> {
    let artifact_path = artifact_path();
    let artifact = fs::read(&artifact_path)?;
    let spec = spec_for_artifact(&artifact);
    let verifier_input_path = verifier_input_path();
    let (request, proof) = read_verifier_input(&verifier_input_path)?;
    let verifier = VerifierContext::from_artifact(&artifact, &spec)?;
    let mut timings = Vec::with_capacity(ITERS);

    for iteration in 0..WARMUP + ITERS {
        let started = Instant::now();
        let result = verifier.verify(&request, TRANSCRIPT_SEED, &proof);
        let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
        result?;
        if iteration >= WARMUP {
            timings.push(elapsed_ms);
        }
    }

    println!(
        "mole_verify_bench: verify_ms_median={:.3} iters={ITERS} warmup={WARMUP}",
        median(&timings)
    );
    println!("mole_verify_bench: proof_bytes={}", proof.len());
    println!("mole_verify_bench: peak_rss_mib={}", peak_rss_mib());
    println!("mole_verify_bench: verified=true");
    println!(
        "mole_verify_bench: artifact_path={}",
        artifact_path.display()
    );
    Ok(())
}
