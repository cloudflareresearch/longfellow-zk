// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

mod support;

use std::{error::Error, fs, time::Instant};

use core_algebra::SerializableField;
use core_proto::circuit::Circuit;
use support::artifact_path;
use mole_zk_runtime::{compile_and_package_artifact, validate_artifact};

fn print_circuit<F: SerializableField>(name: &str, circuit: &Circuit<F>, block_enc: usize) {
    let (n_witnesses, n_constraints) = runtime_proto::witness_and_constraint_count(circuit);
    let n_terms: usize = circuit
        .raw
        .layers
        .iter()
        .map(|layer| layer.num_terms())
        .sum();
    println!(
        "mole_generate_artifact_bench: circuit={name} n_wit={n_witnesses} \
         n_quad={n_constraints} n_layer={} n_terms={n_terms} block_enc={block_enc}",
        circuit.raw.layers.len()
    );
}

fn main() -> Result<(), Box<dyn Error>> {
    let started = Instant::now();
    let (artifact, spec) = compile_and_package_artifact();
    let generate_ms = started.elapsed().as_secs_f64() * 1000.0;
    let raw = zstd::decode_all(artifact.as_slice())?;
    let circuits = validate_artifact(&artifact, &spec)?;
    let path = artifact_path();
    fs::write(&path, &artifact)?;

    println!(
        "mole_generate_artifact_bench: artifact_path={}",
        path.display()
    );
    println!("mole_generate_artifact_bench: raw_bytes={}", raw.len());
    println!(
        "mole_generate_artifact_bench: compressed_bytes={}",
        artifact.len()
    );
    println!("mole_generate_artifact_bench: generate_ms={generate_ms:.3}");
    print_circuit("signature", &circuits.signature, spec.signature_block_enc);
    print_circuit("predicate", &circuits.predicate, spec.predicate_block_enc);
    Ok(())
}
