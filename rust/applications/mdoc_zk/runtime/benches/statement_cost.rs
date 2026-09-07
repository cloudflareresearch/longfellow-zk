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

//! Cost benchmark for the issuer signature, MSO hash/validity, and MAC binding.
//! Setup and serialization are excluded from protocol timings.
//!
//! ```sh
//! cargo bench --manifest-path rust/Cargo.toml -p mdoc-zk-runtime --bench statement_cost \
//!     --features "statement-bench"
//!
//! Add `phase-timing` only when collecting a phase breakdown. It adds bookkeeping to the timed
//! code and should not be used to report end-to-end verifier time.
//! ```
//! Set `STATEMENT_BENCH_JSON` to override the output path.

use std::{collections::BTreeMap, fmt::Write as _};

use core_algebra::SupportsNatConversions;
use mdoc_zk_circuits::{
    cbor::mdoc::ParsedMdoc,
    config::{K_NREQ, K_RATEINV},
    parse_test_data,
};
use mdoc_zk_runtime::{
    generate_mac_ap,
    statement_bench::{
        compile_statement_circuits, digest_bytes_le, prove_hash_standalone, prove_sig_standalone,
        push_witness_hash, push_witness_sig, run_statement_prover_timed,
        run_statement_verifier_timed, CompiledCircuitInfo, StatementCircuits, StatementProofSizes,
    },
};
use runtime_algebra::{
    gf2_128::Gf2_128Field,
    p256::{P256Element, P256Field},
    secp256r1::Secp256r1,
    Q256Field, RuntimeNat,
};
use runtime_random::DeterministicRng;

const TEST_VECTOR_NAME: &str = "mDL credential";
const DEFAULT_PROVER_WARMUP: usize = 1;
const DEFAULT_PROVER_ITERS: usize = 5;
const DEFAULT_VERIFIER_WARMUP: usize = 2;
const DEFAULT_VERIFIER_ITERS: usize = 10;
const DEFAULT_JSON_REL_PATH: &str = "rust/target/statement_cost.json";

fn env_usize(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn median(values: &[f64]) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    let mut sorted = values.to_vec();
    sorted.sort_by(|a, b| a.partial_cmp(b).expect("timings are never NaN"));
    let n = sorted.len();
    if n % 2 == 1 {
        sorted[n / 2]
    } else {
        0.5 * (sorted[n / 2 - 1] + sorted[n / 2])
    }
}

fn median_phases(phase_ms: &BTreeMap<String, Vec<f64>>) -> BTreeMap<String, f64> {
    phase_ms
        .iter()
        .map(|(name, values)| (name.clone(), median(values)))
        .collect()
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            _ => out.push(c),
        }
    }
    out
}

fn write_circuit_json(out: &mut String, info: &CompiledCircuitInfo, trailing_comma: bool) {
    writeln!(out, "    {{").unwrap();
    writeln!(out, "      \"name\": \"{}\",", json_escape(info.name)).unwrap();
    writeln!(out, "      \"id\": \"{}\",", info.id_hex).unwrap();
    writeln!(out, "      \"n_layers\": {},", info.n_layers).unwrap();
    writeln!(out, "      \"gkr_terms\": {},", info.gkr_terms).unwrap();
    writeln!(out, "      \"n_witnesses\": {},", info.n_witnesses).unwrap();
    writeln!(
        out,
        "      \"ligero_constraints\": {},",
        info.ligero_constraints
    )
    .unwrap();
    writeln!(out, "      \"geometry\": {{").unwrap();
    writeln!(out, "        \"rateinv\": {},", info.config.rateinv).unwrap();
    writeln!(out, "        \"nreq\": {},", info.config.nreq).unwrap();
    writeln!(out, "        \"block\": {},", info.block).unwrap();
    writeln!(out, "        \"dblock\": {},", info.dblock).unwrap();
    writeln!(out, "        \"block_enc\": {},", info.block_enc).unwrap();
    writeln!(out, "        \"nrow\": {},", info.nrow).unwrap();
    writeln!(out, "        \"mc_pathlen\": {}", info.mc_pathlen).unwrap();
    writeln!(out, "      }}").unwrap();
    writeln!(out, "    }}{}", if trailing_comma { "," } else { "" }).unwrap();
}

fn write_ms_map_json(out: &mut String, indent: &str, map: &BTreeMap<String, f64>) {
    writeln!(out, "{{").unwrap();
    let mut i = 0;
    for (name, ms) in map {
        i += 1;
        writeln!(
            out,
            "{indent}  \"{}\": {:.6}{}",
            json_escape(name),
            ms,
            if i < map.len() { "," } else { "" }
        )
        .unwrap();
    }
    write!(out, "{indent}}}").unwrap();
}

/// Times a standalone hash circuit.
#[allow(clippy::too_many_arguments)]
fn time_standalone_hash(
    info: &CompiledCircuitInfo,
    parsed: &ParsedMdoc<RuntimeNat<4>>,
    now: &str,
    transcript: &[u8],
    with_mac: bool,
    warmup: usize,
    iters: usize,
    seed_base: u64,
    collect_phases: bool,
) -> (f64, BTreeMap<String, Vec<f64>>) {
    let gf2 = Gf2_128Field::new();
    let digest = digest_bytes_le(&parsed.issuer_sig_digest);
    let mut ms = Vec::with_capacity(iters);
    let mut phase_ms: BTreeMap<String, Vec<f64>> = BTreeMap::new();

    for it in 0..(warmup + iters) {
        let mut rng = DeterministicRng::new(seed_base ^ it as u64);
        let mac_ap = with_mac.then(|| generate_mac_ap(&mut rng)[0]);
        let witness = push_witness_hash(&gf2, parsed, mac_ap);
        if collect_phases {
            util::phase_timing::reset();
        }
        let (_proof, _tag, elapsed) = prove_hash_standalone(
            &info.bytes,
            info.config,
            witness,
            now,
            &digest,
            mac_ap,
            transcript,
            &mut rng,
        )
        .expect("standalone hash prove failed");

        if it >= warmup {
            ms.push(elapsed.as_secs_f64() * 1000.0);
            if collect_phases {
                for record in util::phase_timing::records() {
                    phase_ms
                        .entry(format!("hash/{}", record.name))
                        .or_default()
                        .push(record.total.as_secs_f64() * 1000.0);
                }
            }
        }
    }
    (median(&ms), phase_ms)
}

/// Times a standalone signature circuit.
#[allow(clippy::too_many_arguments)]
fn time_standalone_sig(
    info: &CompiledCircuitInfo,
    issuer_pk: (P256Element, P256Element),
    parsed: &ParsedMdoc<RuntimeNat<4>>,
    transcript: &[u8],
    with_mac: bool,
    warmup: usize,
    iters: usize,
    seed_base: u64,
    collect_phases: bool,
) -> (f64, BTreeMap<String, Vec<f64>>) {
    let p256 = P256Field::new();
    let q256 = Q256Field::new();
    let secp256r1 = Secp256r1::new(&p256);
    let digest = digest_bytes_le(&parsed.issuer_sig_digest);
    let mut ms = Vec::with_capacity(iters);
    let mut phase_ms: BTreeMap<String, Vec<f64>> = BTreeMap::new();

    for it in 0..(warmup + iters) {
        let mut rng = DeterministicRng::new(seed_base ^ it as u64);
        let mac_ap = with_mac.then(|| generate_mac_ap(&mut rng)[0]);
        let witness = push_witness_sig(&p256, &q256, &secp256r1, &issuer_pk, parsed, mac_ap);
        if collect_phases {
            util::phase_timing::reset();
        }
        let (_proof, _tag, elapsed) = prove_sig_standalone(
            &info.bytes,
            info.config,
            witness,
            issuer_pk,
            &digest,
            mac_ap,
            transcript,
            &mut rng,
        )
        .expect("standalone signature prove failed");

        if it >= warmup {
            ms.push(elapsed.as_secs_f64() * 1000.0);
            if collect_phases {
                for record in util::phase_timing::records() {
                    phase_ms
                        .entry(format!("sig/{}", record.name))
                        .or_default()
                        .push(record.total.as_secs_f64() * 1000.0);
                }
            }
        }
    }
    (median(&ms), phase_ms)
}

struct ComponentMedians {
    signature_ms: f64,
    hash_expiry_ms: f64,
    mac_ms: f64,
    mac_signature_delta_ms: f64,
    mac_hash_delta_ms: f64,
    sig_with_mac_ms: f64,
    sig_without_mac_ms: f64,
    hash_with_mac_ms: f64,
    hash_without_mac_ms: f64,
}

struct ProverResults<'a> {
    protocol_ms: &'a [f64],
    serialize_ms: &'a [f64],
    components: ComponentMedians,
    linked_phase_ms: &'a BTreeMap<String, Vec<f64>>,
    standalone_no_mac_phase_ms: &'a BTreeMap<String, Vec<f64>>,
}

struct VerifierResults<'a> {
    prepare_ms: &'a [f64],
    protocol_ms: &'a [f64],
    linked_phase_ms: &'a BTreeMap<String, Vec<f64>>,
}

#[allow(clippy::too_many_arguments)]
fn write_json(
    circuits: &StatementCircuits,
    prover_warmup: usize,
    prover_iters: usize,
    verifier_warmup: usize,
    verifier_iters: usize,
    prover: &ProverResults,
    verifier: &VerifierResults,
    proof_bytes: usize,
    proof_sizes: &StatementProofSizes,
) -> String {
    let mut out = String::new();
    writeln!(out, "{{").unwrap();
    writeln!(
        out,
        "  \"statement\": \"issuer P-256 ECDSA signature over private MSO digest + \
SHA-256(MSO) + validFrom<=now<=validUntil, single cross-field MAC binding the shared digest\","
    )
    .unwrap();
    writeln!(out, "  \"params\": {{").unwrap();
    writeln!(out, "    \"rate_inv\": {K_RATEINV},").unwrap();
    writeln!(out, "    \"nreq\": {K_NREQ},").unwrap();
    writeln!(
        out,
        "    \"test_vector\": \"{}\"",
        json_escape(TEST_VECTOR_NAME)
    )
    .unwrap();
    writeln!(out, "  }},").unwrap();
    writeln!(out, "  \"iterations\": {{").unwrap();
    writeln!(out, "    \"prover_warmup\": {prover_warmup},").unwrap();
    writeln!(out, "    \"prover_iters\": {prover_iters},").unwrap();
    writeln!(out, "    \"verifier_warmup\": {verifier_warmup},").unwrap();
    writeln!(out, "    \"verifier_iters\": {verifier_iters}").unwrap();
    writeln!(out, "  }},").unwrap();
    writeln!(out, "  \"machine\": {{").unwrap();
    writeln!(out, "    \"os\": \"{}\",", std::env::consts::OS).unwrap();
    writeln!(out, "    \"arch\": \"{}\",", std::env::consts::ARCH).unwrap();
    writeln!(
        out,
        "    \"available_parallelism\": {}",
        std::thread::available_parallelism().map_or(0, |n| n.get())
    )
    .unwrap();
    writeln!(out, "  }},").unwrap();
    writeln!(out, "  \"build\": {{").unwrap();
    let profile = if cfg!(debug_assertions) {
        "debug"
    } else {
        "release"
    };
    writeln!(out, "    \"profile\": \"{profile}\"").unwrap();
    writeln!(out, "  }},").unwrap();
    writeln!(out, "  \"circuits\": [").unwrap();
    write_circuit_json(&mut out, &circuits.sig_with_mac, true);
    write_circuit_json(&mut out, &circuits.sig_without_mac, true);
    write_circuit_json(&mut out, &circuits.hash_with_mac, true);
    write_circuit_json(&mut out, &circuits.hash_without_mac, false);
    writeln!(out, "  ],").unwrap();
    assert_eq!(
        proof_sizes.total(),
        proof_bytes,
        "breakdown_bytes must sum to the serialized proof length"
    );
    writeln!(out, "  \"proof\": {{").unwrap();
    writeln!(out, "    \"bytes\": {proof_bytes},").unwrap();
    writeln!(out, "    \"breakdown_bytes\": {{").unwrap();
    writeln!(out, "      \"mac_tag\": {},", proof_sizes.mac_tag_bytes).unwrap();
    writeln!(
        out,
        "      \"hash_commitment_root\": {},",
        proof_sizes.hash_commitment_bytes
    )
    .unwrap();
    writeln!(
        out,
        "      \"hash_transcript\": {},",
        proof_sizes.hash_transcript_bytes
    )
    .unwrap();
    writeln!(
        out,
        "      \"hash_ligero_proof\": {},",
        proof_sizes.hash_ligero_bytes
    )
    .unwrap();
    writeln!(
        out,
        "      \"sig_commitment_root\": {},",
        proof_sizes.sig_commitment_bytes
    )
    .unwrap();
    writeln!(
        out,
        "      \"sig_transcript\": {},",
        proof_sizes.sig_transcript_bytes
    )
    .unwrap();
    writeln!(
        out,
        "      \"sig_ligero_proof\": {}",
        proof_sizes.sig_ligero_bytes
    )
    .unwrap();
    writeln!(out, "    }}").unwrap();
    writeln!(out, "  }},").unwrap();

    writeln!(out, "  \"prover\": {{").unwrap();
    writeln!(
        out,
        "    \"protocol_ms_median\": {:.6},",
        median(prover.protocol_ms)
    )
    .unwrap();
    writeln!(
        out,
        "    \"serialize_ms_median\": {:.6},",
        median(prover.serialize_ms)
    )
    .unwrap();
    let c = &prover.components;
    writeln!(out, "    \"components_ms_median\": {{").unwrap();
    writeln!(out, "      \"signature\": {:.6},", c.signature_ms).unwrap();
    writeln!(out, "      \"hash_expiry\": {:.6},", c.hash_expiry_ms).unwrap();
    writeln!(out, "      \"mac\": {:.6},", c.mac_ms).unwrap();
    writeln!(
        out,
        "      \"mac_signature_delta\": {:.6},",
        c.mac_signature_delta_ms
    )
    .unwrap();
    writeln!(out, "      \"mac_hash_delta\": {:.6}", c.mac_hash_delta_ms).unwrap();
    writeln!(out, "    }},").unwrap();
    writeln!(out, "    \"standalone_ms_median\": {{").unwrap();
    writeln!(out, "      \"sig_with_mac\": {:.6},", c.sig_with_mac_ms).unwrap();
    writeln!(
        out,
        "      \"sig_without_mac\": {:.6},",
        c.sig_without_mac_ms
    )
    .unwrap();
    writeln!(out, "      \"hash_with_mac\": {:.6},", c.hash_with_mac_ms).unwrap();
    writeln!(
        out,
        "      \"hash_without_mac\": {:.6}",
        c.hash_without_mac_ms
    )
    .unwrap();
    writeln!(out, "    }},").unwrap();
    writeln!(out, "    \"phases_ms\": {{").unwrap();
    write!(out, "      \"standalone_no_mac\": ").unwrap();
    write_ms_map_json(
        &mut out,
        "      ",
        &median_phases(prover.standalone_no_mac_phase_ms),
    );
    writeln!(out, ",").unwrap();
    write!(out, "      \"linked_pair\": ").unwrap();
    write_ms_map_json(&mut out, "      ", &median_phases(prover.linked_phase_ms));
    writeln!(out).unwrap();
    writeln!(out, "    }}").unwrap();
    writeln!(out, "  }},").unwrap();

    writeln!(out, "  \"verifier\": {{").unwrap();
    writeln!(
        out,
        "    \"prepare_ms_median\": {:.6},",
        median(verifier.prepare_ms)
    )
    .unwrap();
    writeln!(
        out,
        "    \"protocol_ms_median\": {:.6},",
        median(verifier.protocol_ms)
    )
    .unwrap();
    writeln!(out, "    \"phases_ms\": {{").unwrap();
    write!(out, "      \"linked_pair\": ").unwrap();
    write_ms_map_json(&mut out, "      ", &median_phases(verifier.linked_phase_ms));
    writeln!(out).unwrap();
    writeln!(out, "    }}").unwrap();
    writeln!(out, "  }}").unwrap();

    writeln!(out, "}}").unwrap();
    out
}

fn main() {
    let prover_warmup = env_usize("STATEMENT_BENCH_PROVER_WARMUP", DEFAULT_PROVER_WARMUP);
    let prover_iters = env_usize("STATEMENT_BENCH_PROVER_ITERS", DEFAULT_PROVER_ITERS);
    let verifier_warmup = env_usize("STATEMENT_BENCH_VERIFIER_WARMUP", DEFAULT_VERIFIER_WARMUP);
    let verifier_iters = env_usize("STATEMENT_BENCH_VERIFIER_ITERS", DEFAULT_VERIFIER_ITERS);
    assert!(
        prover_iters > 0,
        "STATEMENT_BENCH_PROVER_ITERS must be greater than zero, got 0"
    );
    assert!(
        verifier_iters > 0,
        "STATEMENT_BENCH_VERIFIER_ITERS must be greater than zero, got 0"
    );

    let (issuer_pk, parsed, now) =
        parse_test_data::<4, RuntimeNat<4>>(&mdoc_zk_testcases::vectors::PLUS_18_MDOC_2);
    let transcript = mdoc_zk_testcases::vectors::PLUS_18_MDOC_2.transcript;

    let p256_runtime = P256Field::new();
    let issuer_pk_runtime = (
        p256_runtime.reduce_nat(&issuer_pk.0),
        p256_runtime.reduce_nat(&issuer_pk.1),
    );

    eprintln!("[statement_cost] compiling all four circuit variants (untimed)...");
    let circuits = compile_statement_circuits();
    eprintln!(
        "[statement_cost] sig+mac: n_layers={} gkr_terms={} n_wit={} ligero_constraints={} block_enc={}",
        circuits.sig_with_mac.n_layers,
        circuits.sig_with_mac.gkr_terms,
        circuits.sig_with_mac.n_witnesses,
        circuits.sig_with_mac.ligero_constraints,
        circuits.sig_with_mac.block_enc,
    );
    eprintln!(
        "[statement_cost] hash+mac: n_layers={} gkr_terms={} n_wit={} ligero_constraints={} block_enc={}",
        circuits.hash_with_mac.n_layers,
        circuits.hash_with_mac.gkr_terms,
        circuits.hash_with_mac.n_witnesses,
        circuits.hash_with_mac.ligero_constraints,
        circuits.hash_with_mac.block_enc,
    );

    let mut protocol_ms = Vec::with_capacity(prover_iters);
    let mut serialize_ms = Vec::with_capacity(prover_iters);
    let mut linked_prove_phase_ms: BTreeMap<String, Vec<f64>> = BTreeMap::new();
    let mut last_proof = Vec::new();
    let mut last_proof_sizes = StatementProofSizes::default();

    eprintln!(
        "[statement_cost] proving linked pair: {} + {} iterations...",
        prover_warmup, prover_iters
    );
    for it in 0..(prover_warmup + prover_iters) {
        let mut rng = DeterministicRng::new(0x5354_4d54 ^ it as u64);
        util::phase_timing::reset();
        let (proof, timing) = run_statement_prover_timed(
            &circuits.hash_with_mac.bytes,
            circuits.hash_with_mac.config,
            &circuits.sig_with_mac.bytes,
            circuits.sig_with_mac.config,
            issuer_pk_runtime,
            &parsed,
            now,
            transcript,
            &mut rng,
        )
        .expect("statement prover failed");

        if it >= prover_warmup {
            protocol_ms.push(timing.protocol.as_secs_f64() * 1000.0);
            serialize_ms.push(timing.serialize.as_secs_f64() * 1000.0);
            for record in util::phase_timing::records() {
                linked_prove_phase_ms
                    .entry(record.name)
                    .or_default()
                    .push(record.total.as_secs_f64() * 1000.0);
            }
            last_proof = proof;
            last_proof_sizes = timing.sizes;
        }
    }

    eprintln!(
        "[statement_cost] verifying linked pair: {} + {} iterations...",
        verifier_warmup, verifier_iters
    );
    let mut verify_protocol_ms = Vec::with_capacity(verifier_iters);
    let mut verify_prepare_ms = Vec::with_capacity(verifier_iters);
    let mut verify_phase_ms: BTreeMap<String, Vec<f64>> = BTreeMap::new();
    for it in 0..(verifier_warmup + verifier_iters) {
        util::phase_timing::reset();
        let timing = run_statement_verifier_timed(
            &circuits.hash_with_mac.bytes,
            circuits.hash_with_mac.config,
            &circuits.sig_with_mac.bytes,
            circuits.sig_with_mac.config,
            issuer_pk_runtime,
            now,
            transcript,
            &last_proof,
        )
        .expect("statement verifier failed");

        if it >= verifier_warmup {
            verify_prepare_ms.push(timing.prepare.as_secs_f64() * 1000.0);
            verify_protocol_ms.push(timing.protocol.as_secs_f64() * 1000.0);
            for record in util::phase_timing::records() {
                verify_phase_ms
                    .entry(record.name)
                    .or_default()
                    .push(record.total.as_secs_f64() * 1000.0);
            }
        }
    }

    eprintln!("[statement_cost] timing standalone circuit variants...");
    let (sig_without_mac_ms, sig_phase_ms) = time_standalone_sig(
        &circuits.sig_without_mac,
        issuer_pk_runtime,
        &parsed,
        transcript,
        false,
        prover_warmup,
        prover_iters,
        0x5349_4730,
        true,
    );
    let (hash_without_mac_ms, hash_phase_ms) = time_standalone_hash(
        &circuits.hash_without_mac,
        &parsed,
        now,
        transcript,
        false,
        prover_warmup,
        prover_iters,
        0x4841_5348,
        true,
    );
    let (sig_with_mac_ms, _) = time_standalone_sig(
        &circuits.sig_with_mac,
        issuer_pk_runtime,
        &parsed,
        transcript,
        true,
        prover_warmup,
        prover_iters,
        0x5349_474d,
        false,
    );
    let (hash_with_mac_ms, _) = time_standalone_hash(
        &circuits.hash_with_mac,
        &parsed,
        now,
        transcript,
        true,
        prover_warmup,
        prover_iters,
        0x4841_4d43,
        false,
    );

    let mut standalone_no_mac_phase_ms = sig_phase_ms;
    for (name, mut values) in hash_phase_ms {
        standalone_no_mac_phase_ms
            .entry(name)
            .or_default()
            .append(&mut values);
    }

    let mac_signature_delta_ms = sig_with_mac_ms - sig_without_mac_ms;
    let mac_hash_delta_ms = hash_with_mac_ms - hash_without_mac_ms;
    let mac_ms = (mac_signature_delta_ms + mac_hash_delta_ms).max(0.0);
    let components = ComponentMedians {
        signature_ms: sig_without_mac_ms,
        hash_expiry_ms: hash_without_mac_ms,
        mac_ms,
        mac_signature_delta_ms,
        mac_hash_delta_ms,
        sig_with_mac_ms,
        sig_without_mac_ms,
        hash_with_mac_ms,
        hash_without_mac_ms,
    };

    let json = write_json(
        &circuits,
        prover_warmup,
        prover_iters,
        verifier_warmup,
        verifier_iters,
        &ProverResults {
            protocol_ms: &protocol_ms,
            serialize_ms: &serialize_ms,
            components,
            linked_phase_ms: &linked_prove_phase_ms,
            standalone_no_mac_phase_ms: &standalone_no_mac_phase_ms,
        },
        &VerifierResults {
            prepare_ms: &verify_prepare_ms,
            protocol_ms: &verify_protocol_ms,
            linked_phase_ms: &verify_phase_ms,
        },
        last_proof.len(),
        &last_proof_sizes,
    );

    let out_path = std::env::var_os("STATEMENT_BENCH_JSON")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| {
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .ancestors()
                .nth(4)
                .expect("runtime crate must be inside the repository")
                .join(DEFAULT_JSON_REL_PATH)
        });
    if let Some(parent) = out_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)
            .unwrap_or_else(|e| panic!("failed to create {}: {e}", parent.display()));
    }
    std::fs::write(&out_path, &json)
        .unwrap_or_else(|e| panic!("failed to write {}: {e}", out_path.display()));

    eprintln!(
        "[statement_cost] prove protocol median={:.1}ms verify protocol median={:.1}ms proof={}B -> {}",
        median(&protocol_ms),
        median(&verify_protocol_ms),
        last_proof.len(),
        out_path.display(),
    );
}
