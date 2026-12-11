// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

//! Verifies a proof written by `prove` against the public context and
//! nullifier it also wrote, and an independently supplied Anchor set.

use longfellow_demo::args::{FlagSet, ParseOutcome};
use longfellow_demo::context;
use longfellow_demo::proof_context::ProofContext;
use longfellow_demo::{circuit, Error, TRANSCRIPT_SEED};
use mole_zk_runtime::{VerifierContext, VerifyRequest};
use std::path::PathBuf;
use std::process::ExitCode;

/// Generous sanity cap on a proof file's size (real proofs are a few
/// hundred KB), not a protocol limit.
const MAX_PROOF_FILE_BYTES: u64 = 16 * 1024 * 1024;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    ExitCode::from(run(&args) as u8)
}

fn run(args: &[String]) -> i32 {
    let mut fs = FlagSet::new("verify");
    fs.string(
        "proof",
        "proof.bin",
        "path to the proof bytes written by prove",
    );
    fs.string(
        "context",
        "public-context.json",
        "path to the nullifier, rate limit, and verification time written by prove",
    );
    fs.string(
        "redemption-context",
        "",
        "URL-form redemption context expected by the Moderator",
    );
    fs.string(
        "challenge",
        "",
        "Moderator challenge text expected by the verifier",
    );
    fs.string(
        "anchor-set",
        "anchor-set.pem",
        "path to the Moderator's accepted credential issuer public keys: one or more concatenated \
        public key PEM blocks",
    );
    fs.string(
        "circuit-artifact",
        "mole_circuit.bin",
        "path to load or build the circuit artifact (building it takes several seconds)",
    );
    match fs.parse(args) {
        ParseOutcome::HelpRequested => {
            fs.print_usage();
            return 0;
        }
        ParseOutcome::Error(e) => {
            eprintln!("verify: {e}\n");
            fs.print_usage();
            return 2;
        }
        ParseOutcome::Ok => {}
    }

    match run_verify(&fs) {
        Ok(true) => {
            println!("VERIFIED");
            0
        }
        Ok(false) => {
            println!("REJECTED");
            1
        }
        Err(e) => {
            eprintln!("verify: {e}");
            1
        }
    }
}

fn run_verify(fs: &FlagSet) -> longfellow_demo::Result<bool> {
    let proof = longfellow_demo::read_file_bounded(
        &PathBuf::from(fs.get_str("proof")),
        MAX_PROOF_FILE_BYTES,
    )?;
    let context_file = ProofContext::read(&PathBuf::from(fs.get_str("context")))?;

    let anchor_set = longfellow_demo::anchor_set::read(&PathBuf::from(fs.get_str("anchor-set")))?;
    let (anchor_set_x, anchor_set_y) = context::anchor_set_xy(&anchor_set);
    let (canonical_redemption_context, redemption_context_hash) =
        context::canonicalize_and_hash_redemption_context(&fs.get_str("redemption-context"))?;
    let challenge_digest = context::hash_challenge_text(&fs.get_str("challenge"));
    let nullifier = context_file.nullifier()?;

    println!("canonical_redemption_context: {canonical_redemption_context}");
    println!("n: {}", context_file.n);
    println!("verification_time: {}", context_file.verification_time);
    println!("nullifier: {}", context_file.nullifier_hex);

    let request = VerifyRequest {
        redemption_context_hash,
        challenge_digest,
        rate_limit: u32::from(context_file.n),
        verification_time: context_file.verification_time_bytes()?,
        nullifier,
        anchor_set_x,
        anchor_set_y,
    };

    eprintln!("loading circuit artifact (building it on first run takes a while)...");
    let artifact_bytes = circuit::load_or_build(&PathBuf::from(fs.get_str("circuit-artifact")))?;
    let verifier =
        VerifierContext::from_artifact(&artifact_bytes, &mole_zk_runtime::CURRENT_ZK_SPEC)
            .map_err(Error::Verify)?;

    // Every failure (e.g., invalid proof, malformed anchor_set, corrupt
    // bytes) is reported as a plain rejection.
    Ok(verifier.verify(&request, TRANSCRIPT_SEED, &proof).is_ok())
}
