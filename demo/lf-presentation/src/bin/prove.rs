// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

//! Generates one redemption proof from an mdoc credential and Client commitment
//! opening, writing the proof bytes and the
//! public context/nullifier `verify` needs to local files.

use longfellow_demo::args::{FlagSet, ParseOutcome};
use longfellow_demo::proof_context::ProofContext;
use longfellow_demo::{circuit, client, context, Error, TRANSCRIPT_SEED};
use mole_zk_runtime::{ProveRequest, Prover};
use std::path::PathBuf;
use std::process::ExitCode;

/// Mirrors the native parser's own `kMaxCredentialBytes`, so an oversized
/// file fails fast instead of paying for a read that could only fail anyway.
const MAX_CREDENTIAL_FILE_BYTES: u64 = 8192;
/// Generous sanity cap on a PEM-encoded public key file, not a protocol limit.
const MAX_ISSUER_PUBKEY_FILE_BYTES: u64 = 4096;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    ExitCode::from(run(&args) as u8)
}

fn run(args: &[String]) -> i32 {
    let mut fs = FlagSet::new("prove");
    fs.string(
        "credential",
        "credential.cbor",
        "path to the issued credential CBOR",
    );
    fs.string(
        "client-opening",
        "client-opening.json",
        "path to the Client's private commitment opening (from client-init)",
    );
    fs.string(
        "credential-issuer-pubkey",
        "credential-issuer-pubkey.pem",
        "path to the credential issuer public key PEM (kept hidden; the proof only reveals its \
        membership in the Anchor set)",
    );
    fs.string(
        "anchor-set",
        "anchor-set.pem",
        "path to the Moderator's accepted credential issuer public keys: one or more concatenated \
        public key PEM blocks",
    );
    fs.string(
        "redemption-context",
        "",
        "URL-form redemption context, e.g. https://example.com",
    );
    fs.string(
        "challenge",
        "",
        "Moderator challenge text (normally including a nonce) to bind the proof",
    );
    fs.string(
        "n",
        "1",
        "rate limit: maximum presentations for one Client and redemption context (1..=31)",
    );
    fs.string("index", "0", "private presentation index (0 through n - 1)");
    fs.string(
        "verification-time",
        "",
        "RFC3339 UTC time to prove validity as of, e.g. 2026-01-01T00:00:00Z (default: now)",
    );
    fs.string(
        "circuit-artifact",
        "mole_circuit.bin",
        "path to load or build the circuit artifact (building it takes several seconds)",
    );
    fs.string("out-proof", "proof.bin", "output path for the proof bytes");
    fs.string(
        "out-context",
        "public-context.json",
        "output path for the public context verify needs",
    );
    fs.boolean(
        "force",
        false,
        "overwrite existing --out-proof/--out-context files",
    );
    match fs.parse(args) {
        ParseOutcome::HelpRequested => {
            fs.print_usage();
            return 0;
        }
        ParseOutcome::Error(e) => {
            eprintln!("prove: {e}\n");
            fs.print_usage();
            return 2;
        }
        ParseOutcome::Ok => {}
    }

    match run_prove(&fs) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("prove: {e}");
            1
        }
    }
}

fn run_prove(fs: &FlagSet) -> longfellow_demo::Result<()> {
    let credential_path = PathBuf::from(fs.get_str("credential"));
    let credential_bytes =
        longfellow_demo::read_file_bounded(&credential_path, MAX_CREDENTIAL_FILE_BYTES)?;

    // Locates the MSO/item offsets and extracts the issuer's raw ES256
    // signature in one native parse; see mole_zk_runtime::parser.
    let mdoc_credential = mole_zk_runtime::parse_mdoc_credential(&credential_bytes)?;
    let signature = &mdoc_credential.issuer_auth.signature;
    if signature.len() != 64 {
        return Err(Error::Message(format!(
            "issuerAuth signature is {} bytes, want 64 (raw r||s)",
            signature.len()
        )));
    }
    let mut sig_r = [0u8; 32];
    let mut sig_s = [0u8; 32];
    sig_r.copy_from_slice(&signature[..32]);
    sig_s.copy_from_slice(&signature[32..]);

    let client_secrets = client::ClientSecrets::read(&PathBuf::from(fs.get_str("client-opening")))?;

    let issuer_pubkey_pem = longfellow_demo::read_to_string_bounded(
        &PathBuf::from(fs.get_str("credential-issuer-pubkey")),
        MAX_ISSUER_PUBKEY_FILE_BYTES,
    )?;
    let issuer_key = lf_credential::keys::parse_public_key_pem(&issuer_pubkey_pem)?;
    let (signer_pk_x, signer_pk_y) = context::credential_issuer_pubkey_xy(&issuer_key);

    let anchor_set = longfellow_demo::anchor_set::read(&PathBuf::from(fs.get_str("anchor-set")))?;
    let (anchor_set_x, anchor_set_y) = context::anchor_set_xy(&anchor_set);

    let (_, redemption_context_hash) =
        context::canonicalize_and_hash_redemption_context(&fs.get_str("redemption-context"))?;
    let challenge_digest = context::hash_challenge_text(&fs.get_str("challenge"));

    let n: u8 = fs
        .get_str("n")
        .parse()
        .map_err(|_| Error::Message(format!("--n {:?} is not a valid u8", fs.get_str("n"))))?;
    let index_i: u8 = fs.get_str("index").parse().map_err(|_| {
        Error::Message(format!(
            "--index {:?} is not a valid u8",
            fs.get_str("index")
        ))
    })?;
    if index_i >= n {
        return Err(Error::Message(format!(
            "--index {index_i} must be less than --n {n}"
        )));
    }

    let verification_time_flag = fs.get_str("verification-time");
    let verification_time_secs = if verification_time_flag.is_empty() {
        lf_credential::time::now()
    } else {
        lf_credential::time::parse_rfc3339_utc(&verification_time_flag)?
    };
    let verification_time_str = lf_credential::time::format_rfc3339_utc(verification_time_secs);
    let verification_time = context::verification_time_bytes(verification_time_secs);

    // Never Debug-format, log, or print this value: it carries the Client's
    // commitment opening and the signer's key/signature in plaintext.
    let request = ProveRequest {
        secret: client_secrets.secret,
        opening_randomness: client_secrets.opening_randomness,
        nf_idx: u32::from(index_i),
        redemption_context_hash,
        challenge_digest,
        rate_limit: u32::from(n),
        verification_time,
        mso_bytes: mdoc_credential.mso_bytes,
        valid_from_offset: mdoc_credential.valid_from_offset,
        valid_until_offset: mdoc_credential.valid_until_offset,
        doc_type_offset: mdoc_credential.doc_type_offset,
        digest_offset: mdoc_credential.digest_offset,
        secret_com_item_bytes: mdoc_credential.secret_com_item.bytes,
        secret_com_item_offsets: mdoc_credential.secret_com_item.field_offsets,
        anchor_set_x,
        anchor_set_y,
        issuer_pk_x: signer_pk_x,
        issuer_pk_y: signer_pk_y,
        sig_r,
        sig_s,
    };

    eprintln!("loading circuit artifact (building it on first run takes a while)...");
    let artifact_bytes = circuit::load_or_build(&PathBuf::from(fs.get_str("circuit-artifact")))?;
    let mut prover = Prover::from_artifact(&artifact_bytes, &mole_zk_runtime::CURRENT_ZK_SPEC)?;

    eprintln!(
        "proving (this runs the real Longfellow prover; expect this to take a few seconds)..."
    );
    let (proof, nullifier) = prover.prove(&request, TRANSCRIPT_SEED)?;

    let out_proof_path = PathBuf::from(fs.get_str("out-proof"));
    longfellow_demo::write_file_no_clobber(&out_proof_path, &proof, fs.get_bool("force"))?;

    let context_file = ProofContext {
        n,
        verification_time: verification_time_str,
        nullifier_hex: lf_credential::hex_encode(&nullifier),
    };
    context_file.write(
        &PathBuf::from(fs.get_str("out-context")),
        fs.get_bool("force"),
    )?;

    println!("proof written to {}", out_proof_path.display());
    println!("public context written to {}", fs.get_str("out-context"));
    println!("nullifier: {}", context_file.nullifier_hex);
    Ok(())
}
