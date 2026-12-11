// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

//! Command-line tests for `prove` and `verify`.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::OnceLock;

fn issuance_fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

/// Where `tests/integration.rs` writes its circuit artifact; copying it into
/// this suite's tempdir lets `prove` load it instead of building it again.
fn circuit_artifact_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target/test-mole-circuit.bin")
}

/// Falls inside the checked-in fixture credential's validity window (issued
/// with a 10-year `-valid-for`), so the suite doesn't depend on the host's clock.
const FIXTURE_VERIFICATION_TIME: &str = "2027-01-01T00:00:00Z";
const FIXTURE_REDEMPTION_CONTEXT: &str = "https://example.com";
const FIXTURE_REQUEST: &str = "cli-smoke-test";

fn run(dir: &Path, bin: &str, args: &[&str]) -> Output {
    Command::new(bin)
        .args(args)
        .current_dir(dir)
        .output()
        .unwrap_or_else(|e| panic!("failed to run {bin} {args:?}: {e}"))
}

fn run_prove(dir: &Path, extra_args: &[&str]) -> Output {
    let mut args = vec![
        "--credential",
        "credential.cbor",
        "--client-opening",
        "client-opening.json",
        "--credential-issuer-pubkey",
        "issuer-pubkey.pem",
        "--anchor-set",
        "anchor-set.pem",
        "--redemption-context",
        FIXTURE_REDEMPTION_CONTEXT,
        "--challenge",
        FIXTURE_REQUEST,
        "--n",
        "4",
        "--index",
        "0",
        "--verification-time",
        FIXTURE_VERIFICATION_TIME,
    ];
    args.extend_from_slice(extra_args);
    run(dir, env!("CARGO_BIN_EXE_prove"), &args)
}

fn run_verify(dir: &Path, extra_args: &[&str]) -> Output {
    let mut args = vec![
        "--anchor-set",
        "anchor-set.pem",
        "--redemption-context",
        FIXTURE_REDEMPTION_CONTEXT,
        "--challenge",
        FIXTURE_REQUEST,
    ];
    args.extend_from_slice(extra_args);
    run(dir, env!("CARGO_BIN_EXE_verify"), &args)
}

#[test]
fn verifier_rejects_a_different_redemption_context_or_challenge() {
    let fx = cli_fixture();

    let wrong_redemption_context =
        run_verify(&fx.dir, &["--redemption-context", "https://other.example"]);
    assert!(!wrong_redemption_context.status.success());

    let wrong_request = run_verify(&fx.dir, &["--challenge", "cli-smoke-test-other"]);
    assert!(!wrong_request.status.success());
}

fn assert_success(what: &str, out: &Output) {
    assert!(
        out.status.success(),
        "{what} failed (status {:?}):\nstdout: {}\nstderr: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Copies the checked-in `mdoc-issuance-cli` fixtures into `dir`, plus the
/// shared circuit artifact when available.
fn seed_fixtures(dir: &Path) {
    let src_dir = issuance_fixture_dir();
    for name in [
        "credential.cbor",
        "client-opening.json",
        "issuer-pubkey.pem",
    ] {
        let src = src_dir.join(name);
        std::fs::copy(&src, dir.join(name))
            .unwrap_or_else(|e| panic!("copy fixture {}: {e}", src.display()));
    }
    // issuer-pubkey.pem doubles as a trivial single-entry anchor_set here,
    // since mdoc-issuance-cli only ever issues with one issuer key.
    std::fs::copy(dir.join("issuer-pubkey.pem"), dir.join("anchor-set.pem"))
        .expect("seed a single-entry issuer anchor_set from the signer's own public key");
    let circuit_artifact = circuit_artifact_path();
    if circuit_artifact.is_file() {
        std::fs::copy(&circuit_artifact, dir.join("mole_circuit.bin"))
            .expect("copy the shared circuit artifact into the test tempdir");
    }
}

struct CliFixture {
    dir: TempDir,
    prove_stdout: String,
}

/// Runs the shared `prove` invocation used by every test except the
/// overwrite-refusal test.
fn cli_fixture() -> &'static CliFixture {
    static FIXTURE: OnceLock<CliFixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let dir = tempdir();
        seed_fixtures(&dir);
        let prove_out = run_prove(&dir, &[]);
        assert_success("initial prove", &prove_out);
        CliFixture {
            dir,
            prove_stdout: String::from_utf8_lossy(&prove_out.stdout).to_string(),
        }
    })
}

#[test]
fn prove_then_verify_against_real_issuance_output_succeeds() {
    let fx = cli_fixture();
    assert!(
        fx.prove_stdout.contains("nullifier:"),
        "prove stdout should report the nullifier: {}",
        fx.prove_stdout
    );

    let context_json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(fx.dir.join("public-context.json")).unwrap())
            .unwrap();
    let nullifier_hex = context_json["nullifier_hex"].as_str().unwrap();
    assert!(context_json.get("canonical_redemption_context").is_none());
    assert!(context_json.get("redemption_context_hash_hex").is_none());
    assert!(context_json.get("request_hash_hex").is_none());
    // The nullifier printed by prove must match the one in its context file.
    assert!(fx.prove_stdout.contains(nullifier_hex));

    let verify_out = run_verify(&fx.dir, &[]);
    assert_success("verify", &verify_out);
    let verify_stdout = String::from_utf8_lossy(&verify_out.stdout);
    assert!(
        verify_stdout.contains("VERIFIED"),
        "verify stdout should report VERIFIED: {verify_stdout}"
    );
}

#[test]
fn corrupted_proof_byte_is_rejected_by_the_verify_binary() {
    let fx = cli_fixture();

    // Use a separate directory so the shared proof remains unchanged.
    let dir = tempdir();
    for name in [
        "issuer-pubkey.pem",
        "public-context.json",
        "mole_circuit.bin",
    ] {
        std::fs::copy(fx.dir.join(name), dir.join(name)).unwrap();
    }
    let mut proof_bytes = std::fs::read(fx.dir.join("proof.bin")).unwrap();
    let mid = proof_bytes.len() / 2;
    proof_bytes[mid] ^= 0x01;
    std::fs::write(dir.join("proof.bin"), &proof_bytes).unwrap();

    let verify_out = run_verify(&dir, &[]);
    assert!(
        !verify_out.status.success(),
        "verify should exit non-zero on a corrupted proof, got status {:?}",
        verify_out.status.code()
    );
    let verify_stdout = String::from_utf8_lossy(&verify_out.stdout);
    assert!(
        !verify_stdout.contains("VERIFIED"),
        "a corrupted proof must never print VERIFIED: stdout={verify_stdout}, stderr={}",
        String::from_utf8_lossy(&verify_out.stderr)
    );
}

#[test]
fn prove_refuses_to_overwrite_existing_output_files_without_force() {
    let fx = cli_fixture();

    let proof_path = fx.dir.join("proof.bin");
    let context_path = fx.dir.join("public-context.json");
    let proof_before = std::fs::read(&proof_path).unwrap();
    let context_before = std::fs::read(&context_path).unwrap();

    // prove checks for existing output files only before writing them, so this
    // second invocation still creates a real proof.
    let second_out = run_prove(&fx.dir, &[]);
    assert!(
        !second_out.status.success(),
        "prove should refuse to overwrite existing outputs without --force, got status {:?} stdout={} stderr={}",
        second_out.status.code(),
        String::from_utf8_lossy(&second_out.stdout),
        String::from_utf8_lossy(&second_out.stderr)
    );
    let stderr = String::from_utf8_lossy(&second_out.stderr);
    assert!(
        stderr.contains("already exists"),
        "expected an 'already exists' refusal on stderr, got: {stderr}"
    );

    let proof_after = std::fs::read(&proof_path).unwrap();
    let context_after = std::fs::read(&context_path).unwrap();
    assert_eq!(
        proof_before, proof_after,
        "a refused prove run must not touch the existing proof.bin"
    );
    assert_eq!(
        context_before, context_after,
        "a refused prove run must not touch the existing public-context.json"
    );
}

/// Both files are read before any circuit work, so this is cheap. Confirms
/// the compiled binary's own file wiring fails cleanly, not just the library.
#[test]
fn prove_fails_cleanly_when_issuer_pubkey_file_is_missing() {
    let dir = tempdir();
    seed_fixtures(&dir);
    std::fs::remove_file(dir.join("issuer-pubkey.pem")).unwrap();

    let prove_out = run_prove(&dir, &[]);
    assert!(
        !prove_out.status.success(),
        "prove should fail when --credential-issuer-pubkey's file is missing"
    );
    assert!(
        !String::from_utf8_lossy(&prove_out.stderr).is_empty(),
        "expected a non-empty error message on stderr"
    );
}

#[test]
fn prove_fails_cleanly_when_anchor_set_file_is_missing() {
    let dir = tempdir();
    seed_fixtures(&dir);
    std::fs::remove_file(dir.join("anchor-set.pem")).unwrap();

    let prove_out = run_prove(&dir, &[]);
    assert!(
        !prove_out.status.success(),
        "prove should fail when --anchor-set's file is missing"
    );
    assert!(
        !String::from_utf8_lossy(&prove_out.stderr).is_empty(),
        "expected a non-empty error message on stderr"
    );
}

/// A verifier-policy anchor_set that omits the credential's actual signer
/// must be rejected by `prove` itself, not silently produce an unusable
/// proof.
#[test]
fn prove_fails_when_signer_key_is_omitted_from_the_anchor_set() {
    let fx = cli_fixture();

    // A separate directory so the shared fixture's own files are untouched.
    let dir = tempdir();
    for name in [
        "credential.cbor",
        "client-opening.json",
        "issuer-pubkey.pem",
        "mole_circuit.bin",
    ] {
        std::fs::copy(fx.dir.join(name), dir.join(name)).unwrap();
    }

    // An Anchor set naming only an unrelated key, never the real signer.
    let other_signing_key =
        lf_credential::keys::generate_issuer_key().expect("generate unrelated test key");
    let other_pem = lf_credential::keys::marshal_public_key_pem(&p256::ecdsa::VerifyingKey::from(
        &other_signing_key,
    ))
    .expect("marshal unrelated test key");
    std::fs::write(dir.join("anchor-set.pem"), other_pem).unwrap();

    let prove_out = run_prove(&dir, &[]);
    assert!(
        !prove_out.status.success(),
        "prove should fail when the Anchor set omits the actual signer"
    );
    let stderr = String::from_utf8_lossy(&prove_out.stderr);
    assert!(
        stderr.contains("not in the Anchor set"),
        "expected a signer-not-in-Anchor-set error on stderr, got: {stderr}"
    );
}

/// An oversized or Y-negation-colliding anchor_set still parses fine at
/// `anchor_set::read()` (it doesn't bound or validate points) and reaches
/// `Prover::prove` unchanged, so this and the next test confirm the
/// backend's own `validate_and_pad_anchor_set` catches both end to end.
#[test]
fn prove_fails_when_anchor_set_exceeds_the_maximum_size() {
    let fx = cli_fixture();

    let dir = tempdir();
    for name in [
        "credential.cbor",
        "client-opening.json",
        "issuer-pubkey.pem",
        "mole_circuit.bin",
    ] {
        std::fs::copy(fx.dir.join(name), dir.join(name)).unwrap();
    }

    // One more than the circuit's fixed anchor_set width, none of them the
    // real signer (the earlier signer-omission test isolates that case).
    let max_issuers = mole_zk_circuits::constants::K_MOLE_MAX_ISSUERS;
    let mut anchor_set_pem = String::new();
    for _ in 0..=max_issuers {
        let signing_key =
            lf_credential::keys::generate_issuer_key().expect("generate unrelated test key");
        let pem = lf_credential::keys::marshal_public_key_pem(&p256::ecdsa::VerifyingKey::from(
            &signing_key,
        ))
        .expect("marshal unrelated test key");
        anchor_set_pem.push_str(&pem);
        anchor_set_pem.push('\n');
    }
    std::fs::write(dir.join("anchor-set.pem"), anchor_set_pem).unwrap();

    let prove_out = run_prove(&dir, &[]);
    assert!(
        !prove_out.status.success(),
        "prove should fail when the anchor_set has more than {max_issuers} entries"
    );
    let stderr = String::from_utf8_lossy(&prove_out.stderr);
    assert!(
        stderr.contains("Anchor set invalid"),
        "expected an anchor-set-invalid error on stderr, got: {stderr}"
    );
}

#[test]
fn prove_fails_when_anchor_set_has_a_y_negation_collision() {
    let fx = cli_fixture();

    let dir = tempdir();
    for name in [
        "credential.cbor",
        "client-opening.json",
        "issuer-pubkey.pem",
        "mole_circuit.bin",
    ] {
        std::fs::copy(fx.dir.join(name), dir.join(name)).unwrap();
    }

    // An unrelated key plus its own Y-negation: same X, negated Y.
    let signing_key =
        lf_credential::keys::generate_issuer_key().expect("generate unrelated test key");
    let verifying_key = p256::ecdsa::VerifyingKey::from(&signing_key);
    let affine: p256::AffinePoint = *verifying_key.as_affine();
    let negated_key = p256::ecdsa::VerifyingKey::from_affine(-affine)
        .expect("negating a valid point stays on-curve");

    let mut anchor_set_pem =
        lf_credential::keys::marshal_public_key_pem(&verifying_key).expect("marshal test key");
    anchor_set_pem.push('\n');
    anchor_set_pem.push_str(
        &lf_credential::keys::marshal_public_key_pem(&negated_key)
            .expect("marshal negated test key"),
    );
    std::fs::write(dir.join("anchor-set.pem"), anchor_set_pem).unwrap();

    let prove_out = run_prove(&dir, &[]);
    assert!(
        !prove_out.status.success(),
        "prove should fail when the anchor_set has a Y-negation collision"
    );
    let stderr = String::from_utf8_lossy(&prove_out.stderr);
    assert!(
        stderr.contains("Anchor set invalid"),
        "expected an anchor-set-invalid error on stderr, got: {stderr}"
    );
}

/// `--n` parses as a `u8` (0..=255) before casting into `ProveRequest`, but
/// the circuit only supports 1..=31. A value like 50 clears the `u8` parse
/// unchanged, so this confirms `Prover::prove`'s own `validate_n` still
/// catches it.
#[test]
fn prove_fails_cleanly_when_n_exceeds_the_circuit_maximum() {
    let fx = cli_fixture();
    let dir = tempdir();
    for name in [
        "credential.cbor",
        "client-opening.json",
        "issuer-pubkey.pem",
        "anchor-set.pem",
        "mole_circuit.bin",
    ] {
        std::fs::copy(fx.dir.join(name), dir.join(name)).unwrap();
    }

    let prove_out = run_prove(&dir, &["--n", "50", "--index", "0"]);
    assert!(
        !prove_out.status.success(),
        "prove should fail when --n exceeds the circuit's maximum of 31"
    );
    let stderr = String::from_utf8_lossy(&prove_out.stderr);
    assert!(
        stderr.contains("out of range"),
        "expected an out-of-range N error on stderr, got: {stderr}"
    );
}

/// `run_prove`'s own `index_i >= n` guard (`src/bin/prove.rs`) always fires
/// before `Prover::prove`'s independent `validate_index` bound could; this
/// confirms the CLI still fails closed on an out-of-range `--index`. See
/// tests/integration.rs's `index_out_of_range_is_rejected_by_prove_before_producing_a_proof`
/// for direct coverage of the backend check itself.
#[test]
fn prove_fails_cleanly_when_index_is_not_below_n() {
    let fx = cli_fixture();
    let dir = tempdir();
    for name in [
        "credential.cbor",
        "client-opening.json",
        "issuer-pubkey.pem",
        "anchor-set.pem",
        "mole_circuit.bin",
    ] {
        std::fs::copy(fx.dir.join(name), dir.join(name)).unwrap();
    }

    let prove_out = run_prove(&dir, &["--n", "31", "--index", "40"]);
    assert!(
        !prove_out.status.success(),
        "prove should fail when --index is not below --n"
    );
    let stderr = String::from_utf8_lossy(&prove_out.stderr);
    assert!(
        stderr.contains("must be less than"),
        "expected an index-not-below-n error on stderr, got: {stderr}"
    );
}

#[test]
fn verify_fails_cleanly_when_anchor_set_file_is_missing() {
    let fx = cli_fixture();
    // A fresh dir with only the proof/context/circuit that a real prove run
    // already produced, deliberately without an anchor-set.pem, so
    // verify's default --anchor-set path resolves to a missing file.
    let dir = tempdir();
    for name in ["proof.bin", "public-context.json", "mole_circuit.bin"] {
        std::fs::copy(fx.dir.join(name), dir.join(name)).unwrap();
    }

    let verify_out = run_verify(&dir, &[]);
    assert!(
        !verify_out.status.success(),
        "verify should fail when --anchor-set's file is missing"
    );
    assert!(
        !String::from_utf8_lossy(&verify_out.stderr).is_empty(),
        "expected a non-empty error message on stderr"
    );
}

/// Confirms read-only inputs and a separate output directory work.
#[cfg(unix)]
#[test]
fn prove_and_verify_succeed_with_readonly_input_and_writable_output_dirs() {
    use std::os::unix::fs::PermissionsExt;

    let fx = cli_fixture();

    let input_dir = tempdir();
    let output_dir = tempdir();

    let src_dir = issuance_fixture_dir();
    let mut credential_path = PathBuf::new();
    let mut client_opening_path = PathBuf::new();
    let mut issuer_pubkey_path = PathBuf::new();
    for name in [
        "credential.cbor",
        "client-opening.json",
        "issuer-pubkey.pem",
    ] {
        let src = src_dir.join(name);
        let dst = input_dir.join(name);
        std::fs::copy(&src, &dst).unwrap_or_else(|e| panic!("copy fixture {}: {e}", src.display()));
        let mut perms = std::fs::metadata(&dst).unwrap().permissions();
        perms.set_mode(0o444);
        std::fs::set_permissions(&dst, perms).unwrap();
        match name {
            "credential.cbor" => credential_path = dst,
            "client-opening.json" => client_opening_path = dst,
            "issuer-pubkey.pem" => issuer_pubkey_path = dst,
            _ => unreachable!(),
        }
    }

    // A read-only, single-entry verifier-policy anchor_set naming the same
    // key as issuer_pubkey_path (which doubles here as the actual signer).
    let anchor_set_path = input_dir.join("anchor-set.pem");
    std::fs::copy(&issuer_pubkey_path, &anchor_set_path)
        .expect("seed a single-entry issuer anchor_set from the signer's own public key");
    let mut anchor_set_perms = std::fs::metadata(&anchor_set_path).unwrap().permissions();
    anchor_set_perms.set_mode(0o444);
    std::fs::set_permissions(&anchor_set_path, anchor_set_perms).unwrap();

    let circuit_artifact_path = output_dir.join("mole_circuit.bin");
    std::fs::copy(fx.dir.join("mole_circuit.bin"), &circuit_artifact_path)
        .expect("copy the shared fixture's circuit artifact into this test's output dir");

    // Restore write permission before TempDir removes its contents.
    let mut input_dir_perms = std::fs::metadata(&*input_dir).unwrap().permissions();
    input_dir_perms.set_mode(0o555);
    std::fs::set_permissions(&*input_dir, input_dir_perms).unwrap();
    let _restore_write = RestoreDirWritable(input_dir.to_path_buf());

    let proof_path = output_dir.join("proof.bin");
    let context_path = output_dir.join("public-context.json");

    let prove_out = Command::new(env!("CARGO_BIN_EXE_prove"))
        .args([
            "--credential",
            credential_path.to_str().unwrap(),
            "--client-opening",
            client_opening_path.to_str().unwrap(),
            "--credential-issuer-pubkey",
            issuer_pubkey_path.to_str().unwrap(),
            "--anchor-set",
            anchor_set_path.to_str().unwrap(),
            "--redemption-context",
            FIXTURE_REDEMPTION_CONTEXT,
            "--challenge",
            FIXTURE_REQUEST,
            "--n",
            "4",
            "--index",
            "0",
            "--verification-time",
            FIXTURE_VERIFICATION_TIME,
            "--circuit-artifact",
            circuit_artifact_path.to_str().unwrap(),
            "--out-proof",
            proof_path.to_str().unwrap(),
            "--out-context",
            context_path.to_str().unwrap(),
        ])
        .output()
        .expect("failed to run prove");
    assert_success("prove against a read-only input directory", &prove_out);

    let verify_out = Command::new(env!("CARGO_BIN_EXE_verify"))
        .args([
            "--proof",
            proof_path.to_str().unwrap(),
            "--context",
            context_path.to_str().unwrap(),
            "--anchor-set",
            anchor_set_path.to_str().unwrap(),
            "--redemption-context",
            FIXTURE_REDEMPTION_CONTEXT,
            "--challenge",
            FIXTURE_REQUEST,
            "--circuit-artifact",
            circuit_artifact_path.to_str().unwrap(),
        ])
        .output()
        .expect("failed to run verify");
    assert_success("verify against a read-only input directory", &verify_out);
    let verify_stdout = String::from_utf8_lossy(&verify_out.stdout);
    assert!(
        verify_stdout.contains("VERIFIED"),
        "expected VERIFIED, got stdout={verify_stdout} stderr={}",
        String::from_utf8_lossy(&verify_out.stderr)
    );
}

#[cfg(unix)]
struct RestoreDirWritable(PathBuf);

#[cfg(unix)]
impl Drop for RestoreDirWritable {
    fn drop(&mut self) {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = std::fs::metadata(&self.0) {
            let mut perms = meta.permissions();
            perms.set_mode(0o755);
            let _ = std::fs::set_permissions(&self.0, perms);
        }
    }
}

fn tempdir() -> TempDir {
    let path = std::env::temp_dir().join(format!(
        "longfellow-demo-cli-test-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&path).unwrap();
    TempDir(path)
}

static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

struct TempDir(PathBuf);

impl std::ops::Deref for TempDir {
    type Target = Path;
    fn deref(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
