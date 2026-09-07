// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

#![allow(dead_code)]

use std::{
    fs,
    io::{self, Cursor, Read},
    path::PathBuf,
};

use core_algebra::{AlgebraicField, Curve, Nat, SupportsNatConversions};
use runtime_algebra::{p256::P256Field, secp256r1::Secp256r1, Q256Field, RuntimeNat};
use sha2::{Digest, Sha256};
use mole_zk_circuits::predicate::concrete as predicate_concrete;
use mole_zk_runtime::{
    hash_artifact, parse_mdoc_credential, ProveRequest, VerifyRequest, ZkSpec, CURRENT_ZK_SPEC,
};

pub const ARTIFACT_ENV: &str = "MOLE_BENCH_ARTIFACT";
pub const ARTIFACT_DEFAULT: &str = "mole_bench_artifact.bin";
pub const VERIFIER_INPUT_ENV: &str = "MOLE_BENCH_VERIFIER_INPUT";
pub const VERIFIER_INPUT_DEFAULT: &str = "mole_bench_verifier_input.bin";
pub const TRANSCRIPT_SEED: &[u8] = b"mole_zk benchmark transcript";

const VERIFIER_INPUT_MAGIC: &[u8; 8] = b"UKCBEN01";
const NAMESPACE: &str = "com.example.private-credential.1";
const VALID_FROM: &str = "2020-01-01T00:00:00Z";
const VALID_UNTIL: &str = "2030-01-01T00:00:00Z";
const VERIFICATION_TIME: [u8; 20] = *b"2026-01-01T00:00:00Z";
const ISSUER_D: u64 = 0xabcdef123456;
const ISSUER_K: u64 = 0x13572468ace;

pub fn bench_path(env_name: &str, default: &str) -> PathBuf {
    std::env::var_os(env_name)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(default))
}

pub fn artifact_path() -> PathBuf {
    bench_path(ARTIFACT_ENV, ARTIFACT_DEFAULT)
}

pub fn verifier_input_path() -> PathBuf {
    bench_path(VERIFIER_INPUT_ENV, VERIFIER_INPUT_DEFAULT)
}

pub fn median(values: &[f64]) -> f64 {
    let mut sorted = values.to_vec();
    sorted.sort_by(f64::total_cmp);
    let middle = sorted.len() / 2;
    if sorted.len().is_multiple_of(2) {
        (sorted[middle - 1] + sorted[middle]) / 2.0
    } else {
        sorted[middle]
    }
}

#[cfg(unix)]
pub fn peak_rss_mib() -> libc::c_long {
    let mut usage = std::mem::MaybeUninit::<libc::rusage>::zeroed();
    // SAFETY: getrusage initializes the supplied rusage when it returns zero.
    let result = unsafe { libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()) };
    if result != 0 {
        return -1;
    }
    // SAFETY: the successful call above initialized usage.
    let max_rss = unsafe { usage.assume_init() }.ru_maxrss;
    #[cfg(target_vendor = "apple")]
    return max_rss / (1024 * 1024);
    #[cfg(not(target_vendor = "apple"))]
    return max_rss / 1024;
}

#[cfg(not(unix))]
pub fn peak_rss_mib() -> i64 {
    -1
}

pub fn spec_for_artifact(artifact: &[u8]) -> ZkSpec {
    ZkSpec {
        artifact_hash: hash_artifact(artifact),
        ..CURRENT_ZK_SPEC
    }
}

// Minimal definite-length CBOR encoders (RFC 8949 section 3.1) for the
// benchmark's test credential; not a full CBOR implementation.
fn cbor_arg(major: u8, value: u64) -> Vec<u8> {
    let mut bytes = if value < 24 {
        vec![value as u8]
    } else if value <= u64::from(u8::MAX) {
        vec![0x18, value as u8]
    } else if value <= u64::from(u16::MAX) {
        let mut bytes = vec![0x19];
        bytes.extend_from_slice(&(value as u16).to_be_bytes());
        bytes
    } else {
        let mut bytes = vec![0x1a];
        bytes.extend_from_slice(&(value as u32).to_be_bytes());
        bytes
    };
    bytes[0] |= major << 5;
    bytes
}

fn cbor_uint(value: u64) -> Vec<u8> {
    cbor_arg(0, value)
}

fn cbor_negative(value: i64) -> Vec<u8> {
    assert!(value < 0);
    cbor_arg(1, (-1 - value) as u64)
}

fn cbor_bytes(value: &[u8]) -> Vec<u8> {
    let mut bytes = cbor_arg(2, value.len() as u64);
    bytes.extend_from_slice(value);
    bytes
}

fn cbor_text(value: &str) -> Vec<u8> {
    let mut bytes = cbor_arg(3, value.len() as u64);
    bytes.extend_from_slice(value.as_bytes());
    bytes
}

fn cbor_array(items: &[Vec<u8>]) -> Vec<u8> {
    let mut bytes = cbor_arg(4, items.len() as u64);
    for item in items {
        bytes.extend_from_slice(item);
    }
    bytes
}

fn cbor_map(entries: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    let mut bytes = cbor_arg(5, entries.len() as u64);
    for (key, value) in entries {
        bytes.extend_from_slice(key);
        bytes.extend_from_slice(value);
    }
    bytes
}

fn cbor_tag(tag: u64, value: &[u8]) -> Vec<u8> {
    let mut bytes = cbor_arg(6, tag);
    bytes.extend_from_slice(value);
    bytes
}

fn cbor_tdate(value: &str) -> Vec<u8> {
    cbor_tag(0, &cbor_text(value))
}

fn nat_to_be32(value: &RuntimeNat<4>) -> [u8; 32] {
    let mut bytes = value.to_bytes_le();
    bytes.resize(32, 0);
    bytes.reverse();
    bytes.try_into().expect("P-256 values fit 32 bytes")
}

fn sign(
    private_key: u64,
    nonce: u64,
    digest: &[u8; 32],
) -> ([u8; 32], [u8; 32], ([u8; 32], [u8; 32])) {
    let p256 = P256Field::new();
    let q256 = Q256Field::new();
    let curve = Secp256r1::new(&p256);
    let private_key = RuntimeNat::<4>::from_u64(private_key);
    let nonce = RuntimeNat::<4>::from_u64(nonce);
    let e = RuntimeNat::<4>::from_bytes_be(digest);
    let generator = core_algebra::ec::projective(&curve, &p256, curve.g());

    let public_projective =
        core_algebra::ec::scalar_mul(&curve, &p256, 256, &private_key, &generator);
    let public_key = core_algebra::ec::affine(&p256, &public_projective);
    let nonce_projective = core_algebra::ec::scalar_mul(&curve, &p256, 256, &nonce, &generator);
    let nonce_point = core_algebra::ec::affine(&p256, &nonce_projective);
    let r = q256.reduce_nat(&p256.to_nat(&nonce_point.0));
    let s = q256.mulf(
        &q256.invert(&q256.reduce_nat(&nonce)),
        &q256.addf(
            &q256.reduce_nat(&e),
            &q256.mulf(&r, &q256.reduce_nat(&private_key)),
        ),
    );

    (
        nat_to_be32(&q256.to_nat(&r)),
        nat_to_be32(&q256.to_nat(&s)),
        (
            nat_to_be32(&p256.to_nat(&public_key.0)),
            nat_to_be32(&p256.to_nat(&public_key.1)),
        ),
    )
}

fn build_credential(commitment: &[u8; 32]) -> Vec<u8> {
    let item = cbor_tag(
        24,
        &cbor_bytes(&cbor_map(&[
            (cbor_text("digestID"), cbor_uint(0)),
            (cbor_text("random"), cbor_bytes(&[0xaa, 0xbb, 0xcc])),
            (cbor_text("elementIdentifier"), cbor_text("secret_com")),
            (cbor_text("elementValue"), cbor_bytes(commitment)),
        ])),
    );
    let item_digest: [u8; 32] = Sha256::digest(&item).into();
    let dpk_x: [u8; 32] = std::array::from_fn(|i| 0x40 + i as u8);
    let dpk_y: [u8; 32] = std::array::from_fn(|i| 0x60 + i as u8);

    let validity_info = cbor_map(&[
        (cbor_text("validFrom"), cbor_tdate(VALID_FROM)),
        (cbor_text("validUntil"), cbor_tdate(VALID_UNTIL)),
    ]);
    let value_digests = cbor_map(&[(
        cbor_text(NAMESPACE),
        cbor_map(&[(cbor_uint(0), cbor_bytes(&item_digest))]),
    )]);
    let device_key = cbor_map(&[
        (cbor_uint(1), cbor_uint(2)),
        (cbor_negative(-1), cbor_uint(1)),
        (cbor_negative(-2), cbor_bytes(&dpk_x)),
        (cbor_negative(-3), cbor_bytes(&dpk_y)),
    ]);
    let mso = cbor_map(&[
        (cbor_text("docType"), cbor_text("org.example.mole.cred")),
        (cbor_text("validityInfo"), validity_info),
        (cbor_text("valueDigests"), value_digests),
        (
            cbor_text("deviceKeyInfo"),
            cbor_map(&[(cbor_text("deviceKey"), device_key)]),
        ),
    ]);
    let mso_tagged = cbor_tag(24, &cbor_bytes(&mso));
    let issuer_auth = cbor_array(&[
        cbor_bytes(&[0xa1, 0x01, 0x26]),
        cbor_map(&[]),
        cbor_bytes(&mso_tagged),
        cbor_bytes(&[0; 64]),
    ]);
    let namespaces = cbor_map(&[(cbor_text(NAMESPACE), cbor_array(&[item]))]);
    let issuer_signed = cbor_map(&[
        (cbor_text("issuerAuth"), issuer_auth),
        (cbor_text("nameSpaces"), namespaces),
    ]);
    cbor_map(&[(cbor_uint(2), cbor_tag(24, &cbor_bytes(&issuer_signed)))])
}

pub struct Fixture {
    pub prove_request: ProveRequest,
    pub verify_request: VerifyRequest,
}

pub fn fixture() -> Fixture {
    let secret = std::array::from_fn(|i| 0x10 + i as u8);
    let opening_randomness = std::array::from_fn(|i| 0x20 + i as u8);
    let redemption_context_hash = std::array::from_fn(|i| 0x30 + i as u8);
    let commitment = predicate_concrete::commitment_formula(&secret, &opening_randomness);
    let credential = build_credential(&commitment);
    let parsed = parse_mdoc_credential(&credential).expect("benchmark credential must parse");
    let digest = predicate_concrete::mso_digest(&parsed.mso_bytes);
    let (sig_r, sig_s, issuer_pk) = sign(ISSUER_D, ISSUER_K, &digest);
    let nullifier = predicate_concrete::nullifier_formula(&secret, &redemption_context_hash, 0);

    let prove_request = ProveRequest {
        secret,
        opening_randomness,
        nf_idx: 0,
        redemption_context_hash,
        challenge_digest: [0xab; 32],
        rate_limit: 4,
        verification_time: VERIFICATION_TIME,
        mso_bytes: parsed.mso_bytes,
        doc_type_offset: parsed.doc_type_offset,
        valid_from_offset: parsed.valid_from_offset,
        valid_until_offset: parsed.valid_until_offset,
        digest_offset: parsed.digest_offset,
        secret_com_item_bytes: parsed.secret_com_item.bytes,
        secret_com_item_offsets: parsed.secret_com_item.field_offsets,
        anchor_set_x: vec![issuer_pk.0],
        anchor_set_y: vec![issuer_pk.1],
        issuer_pk_x: issuer_pk.0,
        issuer_pk_y: issuer_pk.1,
        sig_r,
        sig_s,
    };
    let verify_request = VerifyRequest {
        redemption_context_hash,
        challenge_digest: [0xab; 32],
        rate_limit: 4,
        verification_time: VERIFICATION_TIME,
        nullifier,
        anchor_set_x: vec![issuer_pk.0],
        anchor_set_y: vec![issuer_pk.1],
    };

    Fixture {
        prove_request,
        verify_request,
    }
}

pub fn write_verifier_input(
    path: &std::path::Path,
    request: &VerifyRequest,
    proof: &[u8],
) -> io::Result<()> {
    assert_eq!(
        request.anchor_set_x.len(),
        request.anchor_set_y.len()
    );
    let mut bytes = Vec::new();
    bytes.extend_from_slice(VERIFIER_INPUT_MAGIC);
    bytes.extend_from_slice(&request.redemption_context_hash);
    bytes.extend_from_slice(&request.challenge_digest);
    bytes.extend_from_slice(&request.rate_limit.to_le_bytes());
    bytes.extend_from_slice(&request.verification_time);
    bytes.extend_from_slice(&request.nullifier);
    let issuer_count = u32::try_from(request.anchor_set_x.len())
        .expect("Anchor set length must fit u32");
    bytes.extend_from_slice(&issuer_count.to_le_bytes());
    for (x, y) in request
        .anchor_set_x
        .iter()
        .zip(&request.anchor_set_y)
    {
        bytes.extend_from_slice(x);
        bytes.extend_from_slice(y);
    }
    bytes.extend_from_slice(&(proof.len() as u64).to_le_bytes());
    bytes.extend_from_slice(proof);
    fs::write(path, bytes)
}

fn read_array<const N: usize>(reader: &mut impl Read) -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    reader.read_exact(&mut bytes)?;
    Ok(bytes)
}

pub fn read_verifier_input(path: &std::path::Path) -> io::Result<(VerifyRequest, Vec<u8>)> {
    let bytes = fs::read(path)?;
    let mut reader = Cursor::new(bytes.as_slice());
    if read_array::<8>(&mut reader)? != *VERIFIER_INPUT_MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid verifier input header",
        ));
    }
    let redemption_context_hash = read_array(&mut reader)?;
    let challenge_digest = read_array(&mut reader)?;
    let rate_limit = u32::from_le_bytes(read_array(&mut reader)?);
    let verification_time = read_array(&mut reader)?;
    let nullifier = read_array(&mut reader)?;
    let issuer_count = u32::from_le_bytes(read_array(&mut reader)?) as usize;
    if !(1..=mole_zk_circuits::constants::K_MOLE_MAX_ISSUERS).contains(&issuer_count) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid issuer count",
        ));
    }
    let mut anchor_set_x = Vec::with_capacity(issuer_count);
    let mut anchor_set_y = Vec::with_capacity(issuer_count);
    for _ in 0..issuer_count {
        anchor_set_x.push(read_array(&mut reader)?);
        anchor_set_y.push(read_array(&mut reader)?);
    }
    let proof_len = usize::try_from(u64::from_le_bytes(read_array(&mut reader)?))
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "proof length overflow"))?;
    let remaining = bytes.len() - reader.position() as usize;
    if proof_len != remaining {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid proof length",
        ));
    }
    let mut proof = vec![0; proof_len];
    reader.read_exact(&mut proof)?;
    if reader.position() != bytes.len() as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "trailing verifier input bytes",
        ));
    }

    Ok((
        VerifyRequest {
            redemption_context_hash,
            challenge_digest,
            rate_limit,
            verification_time,
            nullifier,
            anchor_set_x,
            anchor_set_y,
        },
        proof,
    ))
}
