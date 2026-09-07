// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

// Compiles, versions, and validates secret_com circuit artifacts. Structural IDs
// identify circuit contents; the artifact hash identifies the compressed archive.

use core_proto::circuit::Circuit;
use runtime_algebra::{gf2_128::Gf2_128Field, p256::P256Field};
use sha2::{Digest, Sha256};

use crate::error::ArtifactError;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ZkSpec {
    pub version: u32,
    /// SHA-256 of the zstd-compressed LFA2 archive `compile_and_package_artifact` produces.
    pub artifact_hash: [u8; 32],
    /// The predicate circuit's structural ID.
    pub predicate_circuit_id: [u8; 32],
    /// The signature circuit's structural ID.
    pub signature_circuit_id: [u8; 32],
    /// Ligero `block_enc` for the predicate circuit. Not part of the
    /// archive itself (Ligero geometry is a proving/verification-time
    /// parameter, not a circuit-structure fact), so it travels alongside
    /// the circuit IDs here instead.
    pub predicate_block_enc: usize,
    /// Ligero `block_enc` for the signature circuit.
    pub signature_block_enc: usize,
}

impl ZkSpec {
    /// The predicate circuit's Ligero configuration.
    #[must_use]
    pub fn predicate_ligero_config(&self) -> runtime_ligero::param::LigeroConfig {
        runtime_ligero::param::LigeroConfig {
            rateinv: mole_zk_compile::config::K_RATEINV,
            nreq: mole_zk_compile::config::K_NREQ,
            block_enc: self.predicate_block_enc,
        }
    }

    /// The signature circuit's Ligero configuration.
    #[must_use]
    pub fn signature_ligero_config(&self) -> runtime_ligero::param::LigeroConfig {
        runtime_ligero::param::LigeroConfig {
            rateinv: mole_zk_compile::config::K_RATEINV,
            nreq: mole_zk_compile::config::K_NREQ,
            block_enc: self.signature_block_enc,
        }
    }
}

pub use mole_zk_compile::CURRENT_VERSION;

/// Pinned specification for the current secret_com artifact.
pub static CURRENT_ZK_SPEC: ZkSpec = ZkSpec {
    version: CURRENT_VERSION,
    artifact_hash: [
        0xe7, 0x5e, 0x50, 0xd8, 0xc7, 0x51, 0xfc, 0x28, 0x94, 0xa3, 0x1c, 0xd7, 0x17, 0xdd, 0x40,
        0xaa, 0x74, 0x4b, 0x45, 0x5a, 0x12, 0xe1, 0x70, 0x33, 0x93, 0x45, 0x57, 0x4c, 0x84, 0x5a,
        0xd9, 0x97,
    ],
    predicate_circuit_id: [
        0xa5, 0x6e, 0x39, 0x33, 0x3a, 0xf9, 0xc5, 0x3a, 0x7f, 0x19, 0x5b, 0xa0, 0xb0, 0xea, 0x42,
        0xfd, 0xed, 0x87, 0x15, 0x2d, 0xef, 0x82, 0xef, 0x9d, 0xdd, 0xbb, 0x21, 0x5c, 0x9d, 0x58,
        0xdd, 0x7d,
    ],
    signature_circuit_id: [
        0xe2, 0xcc, 0x08, 0xe0, 0xa0, 0x4f, 0xe4, 0x0d, 0x8c, 0xe0, 0xa7, 0x78, 0x9d, 0xd1, 0xf5,
        0xf4, 0x03, 0xf1, 0x91, 0x7a, 0x20, 0x83, 0x05, 0x40, 0xf6, 0x8d, 0xcc, 0x1f, 0xc4, 0x33,
        0xec, 0x1f,
    ],
    predicate_block_enc: 6902,
    signature_block_enc: 3635,
};

#[must_use]
pub fn hash_artifact(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// Compiles, packages, and compresses both circuits into the distributed artifact.
#[must_use]
pub fn compile_and_package_artifact() -> (Vec<u8>, ZkSpec) {
    let circuits = mole_zk_compile::compile_circuits();
    let predicate_circuit_id = circuits.predicate.id;
    let signature_circuit_id = circuits.signature.id;
    let predicate_block_enc = circuits.predicate_config.block_enc;
    let signature_block_enc = circuits.signature_config.block_enc;

    let uncompressed = mole_zk_compile::package_archive(&circuits);
    let compressed = zstd::encode_all(&uncompressed[..], mole_zk_compile::config::K_ZSTD_LEVEL)
        .expect("zstd encoding of an in-memory buffer cannot fail");
    let artifact_hash = hash_artifact(&compressed);

    (
        compressed,
        ZkSpec {
            version: CURRENT_VERSION,
            artifact_hash,
            predicate_circuit_id,
            signature_circuit_id,
            predicate_block_enc,
            signature_block_enc,
        },
    )
}

/// Circuits parsed from a validated artifact.
#[derive(Debug)]
pub struct ValidatedCircuits {
    pub predicate: Circuit<Gf2_128Field>,
    pub signature: Circuit<P256Field>,
}

/// Validates the artifact hash, version, entries, and structural IDs before
/// returning both circuits.
pub fn validate_artifact(bytes: &[u8], spec: &ZkSpec) -> Result<ValidatedCircuits, ArtifactError> {
    let actual_hash = hash_artifact(bytes);
    if actual_hash != spec.artifact_hash {
        return Err(ArtifactError::HashMismatch {
            expected: spec.artifact_hash,
            actual: actual_hash,
        });
    }

    let decompressed =
        zstd::decode_all(bytes).map_err(|e| ArtifactError::Decompression(e.to_string()))?;
    let archive = core_proto::archive::CircuitArchive::from_bytes(&decompressed)
        .map_err(ArtifactError::Corrupt)?;

    if archive.circuit_version != spec.version {
        return Err(ArtifactError::WrongFamily(format!(
            "archive circuit_version {} does not match expected version {}",
            archive.circuit_version, spec.version
        )));
    }

    let predicate_entry = archive
        .get(mole_zk_compile::PREDICATE_ENTRY_NAME)
        .ok_or_else(|| ArtifactError::WrongFamily("missing 'predicate' entry".to_string()))?;
    let signature_entry = archive
        .get(mole_zk_compile::SIGNATURE_ENTRY_NAME)
        .ok_or_else(|| ArtifactError::WrongFamily("missing 'signature' entry".to_string()))?;

    let gf2 = Gf2_128Field::new();
    let reader_predicate =
        core_proto::reader::CircuitReader::new(&gf2, core_proto::FieldID::Gf2_128);
    // `enforce_circuit_id = true`: re-derives the structural ID from the
    // decoded layers/wires/constants and rejects if it does not match the
    // ID embedded in the entry, catching internal corruption independent
    // of the `spec` comparison below.
    let (predicate, _) = reader_predicate
        .from_bytes(&predicate_entry.payload, true)
        .map_err(ArtifactError::Corrupt)?;

    let p256 = P256Field::new();
    let reader_signature = core_proto::reader::CircuitReader::new(&p256, core_proto::FieldID::P256);
    let (signature, _) = reader_signature
        .from_bytes(&signature_entry.payload, true)
        .map_err(ArtifactError::Corrupt)?;

    if predicate.id != spec.predicate_circuit_id {
        return Err(ArtifactError::StructuralIdMismatch { entry: "predicate" });
    }
    if signature.id != spec.signature_circuit_id {
        return Err(ArtifactError::StructuralIdMismatch { entry: "signature" });
    }

    Ok(ValidatedCircuits { predicate, signature })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Prints the values `CURRENT_ZK_SPEC` should pin. Run with
    /// `cargo test -p mole-zk-runtime print_current_zk_spec -- --nocapture`
    /// after any change to either circuit's shape or packaging, then update
    /// `CURRENT_ZK_SPEC` above.
    #[test]
    fn print_current_zk_spec() {
        let (_, spec) = compile_and_package_artifact();
        println!("artifact_hash: {:02x?}", spec.artifact_hash);
        println!("predicate_circuit_id: {:02x?}", spec.predicate_circuit_id);
        println!("signature_circuit_id: {:02x?}", spec.signature_circuit_id);
        println!("predicate_block_enc: {}", spec.predicate_block_enc);
        println!("signature_block_enc: {}", spec.signature_block_enc);
    }

    #[test]
    fn zk_spec_matches_freshly_compiled_artifact() {
        let (_, spec) = compile_and_package_artifact();
        assert_eq!(spec.version, CURRENT_ZK_SPEC.version);
        assert_eq!(spec.artifact_hash, CURRENT_ZK_SPEC.artifact_hash);
        assert_eq!(
            spec.predicate_circuit_id,
            CURRENT_ZK_SPEC.predicate_circuit_id
        );
        assert_eq!(
            spec.signature_circuit_id,
            CURRENT_ZK_SPEC.signature_circuit_id
        );
        assert_eq!(spec.predicate_block_enc, CURRENT_ZK_SPEC.predicate_block_enc);
        assert_eq!(spec.signature_block_enc, CURRENT_ZK_SPEC.signature_block_enc);
    }

    #[test]
    fn validate_artifact_accepts_freshly_compiled_artifact() {
        let (bytes, spec) = compile_and_package_artifact();
        validate_artifact(&bytes, &spec).expect("freshly compiled artifact must validate");
    }

    #[test]
    fn validate_artifact_rejects_hash_mismatch() {
        let (bytes, spec) = compile_and_package_artifact();
        let mut wrong_spec = spec;
        wrong_spec.artifact_hash[0] ^= 0xff;
        let err = validate_artifact(&bytes, &wrong_spec).expect_err("wrong pinned hash must fail");
        assert!(matches!(err, ArtifactError::HashMismatch { .. }), "{err:?}");
    }

    #[test]
    fn validate_artifact_rejects_truncated_artifact() {
        let (bytes, spec) = compile_and_package_artifact();
        let truncated = &bytes[..bytes.len() / 2];
        // A truncated artifact also fails the hash check first (its hash
        // is not the pinned one), which is the correct, cheaper rejection.
        let err = validate_artifact(truncated, &spec).expect_err("truncated artifact must fail");
        assert!(matches!(err, ArtifactError::HashMismatch { .. }), "{err:?}");
    }

    #[test]
    fn validate_artifact_rejects_corrupt_artifact_with_matching_hash() {
        let (mut bytes, _) = compile_and_package_artifact();
        // Flip a byte in the middle of the compressed payload and adjust
        // `spec` to match the corrupted bytes' new hash, isolating
        // "artifact hash checks out, but the bytes underneath are garbage"
        // from the (already covered) hash-mismatch case.
        let mid = bytes.len() / 2;
        bytes[mid] ^= 0xff;
        let corrupt_spec = ZkSpec {
            version: CURRENT_ZK_SPEC.version,
            artifact_hash: hash_artifact(&bytes),
            predicate_circuit_id: CURRENT_ZK_SPEC.predicate_circuit_id,
            signature_circuit_id: CURRENT_ZK_SPEC.signature_circuit_id,
            predicate_block_enc: CURRENT_ZK_SPEC.predicate_block_enc,
            signature_block_enc: CURRENT_ZK_SPEC.signature_block_enc,
        };
        let err = validate_artifact(&bytes, &corrupt_spec)
            .expect_err("corrupted zstd/archive bytes must fail even with a matching hash");
        assert!(
            matches!(
                err,
                ArtifactError::Decompression(_)
                    | ArtifactError::Corrupt(_)
                    | ArtifactError::StructuralIdMismatch { .. }
            ),
            "{err:?}"
        );
    }

    #[test]
    fn validate_artifact_rejects_wrong_version() {
        let circuits = mole_zk_compile::compile_circuits();
        let mut builder = core_proto::archive::CircuitArchiveBuilder::new();
        builder.set_circuit_version(CURRENT_VERSION + 1);
        let gf2_compile = compile_algebra::gf2_128::Gf2_128Field::new();
        let p256_compile = compile_algebra::p256::P256Field::new();
        let writer_predicate =
            core_proto::writer::CircuitWriter::new(&gf2_compile, core_proto::FieldID::Gf2_128);
        let writer_signature =
            core_proto::writer::CircuitWriter::new(&p256_compile, core_proto::FieldID::P256);
        builder.add_entry(
            mole_zk_compile::PREDICATE_ENTRY_NAME,
            circuits.predicate.id,
            writer_predicate.to_bytes_lfc2(&circuits.predicate),
        );
        builder.add_entry(
            mole_zk_compile::SIGNATURE_ENTRY_NAME,
            circuits.signature.id,
            writer_signature.to_bytes_lfc2(&circuits.signature),
        );
        let uncompressed = builder.build().to_bytes();
        let compressed =
            zstd::encode_all(&uncompressed[..], mole_zk_compile::config::K_ZSTD_LEVEL).unwrap();
        let spec = ZkSpec {
            version: CURRENT_VERSION,
            artifact_hash: hash_artifact(&compressed),
            predicate_circuit_id: circuits.predicate.id,
            signature_circuit_id: circuits.signature.id,
            predicate_block_enc: circuits.predicate_config.block_enc,
            signature_block_enc: circuits.signature_config.block_enc,
        };
        let err = validate_artifact(&compressed, &spec).expect_err("version mismatch must fail");
        assert!(matches!(err, ArtifactError::WrongFamily(_)), "{err:?}");
    }

}
