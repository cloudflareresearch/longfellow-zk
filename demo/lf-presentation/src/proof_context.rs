// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

//! The local JSON context file `prove` writes and `verify` reads. It carries
//! the nullifier, rate limit, and verification time. The verifier receives
//! the redemption context and challenge separately. It is not part of the mdoc credential.

use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use std::path::Path;

/// Generous sanity cap on a context file's size, not a protocol limit.
const MAX_CONTEXT_FILE_BYTES: u64 = 4096;

#[derive(Serialize, Deserialize)]
pub struct ProofContext {
    pub n: u8,
    pub verification_time: String,
    pub nullifier_hex: String,
}

impl ProofContext {
    pub fn write(&self, path: &Path, force: bool) -> Result<()> {
        let mut data = serde_json::to_vec_pretty(self).map_err(|source| Error::Json {
            what: "encode public context".to_string(),
            source,
        })?;
        data.push(b'\n');
        crate::write_file_no_clobber(path, &data, force)
    }

    pub fn read(path: &Path) -> Result<Self> {
        let raw = crate::read_file_bounded(path, MAX_CONTEXT_FILE_BYTES)?;
        let file: Self = serde_json::from_slice(&raw).map_err(|source| Error::Json {
            what: format!("parse {} as JSON", path.display()),
            source,
        })?;
        Ok(file)
    }

    pub fn nullifier(&self) -> Result<[u8; 32]> {
        decode_hex32(&self.nullifier_hex, "nullifier_hex")
    }

    pub fn verification_time_bytes(&self) -> Result<[u8; 20]> {
        let bytes = self.verification_time.as_bytes();
        <[u8; 20]>::try_from(bytes).map_err(|_| {
            Error::Message(format!(
                "verification_time {:?} is not exactly 20 bytes",
                self.verification_time
            ))
        })
    }
}

fn decode_hex32(hex: &str, field: &str) -> Result<[u8; 32]> {
    let bytes = lf_credential::hex_decode(hex)
        .map_err(|e| Error::Message(format!("{field} is not valid hex: {e}")))?;
    <[u8; 32]>::try_from(bytes.as_slice())
        .map_err(|_| Error::Message(format!("{field} decodes to {} bytes, want 32", bytes.len())))
}
