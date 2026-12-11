// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

//! Reads a Client's commitment opening from `client-opening.json`, as produced
//! by `mdoc-issuance-cli client-init`.

use crate::{Error, Result};
use serde::Deserialize;
use std::path::Path;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

#[derive(Deserialize)]
struct ClientOpeningFile {
    secret_hex: String,
    opening_randomness_hex: String,
}

/// Generous sanity cap on a commitment-opening file's size, not a protocol limit.
const MAX_CLIENT_OPENING_FILE_BYTES: u64 = 4096;

/// The Client secret and opening randomness.
///
/// ZeroizeOnDrop overwrites these in-memory arrays when ClientSecrets is dropped.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct ClientSecrets {
    pub secret: [u8; 32],
    pub opening_randomness: [u8; 32],
}

impl ClientSecrets {
    /// Reads and decodes `path`, then overwrites the intermediate hex strings
    /// before returning.
    pub fn read(path: &Path) -> Result<Self> {
        let raw = crate::read_file_bounded(path, MAX_CLIENT_OPENING_FILE_BYTES)?;
        let mut file: ClientOpeningFile =
            serde_json::from_slice(&raw).map_err(|source| Error::Json {
                what: format!("parse {} as JSON", path.display()),
                source,
            })?;

        let result = (|| -> Result<Self> {
            let secret = decode_hex32(&file.secret_hex, "secret_hex")?;
            let opening_randomness =
                decode_hex32(&file.opening_randomness_hex, "opening_randomness_hex")?;
            Ok(ClientSecrets {
                secret,
                opening_randomness,
            })
        })();

        file.secret_hex.zeroize();
        file.opening_randomness_hex.zeroize();
        result
    }
}

fn decode_hex32(hex: &str, field: &str) -> Result<[u8; 32]> {
    let bytes = Zeroizing::new(
        lf_credential::hex_decode(hex)
            .map_err(|e| Error::Message(format!("{field} is not valid hex: {e}")))?,
    );
    <[u8; 32]>::try_from(bytes.as_slice())
        .map_err(|_| Error::Message(format!("{field} decodes to {} bytes, want 32", bytes.len())))
}
