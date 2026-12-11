// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

//! Domain-separated SHA-256 hashing.

use sha2::{Digest, Sha256};

/// Prefixes fields with a short domain tag.
fn domain(tag: &str, fields: &[&[u8]]) -> Vec<u8> {
    debug_assert!(tag.is_ascii() && tag.len() < 256);
    let mut buf = Vec::with_capacity(1 + tag.len() + fields.iter().map(|f| f.len()).sum::<usize>());
    buf.push(tag.len() as u8);
    buf.extend_from_slice(tag.as_bytes());
    for f in fields {
        buf.extend_from_slice(f);
    }
    buf
}

fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// Commits to a Client secret and opening randomness.
pub fn commitment(secret: &[u8; 32], opening_randomness: &[u8; 32]) -> [u8; 32] {
    sha256(&domain("LF-COMMIT-v1", &[secret, opening_randomness]))
}

/// Hashes a normalized redemption context.
pub fn redemption_context_hash(canonical_redemption_context: &str) -> [u8; 32] {
    let redemption_context = canonical_redemption_context.as_bytes();
    let len_prefix = (redemption_context.len() as u16).to_be_bytes();
    sha256(&domain("LF-ORIGIN-v1", &[&len_prefix, redemption_context]))
}

/// Derives a per-redemption-context nullifier.
pub fn nullifier(secret: &[u8; 32], redemption_context_hash: &[u8; 32], i: u32) -> [u8; 32] {
    let i_be = i.to_be_bytes();
    sha256(&domain(
        "LF-NULLIFIER-v1",
        &[secret, redemption_context_hash, &i_be],
    ))
}
