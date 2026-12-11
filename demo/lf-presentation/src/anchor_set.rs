// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

//! Loads the Moderator's accepted credential issuer public keys for `prove` and
//! `verify`.
//! The file contains one or more PKIX `PUBLIC KEY` PEM blocks.
//! Keys are sorted by their coordinates before use.

use crate::{Error, Result};
use p256::ecdsa::VerifyingKey;
use std::path::Path;

/// Generous sanity cap on an Anchor-set file's size (up to
/// `K_MOLE_MAX_ISSUERS` PEM-encoded keys), not a protocol limit.
const MAX_ALLOWLIST_FILE_BYTES: u64 = 65_536;

/// Parses every PEM block in `path` into a P-256 public key, in file order.
/// Does not bound the list's size or canonicalize it -- callers must run the
/// result through [`canonicalize`] before use.
pub fn read(path: &Path) -> Result<Vec<VerifyingKey>> {
    let text = crate::read_to_string_bounded(path, MAX_ALLOWLIST_FILE_BYTES)?;
    let blocks = split_pem_blocks(&text);
    if blocks.is_empty() {
        return Err(Error::Message(format!(
            "{} contains no PEM blocks (want one or more PKIX \"PUBLIC KEY\" blocks)",
            path.display()
        )));
    }
    let mut keys = Vec::with_capacity(blocks.len());
    for block in &blocks {
        keys.push(lf_credential::keys::parse_public_key_pem(block)?);
    }
    Ok(keys)
}

/// Splits `text` into its individual PEM blocks (delimiter lines included).
/// Bytes outside any block (blank lines, comments) are ignored.
fn split_pem_blocks(text: &str) -> Vec<String> {
    let mut blocks = Vec::new();
    let mut current: Option<String> = None;
    for line in text.lines() {
        if line.starts_with("-----BEGIN ") {
            current = Some(String::new());
        }
        if let Some(block) = current.as_mut() {
            block.push_str(line);
            block.push('\n');
        }
        if line.starts_with("-----END ") {
            if let Some(block) = current.take() {
                blocks.push(block);
            }
        }
    }
    blocks
}

/// Sorts keys by ascending X then Y so `prove` and `verify` produce the same
/// ordered public inputs for an Anchor set.
pub fn canonicalize(mut keys: Vec<VerifyingKey>) -> Vec<VerifyingKey> {
    keys.sort_by_cached_key(crate::context::credential_issuer_pubkey_xy);
    keys
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_pem_blocks_finds_each_block_and_ignores_surrounding_text() {
        let text = "\
# a comment before the first key
-----BEGIN PUBLIC KEY-----
AAAA
-----END PUBLIC KEY-----

-----BEGIN PUBLIC KEY-----
BBBB
-----END PUBLIC KEY-----
";
        let blocks = split_pem_blocks(text);
        assert_eq!(blocks.len(), 2);
        assert!(blocks[0].contains("AAAA"));
        assert!(blocks[1].contains("BBBB"));
    }

    #[test]
    fn split_pem_blocks_on_text_without_a_pem_block_returns_none() {
        assert!(split_pem_blocks("just some text\nno keys here\n").is_empty());
    }

    fn fresh_verifying_key() -> VerifyingKey {
        let signing_key = lf_credential::keys::generate_issuer_key().expect("generate test key");
        VerifyingKey::from(&signing_key)
    }

    #[test]
    fn canonicalize_is_independent_of_input_order() {
        let a = fresh_verifying_key();
        let b = fresh_verifying_key();
        let c = fresh_verifying_key();

        let xy_seq = |keys: &[VerifyingKey]| -> Vec<([u8; 32], [u8; 32])> {
            keys.iter()
                .map(crate::context::credential_issuer_pubkey_xy)
                .collect()
        };

        let order1 = xy_seq(&canonicalize(vec![a, b, c]));
        let order2 = xy_seq(&canonicalize(vec![c, a, b]));
        let order3 = xy_seq(&canonicalize(vec![b, c, a]));

        assert_eq!(order1, order2);
        assert_eq!(order1, order3);
    }

    #[test]
    fn canonicalize_preserves_every_key_and_the_list_length() {
        let keys: Vec<VerifyingKey> = (0..5).map(|_| fresh_verifying_key()).collect();
        let mut original_xy: Vec<_> = keys
            .iter()
            .map(crate::context::credential_issuer_pubkey_xy)
            .collect();
        let canonical = canonicalize(keys);
        let mut canonical_xy: Vec<_> = canonical
            .iter()
            .map(crate::context::credential_issuer_pubkey_xy)
            .collect();

        original_xy.sort();
        canonical_xy.sort();
        assert_eq!(original_xy, canonical_xy);
    }
}
