// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

// Domain-separation and layout constants for the secret_com predicate circuit.

// The claim identifier accepted by the attribute check.
pub const K_SECRET_COM_ID: [u8; 10] = *b"secret_com";

// The MSO profile accepted by the secret_com predicate.
pub const K_SECRET_COM_DOC_TYPE: [u8; 21] = *b"org.example.mole.cred";

// domain(tag, fields...) = u8(len(tag)) || ASCII(tag) || fields. Both
// preimages are fixed-length, so SHA-256 padding is built into the circuit.
pub const K_COMMIT_DOMAIN_TAG: [u8; 12] = *b"LF-COMMIT-v1";
pub const K_COMMIT_DOMAIN_TAG_LEN: usize = K_COMMIT_DOMAIN_TAG.len();
pub const K_COMMIT_PREIMAGE_LEN: usize = 1 + K_COMMIT_DOMAIN_TAG_LEN + 32 + 32;

pub const K_NULLIFIER_DOMAIN_TAG: [u8; 15] = *b"LF-NULLIFIER-v1";
pub const K_NULLIFIER_DOMAIN_TAG_LEN: usize = K_NULLIFIER_DOMAIN_TAG.len();
pub const K_NULLIFIER_PREIMAGE_LEN: usize = 1 + K_NULLIFIER_DOMAIN_TAG_LEN + 32 + 32 + 4;

// SHA-256 messages of 56--119 bytes require two blocks.
pub const K_PREIMAGE_SHA_BLOCKS: usize = 2;
const _: () = assert!(
    K_COMMIT_PREIMAGE_LEN > 55 && K_COMMIT_PREIMAGE_LEN <= 119,
    "commitment preimage must need exactly 2 SHA-256 blocks"
);
const _: () = assert!(
    K_NULLIFIER_PREIMAGE_LEN > 55 && K_NULLIFIER_PREIMAGE_LEN <= 119,
    "nullifier preimage must need exactly 2 SHA-256 blocks"
);

// Five bits constrain `nf_idx` and `rate_limit` to 0..=31.
pub const K_MOLE_INDEX_BITS: usize = 5;
pub const K_MOLE_N_MAX: usize = (1 << K_MOLE_INDEX_BITS) - 1; // 31

// The public Anchor set has fixed-size, padded coordinate arrays.
pub const K_MOLE_MAX_ISSUERS: usize = 64;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_tags_have_expected_bytes() {
        assert_eq!(&K_COMMIT_DOMAIN_TAG, b"LF-COMMIT-v1");
        assert_eq!(&K_NULLIFIER_DOMAIN_TAG, b"LF-NULLIFIER-v1");
        assert_eq!(&K_SECRET_COM_ID, b"secret_com");
        assert_eq!(&K_SECRET_COM_DOC_TYPE, b"org.example.mole.cred");
    }

    #[test]
    fn preimage_lengths_match_domain_formula() {
        assert_eq!(K_COMMIT_PREIMAGE_LEN, 77);
        assert_eq!(K_NULLIFIER_PREIMAGE_LEN, 84);
    }

    #[test]
    fn index_bit_width_is_5_bits_for_n_max_31() {
        assert_eq!(K_MOLE_INDEX_BITS, 5);
        assert_eq!(K_MOLE_N_MAX, 31);
    }

    #[test]
    fn anchor_set_width_is_64() {
        assert_eq!(K_MOLE_MAX_ISSUERS, 64);
    }
}
