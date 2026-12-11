// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

use lf_credential::hashes::{commitment, nullifier, redemption_context_hash};
use lf_credential::{hex_decode, hex_encode};
use sha2::{Digest, Sha256};
fn decode32(s: &str) -> [u8; 32] {
    let bytes = hex_decode(s).unwrap();
    bytes.try_into().unwrap()
}

#[test]
fn commitment_preimage_layout_matches_from_scratch_reconstruction() {
    let mut secret = [0u8; 32];
    let mut opening = [0u8; 32];
    for i in 0..32 {
        secret[i] = i as u8;
        opening[i] = (255 - i) as u8;
    }
    let tag = b"LF-COMMIT-v1";
    let mut want = vec![tag.len() as u8];
    want.extend_from_slice(tag);
    want.extend_from_slice(&secret);
    want.extend_from_slice(&opening);
    let want_digest: [u8; 32] = Sha256::digest(&want).into();

    assert_eq!(commitment(&secret, &opening), want_digest);
}

#[test]
fn redemption_context_hash_preimage_layout_matches_from_scratch_reconstruction() {
    let redemption_context = "https://relying-party.example";
    let tag = b"LF-ORIGIN-v1";
    let mut want = vec![tag.len() as u8];
    want.extend_from_slice(tag);
    want.extend_from_slice(&(redemption_context.len() as u16).to_be_bytes());
    want.extend_from_slice(redemption_context.as_bytes());
    let want_digest: [u8; 32] = Sha256::digest(&want).into();

    assert_eq!(redemption_context_hash(redemption_context), want_digest);
}

#[test]
fn redemption_context_hash_length_prefix_binds_the_whole_string() {
    let a = redemption_context_hash("https://a.example");
    let b = redemption_context_hash("https://a.example.evil");
    assert_ne!(a, b);
}

#[test]
fn nullifier_preimage_layout_matches_from_scratch_reconstruction() {
    let mut secret = [0u8; 32];
    for (i, b) in secret.iter_mut().enumerate() {
        *b = (i * 7) as u8;
    }
    let redemption_context_h = redemption_context_hash("https://relying-party.example");
    let i = 5u32;

    let tag = b"LF-NULLIFIER-v1";
    let mut want = vec![tag.len() as u8];
    want.extend_from_slice(tag);
    want.extend_from_slice(&secret);
    want.extend_from_slice(&redemption_context_h);
    want.extend_from_slice(&i.to_be_bytes());
    let want_digest: [u8; 32] = Sha256::digest(&want).into();

    assert_eq!(nullifier(&secret, &redemption_context_h, i), want_digest);
}

#[test]
fn published_commitment_vectors_match() {
    let secret_zero = [0u8; 32];
    let opening_zero = [0u8; 32];
    let secret_ff = [0xFFu8; 32];
    let opening_ff = [0xFFu8; 32];
    let secret_seq = decode32("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    let opening_seqdesc =
        decode32("fffefdfcfbfaf9f8f7f6f5f4f3f2f1f0efeeedecebeae9e8e7e6e5e4e3e2e1e0");

    let cases: &[(&[u8; 32], &[u8; 32], &str)] = &[
        (
            &secret_zero,
            &opening_zero,
            "acff943bf3da7d70caaa69335ef2fa55152c81c78bab97c283d040ca531972d5",
        ),
        (
            &secret_ff,
            &opening_ff,
            "d991f5e66d0ba3e6039e9248e1b5f5bd08e151baa29c918217f6ad8aa93798c3",
        ),
        (
            &secret_zero,
            &opening_ff,
            "2e0ac9676cbf91e83238d97344b23db5904ec929d6761dc148d1d5edd0c6c4dd",
        ),
        (
            &secret_ff,
            &opening_zero,
            "895ecbc25e03478ec70c5ef17565a5825c4ff6dade67a457382f44fb8002a93c",
        ),
        (
            &secret_seq,
            &opening_seqdesc,
            "4d76a308536788d350566998cacb83789b899cc7d677b213ab06cf632f90ee70",
        ),
    ];
    for (hk, op, want_hex) in cases {
        let got = commitment(hk, op);
        assert_eq!(hex_encode(&got), *want_hex);
    }
}

#[test]
fn published_redemption_context_vectors_match() {
    let cases = [
        (
            "https://relying-party.example",
            "a6ab81101655efbc48e67b85a2f142ff6f2b6fb712bbf5c21deaf3942f178798",
        ),
        (
            "https://a.example",
            "f391c6827398b03ca8df689aa13d034eb4f96f60510f74f6c89eb6e59336eed8",
        ),
        (
            "https://a.example.evil",
            "acc9e3aa42d46fea88ece6bc544db752e61e4a08596b2b4cb3cd829f23f1f49c",
        ),
    ];
    for (redemption_context, want_hex) in cases {
        assert_eq!(
            hex_encode(&redemption_context_hash(redemption_context)),
            want_hex
        );
    }
}

#[test]
fn published_nullifier_vectors_match() {
    let secret_seq = decode32("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    let redemption_context_h = redemption_context_hash("https://relying-party.example");
    assert_eq!(
        hex_encode(&redemption_context_h),
        "a6ab81101655efbc48e67b85a2f142ff6f2b6fb712bbf5c21deaf3942f178798"
    );

    let cases = [
        (
            0u32,
            "9f7effea970cc7f44c82be29b6a836af635e954139191821f990db52eeabdc7c",
        ),
        (
            15u32,
            "5966bec5c2495b38f6337bcdff32da31ee5b499773856da05d14c1550c50f2a7",
        ),
    ];
    for (i, want_hex) in cases {
        assert_eq!(
            hex_encode(&nullifier(&secret_seq, &redemption_context_h, i)),
            want_hex
        );
    }
}
