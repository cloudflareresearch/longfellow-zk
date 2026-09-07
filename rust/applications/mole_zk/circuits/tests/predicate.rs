// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

// secret_com predicate circuit tests.

use circuits_bitvec::{BitvecLogic, V8};
use compile_algebra::gf2_128::Gf2_128Field;
use compile_logic::eval::EvalLogic;
use compile_logic::{Logic, LogicIO};
use core_algebra::SupportsU128Conversions;
use mdoc_zk_circuits::{
    hash::constants::{K_HASH_INDEX_BITS, K_MAX_SHA_BLOCKS},
    mso_attribute::{constants::K_ATTR_INDEX_BITS, AttrSlice, FieldLocator},
};
use sha2::{Digest, Sha256};
use mole_zk_circuits::{
    constants::K_MOLE_INDEX_BITS,
    predicate::{
        concrete::{
            build_signed_mso_preimage, commitment_formula, mso_digest, nullifier_formula,
            K_MSO_PREIMAGE_BASE_OFFSET,
        },
        Derived, Given, MolePredicate, K_TIMESTAMP_LEN,
    },
};

const CLIENT_SECRET: [u8; 32] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
];
const OPENING_RANDOMNESS: [u8; 32] = [
    0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f,
    0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f,
];
const REDEMPTION_CONTEXT_HASH: [u8; 32] = [
    0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f,
    0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f,
];
const NF_IDX: u32 = 3;
const RATE_LIMIT: u64 = 5;

const VALID_FROM: &[u8; 20] = b"2020-01-01T00:00:00Z";
const VALID_UNTIL: &[u8; 20] = b"2030-01-01T00:00:00Z";
const NOW: [u8; 20] = *b"2025-06-15T00:00:00Z";
const BEFORE_VALID_FROM: [u8; 20] = *b"2019-12-31T23:59:59Z";
const AFTER_VALID_UNTIL: [u8; 20] = *b"2030-01-01T00:00:01Z";

/// The commitment an honest signed item discloses for `CLIENT_SECRET`/
/// `OPENING_RANDOMNESS`.
fn honest_commitment() -> [u8; 32] {
    commitment_formula(&CLIENT_SECRET, &OPENING_RANDOMNESS)
}

/// domain(tag, fields...) = u8(len(tag)) || ASCII(tag) || fields...
fn domain(tag: &[u8], fields: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + tag.len() + fields.iter().map(|f| f.len()).sum::<usize>());
    out.push(tag.len() as u8);
    out.extend_from_slice(tag);
    for f in fields {
        out.extend_from_slice(f);
    }
    out
}

#[test]
fn commitment_matches_fixed_test_vector() {
    let commitment = commitment_formula(&CLIENT_SECRET, &OPENING_RANDOMNESS);
    assert_eq!(
        commitment,
        Sha256::digest(domain(b"LF-COMMIT-v1", &[&CLIENT_SECRET, &OPENING_RANDOMNESS])).as_slice()
    );
}

#[test]
fn nullifier_matches_fixed_test_vector() {
    let nullifier = nullifier_formula(&CLIENT_SECRET, &REDEMPTION_CONTEXT_HASH, NF_IDX);
    assert_eq!(
        nullifier,
        Sha256::digest(domain(
            b"LF-NULLIFIER-v1",
            &[&CLIENT_SECRET, &REDEMPTION_CONTEXT_HASH, &NF_IDX.to_be_bytes()]
        ))
        .as_slice()
    );
}

fn cbor_uint_arg(major: u8, n: u64) -> Vec<u8> {
    let mut out = if n < 24 {
        vec![n as u8]
    } else {
        vec![0x18, n as u8]
    };
    out[0] |= major << 5;
    out
}
fn cbor_uint(n: u64) -> Vec<u8> {
    cbor_uint_arg(0, n)
}
fn cbor_bytes(b: &[u8]) -> Vec<u8> {
    let mut v = cbor_uint_arg(2, b.len() as u64);
    v.extend_from_slice(b);
    v
}
fn cbor_text(s: &str) -> Vec<u8> {
    let mut v = cbor_uint_arg(3, s.len() as u64);
    v.extend_from_slice(s.as_bytes());
    v
}
fn cbor_map_header(n: u64) -> Vec<u8> {
    cbor_uint_arg(5, n)
}
fn cbor_tag(tag: u64, inner: &[u8]) -> Vec<u8> {
    let mut v = cbor_uint_arg(6, tag);
    v.extend_from_slice(inner);
    v
}
fn cbor_tdate(t: &[u8; K_TIMESTAMP_LEN]) -> Vec<u8> {
    cbor_tag(0, &cbor_text(std::str::from_utf8(t).unwrap()))
}

/// Builds a fixed-layout secret_com IssuerSignedItem.
fn build_item(commitment: &[u8; 32]) -> Vec<u8> {
    let mut raw_buf = vec![
        0xd8, 0x18, 0x58, 0x67, 0xa4, //
        0x68, b'd', b'i', b'g', b'e', b's', b't', b'I', b'D', 0x00, //
        0x66, b'r', b'a', b'n', b'd', b'o', b'm', 0x48, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
        0x07, //
        0x71, b'e', b'l', b'e', b'm', b'e', b'n', b't', b'I', b'd', b'e', b'n', b't', b'i', b'f',
        b'i', b'e', b'r', 0x6a, b's', b'e', b'c', b'r', b'e', b't', b'_', b'c', b'o', b'm', //
        0x6c, b'e', b'l', b'e', b'm', b'e', b'n', b't', b'V', b'a', b'l', b'u', b'e', 0x58, 0x20,
    ];
    raw_buf.extend_from_slice(commitment);
    assert_eq!(raw_buf.len(), 107);
    raw_buf
}

const ITEM_SLOT_POSITION: [u64; 4] = [5, 15, 31, 60];
const ITEM_LENGTH: [u64; 4] = [10, 16, 29, 47];

/// Builds an MSO and offsets into its validity and digest fields.
fn build_mso(item_digest: &[u8; 32], doc_type: &str) -> (Vec<u8>, usize, usize, usize, usize) {
    let mut validity_info = cbor_map_header(2);
    let valid_from_offset_in_validity = validity_info.len();
    validity_info.extend(cbor_text("validFrom"));
    validity_info.extend(cbor_tdate(VALID_FROM));
    let valid_until_offset_in_validity = validity_info.len();
    validity_info.extend(cbor_text("validUntil"));
    validity_info.extend(cbor_tdate(VALID_UNTIL));

    let mut ns_table = cbor_map_header(1);
    ns_table.extend(cbor_uint(0));
    let digest_offset_in_ns_table = ns_table.len();
    ns_table.extend(cbor_bytes(item_digest));

    let mut value_digests = cbor_map_header(1);
    value_digests.extend(cbor_text("ns"));
    let ns_table_offset_in_value_digests = value_digests.len();
    value_digests.extend(&ns_table);

    let mut mso = cbor_map_header(3);
    let doc_type_offset = mso.len();
    mso.extend(cbor_text("docType"));
    mso.extend(cbor_text(doc_type));
    mso.extend(cbor_text("validityInfo"));
    let validity_info_offset = mso.len();
    mso.extend(&validity_info);
    mso.extend(cbor_text("valueDigests"));
    let value_digests_offset = mso.len();
    mso.extend(&value_digests);

    let valid_from_offset = validity_info_offset + valid_from_offset_in_validity;
    let valid_until_offset = validity_info_offset + valid_until_offset_in_validity;
    let digest_offset =
        value_digests_offset + ns_table_offset_in_value_digests + digest_offset_in_ns_table;

    // Confirm the computed offsets point to the expected CBOR encodings.
    assert_eq!(&mso[valid_from_offset..valid_from_offset + 10], b"\x69validFrom");
    assert_eq!(&mso[valid_until_offset..valid_until_offset + 11], b"\x6avalidUntil");
    assert_eq!(&mso[digest_offset..digest_offset + 2], &[0x58, 0x20]);
    assert_eq!(&mso[digest_offset + 2..digest_offset + 34], item_digest);

    (mso, doc_type_offset, valid_from_offset, valid_until_offset, digest_offset)
}

fn sha_derived_for<L: Logic>(
    preimage: &[u8],
    max_blocks: usize,
    bv: &BitvecLogic<L>,
) -> circuits_sha256msg::Derived<L> {
    let (_, _, padded_preimage) = circuits_sha256msg::pad_sha256_message(preimage, max_blocks)
        .expect("test fixture preimage must fit max_blocks");
    let concrete_given = circuits_sha256msg::ConcreteGiven {
        padded_preimage,
        nblocks: max_blocks,
        length_bytes: preimage.len() as u64,
        expected_hash: [0; 8],
    };
    let concrete_derived = circuits_sha256msg::derived(&concrete_given, max_blocks);
    circuits_sha256msg::evaluate_derived(&concrete_derived, bv)
}

fn bits_be_from_bytes<L: Logic, const N: usize>(
    bytes: &[u8; 32],
    bv: &BitvecLogic<L>,
    boolean: &circuits_boolean::Boolean<'_, L>,
) -> circuits_bitvec::Bitvec<L, N> {
    bv.from_fn::<N, _>(|idx| {
        let byte_idx = 31 - idx / 8;
        let bit_idx = idx % 8;
        boolean.konst(((bytes[byte_idx] >> bit_idx) & 1) == 1)
    })
}

const MAC_AV: u128 = 0x1122_3344_5566_7788_99aa_bbcc_ddee_ff00;
const MAC_AP: [u128; 2] = [
    0x0102_0304_0506_0708_090a_0b0c_0d0e_0f10,
    0x1112_1314_1516_1718_191a_1b1c_1d1e_1f20,
];

struct HonestFixture<L: LogicIO> {
    given: Given<L>,
    derived: Derived<L>,
    mso_digest_bytes: [u8; 32],
}

/// Builds an honest predicate witness. `item_commitment` is the value the
/// signed secret_com item discloses. `commitment_sha`'s own preimage is always
/// `domain("LF-COMMIT-v1", CLIENT_SECRET, OPENING_RANDOMNESS)`; pass an
/// `item_commitment` other than `commitment_formula(&CLIENT_SECRET,
/// &OPENING_RANDOMNESS)` to test a mismatch between the two.
fn honest_fixture<'a>(
    l: &'a EvalLogic<'a, Gf2_128Field>,
    now: &[u8; K_TIMESTAMP_LEN],
    mac_av: u128,
    mac_ap: [u128; 2],
    item_commitment: [u8; 32],
) -> HonestFixture<EvalLogic<'a, Gf2_128Field>> {
    honest_fixture_with_doc_type(l, now, mac_av, mac_ap, item_commitment, "org.example.mole.cred")
}

fn honest_fixture_with_doc_type<'a>(
    l: &'a EvalLogic<'a, Gf2_128Field>,
    now: &[u8; K_TIMESTAMP_LEN],
    mac_av: u128,
    mac_ap: [u128; 2],
    item_commitment: [u8; 32],
    doc_type: &str,
) -> HonestFixture<EvalLogic<'a, Gf2_128Field>> {
    let bv = BitvecLogic::new(l);
    let boolean = circuits_boolean::Boolean::new(l);

    let item_bytes = build_item(&item_commitment);
    let item_digest: [u8; 32] = Sha256::digest(&item_bytes).into();
    let (mso_bytes, doc_type_offset, valid_from_offset, valid_until_offset, digest_offset) =
        build_mso(&item_digest, doc_type);
    let mso_digest_bytes = mso_digest(&mso_bytes);
    let wrapped_preimage = build_signed_mso_preimage(&mso_bytes);

    let (nblocks, _, padded_mso) =
        circuits_sha256msg::pad_sha256_message(&wrapped_preimage, K_MAX_SHA_BLOCKS).unwrap();
    let preimage_value: [V8<_>; mdoc_zk_circuits::hash::constants::K_MSO_PREIMAGE_LEN] =
        std::array::from_fn(|i| bv.of_u8(padded_mso[i]));
    let preimage = mdoc_zk_circuits::hash::circuit::HashBytes {
        value: preimage_value,
        len: bv.of_u64::<K_HASH_INDEX_BITS>(wrapped_preimage.len() as u64),
    };

    let (_, _, padded_attribute_preimage) = circuits_sha256msg::pad_sha256_message(
        &item_bytes,
        2,
    )
    .unwrap();
    let attribute_preimage = AttrSlice {
        data: std::array::from_fn(|i| bv.of_u8(padded_attribute_preimage[i])),
        len: bv.of_u64::<K_ATTR_INDEX_BITS>(item_bytes.len() as u64),
    };
    let field_locator = FieldLocator {
        slot_position: std::array::from_fn(|i| {
            bv.of_u64::<K_ATTR_INDEX_BITS>(ITEM_SLOT_POSITION[i])
        }),
        length: std::array::from_fn(|i| bv.of_u64::<K_ATTR_INDEX_BITS>(ITEM_LENGTH[i])),
        permutation: std::array::from_fn(|i| bv.of_u64::<2>(i as u64)),
    };

    let secret: [V8<_>; 32] = std::array::from_fn(|i| bv.of_u8(CLIENT_SECRET[i]));
    let opening_randomness: [V8<_>; 32] = std::array::from_fn(|i| bv.of_u8(OPENING_RANDOMNESS[i]));
    let redemption_context_hash: [V8<_>; 32] = std::array::from_fn(|i| bv.of_u8(REDEMPTION_CONTEXT_HASH[i]));
    let nf_idx = bv.of_u64::<K_MOLE_INDEX_BITS>(u64::from(NF_IDX));
    let rate_limit = bv.of_u64::<K_MOLE_INDEX_BITS>(RATE_LIMIT);
    let nullifier_bytes = nullifier_formula(&CLIENT_SECRET, &REDEMPTION_CONTEXT_HASH, NF_IDX);
    let nullifier = bits_be_from_bytes::<_, 256>(&nullifier_bytes, &bv, &boolean);
    let verification_time: [V8<_>; K_TIMESTAMP_LEN] = std::array::from_fn(|i| bv.of_u8(now[i]));
    let issuer_sig_e = bits_be_from_bytes::<_, 256>(&mso_digest_bytes, &bv, &boolean);

    let f = l.field();
    let mac_tag_words = circuits_mac_gf128::concrete::compute_tag(
        &{
            let mut le = mso_digest_bytes;
            le.reverse();
            le
        },
        mac_av,
        &mac_ap,
    );
    let mac_tag = mac_tag_words.map(|w| l.konst(&f.u128_to_element(w)));
    let mac_av_wire = l.konst(&f.u128_to_element(mac_av));
    let mac_ap_wires = mac_ap.map(|w| l.konst(&f.u128_to_element(w)));

    let given = Given {
        redemption_context_hash,
        rate_limit,
        nullifier,
        verification_time,
        mac_tag,
        mac_av: mac_av_wire,
        preimage,
        nblocks: bv.of_u64::<8>(nblocks as u64),
        issuer_sig_e,
        doc_type_offset_in_preimage: bv
            .of_u64::<K_HASH_INDEX_BITS>((K_MSO_PREIMAGE_BASE_OFFSET + doc_type_offset) as u64),
        valid_from_offset_in_preimage: bv
            .of_u64::<K_HASH_INDEX_BITS>((K_MSO_PREIMAGE_BASE_OFFSET + valid_from_offset) as u64),
        valid_until_offset_in_preimage: bv
            .of_u64::<K_HASH_INDEX_BITS>((K_MSO_PREIMAGE_BASE_OFFSET + valid_until_offset) as u64),
        attribute_preimage,
        field_locator,
        mso_digest_offset_in_preimage: bv
            .of_u64::<K_HASH_INDEX_BITS>((K_MSO_PREIMAGE_BASE_OFFSET + digest_offset) as u64),
        secret,
        opening_randomness,
        nf_idx,
        mac_ap: mac_ap_wires,
    };

    let mso_sha = sha_derived_for(&wrapped_preimage, K_MAX_SHA_BLOCKS, &bv);
    let attribute_sha = sha_derived_for(&item_bytes, 2, &bv);
    let commitment_sha = sha_derived_for(
        &domain(b"LF-COMMIT-v1", &[&CLIENT_SECRET, &OPENING_RANDOMNESS]),
        2,
        &bv,
    );
    let nullifier_sha = sha_derived_for(
        &domain(
            b"LF-NULLIFIER-v1",
            &[&CLIENT_SECRET, &REDEMPTION_CONTEXT_HASH, &NF_IDX.to_be_bytes()],
        ),
        2,
        &bv,
    );
    let derived = Derived {
        mso_sha,
        attribute_sha,
        commitment_sha,
        nullifier_sha,
    };

    HonestFixture { given, derived, mso_digest_bytes }
}

#[test]
fn assert_predicate_accepts_honest_witness() {
    let f = Gf2_128Field::new();
    let tracker = compile_logic::tracker::AssertionTracker::new();
    let l = EvalLogic::new_with_tracker(&f, &tracker);
    let fixture = honest_fixture(&l, &NOW, MAC_AV, MAC_AP, honest_commitment());

    let predicate = MolePredicate::new(&l);
    predicate
        .assert_predicate(&fixture.given, &fixture.derived)
        .unwrap();
}

#[test]
fn assert_predicate_and_mac_accepts_honest_witness() {
    let f = Gf2_128Field::new();
    let tracker = compile_logic::tracker::AssertionTracker::new();
    let l = EvalLogic::new_with_tracker(&f, &tracker);
    let fixture = honest_fixture(&l, &NOW, MAC_AV, MAC_AP, honest_commitment());

    let predicate = MolePredicate::new(&l);
    predicate
        .assert_predicate_and_mac(&fixture.given, &fixture.derived)
        .unwrap();
}

#[test]
fn assert_predicate_and_mac_rejects_tag_for_wrong_digest() {
    let f = Gf2_128Field::new();
    let tracker = compile_logic::tracker::AssertionTracker::new();
    let l = EvalLogic::new_with_tracker(&f, &tracker);
    let mut fixture = honest_fixture(&l, &NOW, MAC_AV, MAC_AP, honest_commitment());

    let wrong_digest = [0xffu8; 32];
    assert_ne!(wrong_digest, fixture.mso_digest_bytes);
    let wrong_tag = circuits_mac_gf128::concrete::compute_tag(
        &{
            let mut le = wrong_digest;
            le.reverse();
            le
        },
        MAC_AV,
        &MAC_AP,
    );
    fixture.given.mac_tag = wrong_tag.map(|w| l.konst(&f.u128_to_element(w)));

    let predicate = MolePredicate::new(&l);
    assert!(predicate
        .assert_predicate_and_mac(&fixture.given, &fixture.derived)
        .is_err());
}

/// `verification_time` before the MSO's `validFrom` must be rejected.
#[test]
fn assert_predicate_rejects_verification_time_before_valid_from() {
    let f = Gf2_128Field::new();
    let tracker = compile_logic::tracker::AssertionTracker::new();
    let l = EvalLogic::new_with_tracker(&f, &tracker);
    let fixture = honest_fixture(&l, &BEFORE_VALID_FROM, MAC_AV, MAC_AP, honest_commitment());

    let predicate = MolePredicate::new(&l);
    assert!(predicate.assert_predicate(&fixture.given, &fixture.derived).is_err());
}

/// `verification_time` after the MSO's `validUntil` must be rejected.
#[test]
fn assert_predicate_rejects_verification_time_after_valid_until() {
    let f = Gf2_128Field::new();
    let tracker = compile_logic::tracker::AssertionTracker::new();
    let l = EvalLogic::new_with_tracker(&f, &tracker);
    let fixture = honest_fixture(&l, &AFTER_VALID_UNTIL, MAC_AV, MAC_AP, honest_commitment());

    let predicate = MolePredicate::new(&l);
    assert!(predicate.assert_predicate(&fixture.given, &fixture.derived).is_err());
}

/// The signed item's disclosed commitment must equal `commitment_sha`'s own
/// SHA-256 output; `assert_attributes` cross-checks the attribute against
/// that output directly, so there is no separate commitment witness that
/// could disagree with it.
#[test]
fn assert_predicate_rejects_item_commitment_mismatched_with_sha_output() {
    let f = Gf2_128Field::new();
    let tracker = compile_logic::tracker::AssertionTracker::new();
    let l = EvalLogic::new_with_tracker(&f, &tracker);

    let mut wrong_commitment = honest_commitment();
    wrong_commitment[0] ^= 0xff;
    assert_ne!(wrong_commitment, honest_commitment());

    // secret/opening_randomness (and so commitment_sha's own preimage
    // and output) are unchanged; only the item's disclosed value is wrong.
    let fixture = honest_fixture(&l, &NOW, MAC_AV, MAC_AP, wrong_commitment);

    let predicate = MolePredicate::new(&l);
    assert!(predicate.assert_predicate(&fixture.given, &fixture.derived).is_err());
}

#[test]
fn assert_predicate_rejects_wrong_credential_profile() {
    let f = Gf2_128Field::new();
    let tracker = compile_logic::tracker::AssertionTracker::new();
    let l = EvalLogic::new_with_tracker(&f, &tracker);
    let fixture = honest_fixture_with_doc_type(
        &l,
        &NOW,
        MAC_AV,
        MAC_AP,
        honest_commitment(),
        "org.iso.18013.5.1.mDL",
    );

    let predicate = MolePredicate::new(&l);
    assert!(predicate.assert_predicate(&fixture.given, &fixture.derived).is_err());
}
