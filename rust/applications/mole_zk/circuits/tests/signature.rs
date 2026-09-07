// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

// secret_com signature circuit tests.

use circuits_bitvec::{BitvecLogic, V128};
use circuits_ecdsa2::{evaluate_derived, evaluate_given};
use compile_algebra::{
    field::SupportsNatConversions, p256::P256Field, q256::Q256Field, secp256r1::Secp256r1,
    CompileNat, Curve,
};
use compile_logic::{eval::EvalLogic, Logic};
use core_algebra::{AlgebraicField, Nat};
use mole_zk_circuits::{
    constants::K_MOLE_MAX_ISSUERS,
    signature::{concrete, Derived, Given, MoleSignature},
};

/// Produces an ECDSA test signature.
fn sign<
    const W: usize,
    F: AlgebraicField + SupportsNatConversions<W> + core_algebra::HasLookupPoints,
    Fn: AlgebraicField + SupportsNatConversions<W, N = F::N>,
    C: Curve<W, F = F, N = F::N>,
>(
    curve: &C,
    f: &F,
    fn_field: &Fn,
    d: &F::N,
    k: &F::N,
    e: &F::N,
) -> (F::N, F::N, (F::E, F::E)) {
    let g = circuits_ec::concrete::projective(curve, f, curve.g());
    let q_proj = circuits_ec::concrete::scalar_mul(curve, f, 256, d, &g);
    let pk = circuits_ec::concrete::affine(f, &q_proj);

    let r_proj = circuits_ec::concrete::scalar_mul(curve, f, 256, k, &g);
    let r_affine = circuits_ec::concrete::affine(f, &r_proj);
    let rx_nat = f.to_nat(&r_affine.0);
    let r_scalar = fn_field.reduce_nat(&rx_nat);
    let r = fn_field.to_nat(&r_scalar);

    let e_scalar = fn_field.reduce_nat(e);
    let d_scalar = fn_field.reduce_nat(d);
    let k_scalar = fn_field.reduce_nat(k);
    let rd = fn_field.mulf(&r_scalar, &d_scalar);
    let e_rd = fn_field.addf(&e_scalar, &rd);
    let k_inv = fn_field.invert(&k_scalar);
    let s_scalar = fn_field.mulf(&k_inv, &e_rd);
    let s = fn_field.to_nat(&s_scalar);

    (r, s, pk)
}

fn nat_to_be32<const W: usize, N: Nat<W>>(n: &N) -> [u8; 32] {
    let mut le = n.to_bytes_le();
    le.resize(32, 0);
    le.reverse();
    le.try_into().unwrap()
}

/// The public key for private key `d`, as big-endian bytes.
fn pubkey_bytes(curve: &Secp256r1<P256Field>, f: &P256Field, d_val: u64) -> ([u8; 32], [u8; 32]) {
    let d = CompileNat::<4>::from_u64(d_val);
    let g = circuits_ec::concrete::projective(curve, f, curve.g());
    let q_proj = circuits_ec::concrete::scalar_mul(curve, f, 256, &d, &g);
    let pk = circuits_ec::concrete::affine(f, &q_proj);
    (
        nat_to_be32::<4, _>(&f.to_nat(&pk.0)),
        nat_to_be32::<4, _>(&f.to_nat(&pk.1)),
    )
}

const MAC_AV: u128 = 0x2233_4455_6677_8899_aabb_ccdd_eeff_0011;
const MAC_AP: [u128; 2] = [
    0x1010_2020_3030_4040_5050_6060_7070_8080,
    0x9090_a0a0_b0b0_c0c0_d0d0_e0e0_f0f0_0101,
];

/// Honest signature witness and its signed digest.
struct HonestFixture<'a> {
    given: Given<EvalLogic<'a, P256Field>>,
    derived: Derived<EvalLogic<'a, P256Field>>,
    digest: [u8; 32],
}

fn honest_fixture<'a>(
    l: &'a EvalLogic<'a, P256Field>,
    p256: &'a P256Field,
    q256: &'a Q256Field,
    curve: &'a Secp256r1<P256Field>,
    mac_av: u128,
    mac_ap: [u128; 2],
) -> HonestFixture<'a> {
    let d = CompileNat::<4>::from_u64(42);
    let k = CompileNat::<4>::from_u64(4242);
    let e = CompileNat::<4>::from_u64(1_234_567_890);
    let (r, s, pk) = sign::<4, _, _, _>(curve, p256, q256, &d, &k, &e);

    let digest_bytes = nat_to_be32::<4, _>(&e);
    let issuer_pk = (
        nat_to_be32::<4, _>(&p256.to_nat(&pk.0)),
        nat_to_be32::<4, _>(&p256.to_nat(&pk.1)),
    );

    let other_a = pubkey_bytes(curve, p256, 7);
    let other_b = pubkey_bytes(curve, p256, 99);
    let anchor_set = concrete::validate_and_pad_anchor_set::<4, _, _>(
        &[other_a.0, issuer_pk.0, other_b.0],
        &[other_a.1, issuer_pk.1, other_b.1],
        p256,
        curve,
    )
    .expect("fixture anchor_set must validate");

    let witness = concrete::ConcreteWitness {
        issuer_pk,
        digest: digest_bytes,
        sig_r: nat_to_be32::<4, _>(&r),
        sig_s: nat_to_be32::<4, _>(&s),
        mac_av,
        mac_ap,
    };

    let concrete_given = concrete::given::<4, _, _, _>(&witness, p256, q256, curve);
    let concrete_derived = concrete::derived::<4, _, _, _>(&witness, p256, q256, curve);

    let issuer_sig_given = evaluate_given::<4, _, _>(&concrete_given, l);
    let issuer_sig_derived = evaluate_derived::<4, _, _>(&concrete_derived, l);

    let bv = BitvecLogic::new(l);
    let issuer_sig_e = pack_v256_be_bits::<_, 256>(&digest_bytes, &bv);
    let anchor_set_x = std::array::from_fn(|i| konst_p256_be(l, p256, &anchor_set.x[i]));
    let anchor_set_y = std::array::from_fn(|i| konst_p256_be(l, p256, &anchor_set.y[i]));

    let tag = witness.mac_tag();
    let mac_tag: [V128<_>; 2] = tag.map(|w| bits_from_u128(w, &bv));
    let mac_av_wire = bits_from_u128(mac_av, &bv);
    let mac_ap_wires: [V128<_>; 2] = mac_ap.map(|w| bits_from_u128(w, &bv));

    let given = Given {
        anchor_set_x,
        anchor_set_y,
        issuer_pk_x: l.konst(&pk.0),
        issuer_pk_y: l.konst(&pk.1),
        issuer_sig_e,
        issuer_sig_given,
        mac_tag,
        mac_av: mac_av_wire,
        mac_ap: mac_ap_wires,
    };
    let derived = Derived { issuer_sig_derived };
    HonestFixture { given, derived, digest: digest_bytes }
}

/// A constant wire for a big-endian P-256 coordinate.
fn konst_p256_be<'a>(
    l: &'a EvalLogic<'a, P256Field>,
    p256: &P256Field,
    be: &[u8; 32],
) -> compile_logic::Eltw<EvalLogic<'a, P256Field>> {
    l.konst(&p256.reduce_nat(&CompileNat::<4>::from_bytes_be(be)))
}

/// Encodes a `u128` as an LSB-first bitvector.
fn bits_from_u128<L: compile_logic::Logic>(val: u128, bv: &BitvecLogic<L>) -> V128<L> {
    let boolean = circuits_boolean::Boolean::new(bv.logic());
    bv.from_fn::<128, _>(|i| boolean.konst(((val >> i) & 1) == 1))
}

/// Encodes a big-endian integer as an LSB-first bitvector.
fn pack_v256_be_bits<L: compile_logic::Logic, const N: usize>(
    be: &[u8; 32],
    bv: &BitvecLogic<L>,
) -> circuits_bitvec::Bitvec<L, N> {
    let boolean = circuits_boolean::Boolean::new(bv.logic());
    bv.from_fn::<N, _>(|i| {
        let byte_idx = 31 - i / 8;
        let bit_idx = i % 8;
        boolean.konst(((be[byte_idx] >> bit_idx) & 1) == 1)
    })
}

#[test]
fn assert_signature_and_mac_accepts_honest_witness() {
    let p256 = P256Field::new();
    let q256 = Q256Field::new();
    let curve = Secp256r1::new(&p256);
    let tracker = compile_logic::tracker::AssertionTracker::new();
    let l = EvalLogic::new_with_tracker(&p256, &tracker);

    let fixture = honest_fixture(&l, &p256, &q256, &curve, MAC_AV, MAC_AP);

    let sig = MoleSignature::new(&l, &curve);
    sig.assert_signature_and_mac(&fixture.given, &fixture.derived)
        .unwrap();
}

#[test]
fn assert_signature_and_mac_rejects_wrong_signature() {
    let p256 = P256Field::new();
    let q256 = Q256Field::new();
    let curve = Secp256r1::new(&p256);
    let tracker = compile_logic::tracker::AssertionTracker::new();
    let l = EvalLogic::new_with_tracker(&p256, &tracker);

    let mut fixture = honest_fixture(&l, &p256, &q256, &curve, MAC_AV, MAC_AP);
    fixture.given.issuer_sig_given.e = l.add(&fixture.given.issuer_sig_given.e, &l.one());

    let sig = MoleSignature::new(&l, &curve);
    assert!(sig
        .assert_signature_and_mac(&fixture.given, &fixture.derived)
        .is_err());
}

#[test]
fn assert_signature_and_mac_rejects_tag_for_wrong_digest() {
    let p256 = P256Field::new();
    let q256 = Q256Field::new();
    let curve = Secp256r1::new(&p256);
    let tracker = compile_logic::tracker::AssertionTracker::new();
    let l = EvalLogic::new_with_tracker(&p256, &tracker);

    let mut fixture = honest_fixture(&l, &p256, &q256, &curve, MAC_AV, MAC_AP);

    let wrong_digest = [0xabu8; 32];
    assert_ne!(wrong_digest, fixture.digest);
    let wrong_tag = circuits_mac::concrete::compute_tag(
        &{
            let mut le = wrong_digest;
            le.reverse();
            le
        },
        MAC_AV,
        &MAC_AP,
    );
    let bv = BitvecLogic::new(&l);
    fixture.given.mac_tag = wrong_tag.map(|w| bits_from_u128(w, &bv));

    let sig = MoleSignature::new(&l, &curve);
    assert!(sig
        .assert_signature_and_mac(&fixture.given, &fixture.derived)
        .is_err());
}

#[test]
fn assert_signature_and_mac_rejects_issuer_not_in_anchor_set() {
    let p256 = P256Field::new();
    let q256 = Q256Field::new();
    let curve = Secp256r1::new(&p256);
    let tracker = compile_logic::tracker::AssertionTracker::new();
    let l = EvalLogic::new_with_tracker(&p256, &tracker);

    let mut fixture = honest_fixture(&l, &p256, &q256, &curve, MAC_AV, MAC_AP);
    let other_a = pubkey_bytes(&curve, &p256, 7);
    let other_b = pubkey_bytes(&curve, &p256, 99);
    let anchor_set = concrete::validate_and_pad_anchor_set::<4, _, _>(
        &[other_a.0, other_b.0],
        &[other_a.1, other_b.1],
        &p256,
        &curve,
    )
    .unwrap();
    fixture.given.anchor_set_x =
        std::array::from_fn(|i| konst_p256_be(&l, &p256, &anchor_set.x[i]));
    fixture.given.anchor_set_y =
        std::array::from_fn(|i| konst_p256_be(&l, &p256, &anchor_set.y[i]));

    let sig = MoleSignature::new(&l, &curve);
    assert!(sig
        .assert_signature_and_mac(&fixture.given, &fixture.derived)
        .is_err());
}

#[test]
fn validate_and_pad_anchor_set_rejects_empty_list() {
    let p256 = P256Field::new();
    let curve = Secp256r1::new(&p256);
    let err = concrete::validate_and_pad_anchor_set::<4, _, _>(&[], &[], &p256, &curve)
        .expect_err("empty anchor_set must be rejected");
    assert!(err.contains("outside the supported"), "{err}");
}

#[test]
fn validate_and_pad_anchor_set_rejects_oversized_list() {
    let p256 = P256Field::new();
    let curve = Secp256r1::new(&p256);
    let entries: Vec<([u8; 32], [u8; 32])> = (0..(K_MOLE_MAX_ISSUERS as u64 + 1))
        .map(|d| pubkey_bytes(&curve, &p256, d + 1))
        .collect();
    let xs: Vec<[u8; 32]> = entries.iter().map(|e| e.0).collect();
    let ys: Vec<[u8; 32]> = entries.iter().map(|e| e.1).collect();
    let err = concrete::validate_and_pad_anchor_set::<4, _, _>(&xs, &ys, &p256, &curve)
        .expect_err("an anchor_set larger than K_MOLE_MAX_ISSUERS must be rejected");
    assert!(err.contains("outside the supported"), "{err}");
}

/// Rejects two anchor_set entries with the same X coordinate and opposite Y coordinates.
#[test]
fn validate_and_pad_anchor_set_rejects_y_negation_collision() {
    let p256 = P256Field::new();
    let curve = Secp256r1::new(&p256);
    let (x_a, y_a) = pubkey_bytes(&curve, &p256, 11);

    let neg_y_a_elt = p256.neg(&p256.reduce_nat(&CompileNat::<4>::from_bytes_be(&y_a)));
    let neg_y_a = nat_to_be32::<4, _>(&p256.to_nat(&neg_y_a_elt));
    assert_ne!(neg_y_a, y_a, "test fixture's y must not be self-negating");

    let err = concrete::validate_and_pad_anchor_set::<4, _, _>(
        &[x_a, x_a],
        &[y_a, neg_y_a],
        &p256,
        &curve,
    )
    .expect_err("a same-table Y-negation collision must be rejected");
    assert!(err.contains("negate"), "{err}");
}

/// Unused slots are padded by duplicating the last real entry, not an
/// arbitrary or all-zero filler.
#[test]
fn validate_and_pad_anchor_set_pads_with_last_real_entry() {
    let p256 = P256Field::new();
    let curve = Secp256r1::new(&p256);
    let (x_a, y_a) = pubkey_bytes(&curve, &p256, 5);
    let (x_b, y_b) = pubkey_bytes(&curve, &p256, 6);

    let anchor_set =
        concrete::validate_and_pad_anchor_set::<4, _, _>(&[x_a, x_b], &[y_a, y_b], &p256, &curve)
            .unwrap();
    assert_eq!(anchor_set.x[0], x_a);
    assert_eq!(anchor_set.y[0], y_a);
    assert_eq!(anchor_set.x[1], x_b);
    assert_eq!(anchor_set.y[1], y_b);
    for i in 2..K_MOLE_MAX_ISSUERS {
        assert_eq!(anchor_set.x[i], x_b, "slot {i}");
        assert_eq!(anchor_set.y[i], y_b, "slot {i}");
    }
}
