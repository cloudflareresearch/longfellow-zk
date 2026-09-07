// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

// Signature circuit for the secret_com application. It verifies an ECDSA
// signature over the shared digest and proves the issuer public key belongs
// to the public Anchor set without revealing which entry. A shared MAC binds
// the digest to the predicate circuit.
//
// The Anchor-set checks X and Y coordinates independently, so validation pads
// with real keys and rejects Y-negation collisions.

use circuits_bitvec::{BitvecLogic, V128, V256};
use circuits_ecdsa2::{Derived as EcdsaDerived, EcdsaCircuit, Given as EcdsaGiven};
use compile_algebra::Curve;
use compile_logic::{Eltw, Logic, LogicIO};

use crate::constants::K_MOLE_MAX_ISSUERS;

/// Compile-time field requirements for the P-256 signature circuit.
pub trait SignatureCompileField:
    Sized
    + compile_algebra::field::CompilePrimeField
    + compile_algebra::field::SupportsNatConversions<4, N = compile_algebra::CompileNat<4>>
    + core_algebra::SupportsU64Conversions
    + core_algebra::SerializableField
{
}

impl<F> SignatureCompileField for F
where
    F: Sized
        + compile_algebra::field::CompilePrimeField
        + compile_algebra::field::SupportsNatConversions<4, N = compile_algebra::CompileNat<4>>
        + core_algebra::SupportsU64Conversions
        + core_algebra::SerializableField,
{
}

pub struct Given<L: LogicIO> {
    // Public inputs.
    /// Fixed-size public Anchor set.
    pub anchor_set_x: [Eltw<L>; K_MOLE_MAX_ISSUERS],
    pub anchor_set_y: [Eltw<L>; K_MOLE_MAX_ISSUERS],
    /// Shared two-word MAC tag.
    pub mac_tag: [V128<L>; 2],
    /// Shared MAC challenge.
    pub mac_av: V128<L>,

    // Private witness.
    /// Actual issuer public key, kept as a private witness.
    pub issuer_pk_x: Eltw<L>,
    pub issuer_pk_y: Eltw<L>,
    /// Private digest, used by both ECDSA and the MAC.
    pub issuer_sig_e: V256<L>,
    /// Private ECDSA witness.
    pub issuer_sig_given: EcdsaGiven<L>,
    /// Shared private MAC pad.
    pub mac_ap: [V128<L>; 2],
}

/// Private ECDSA intermediate witness values.
pub struct Derived<L: Logic> {
    pub issuer_sig_derived: EcdsaDerived<L>,
}

pub struct MoleSignature<'a, const W: usize, C: Curve<W>, L: LogicIO<F = C::F>> {
    logic: &'a L,
    ecdsa: EcdsaCircuit<'a, W, C, L>,
    mac: circuits_mac::circuit::MAC<'a, L>,
    bv: BitvecLogic<'a, L>,
}

impl<'a, C, L, F> MoleSignature<'a, 4, C, L>
where
    C: Curve<4, F = F, N = F::N>,
    L: LogicIO<F = F>,
    F: SignatureCompileField,
{
    pub fn new(logic: &'a L, curve: &'a C) -> Self {
        Self {
            logic,
            ecdsa: EcdsaCircuit::new(logic, curve),
            mac: circuits_mac::circuit::MAC::new(logic),
            bv: BitvecLogic::new(logic),
        }
    }

    /// Asserts ECDSA verification, Anchor-set membership, and the shared MAC.
    pub fn assert_signature_and_mac(
        &self,
        given: &Given<L>,
        derived: &Derived<L>,
    ) -> L::Assertions {
        let issuer_e_elt = self
            .logic
            .precious(&self.bv.as_eltw_unsafe(&given.issuer_sig_e));

        // Stores the differences between the issuer public key coordinates
        // and each Anchor-set public key. The product must then be 0 if the
        // issuer is in the Anchor set.
        let x_diffs: Vec<Eltw<L>> = given
            .anchor_set_x
            .iter()
            .map(|x| self.logic.sub(x, &given.issuer_pk_x))
            .collect();
        let y_diffs: Vec<Eltw<L>> = given
            .anchor_set_y
            .iter()
            .map(|y| self.logic.sub(y, &given.issuer_pk_y))
            .collect();

        self.logic.assert_all(
            "assert_signature_and_mac",
            &[
                self.logic
                    .assert_eq("issuer_e_eq", &given.issuer_sig_given.e, &issuer_e_elt),
                self.logic.assert_eq(
                    "issuer_pkx_eq",
                    &given.issuer_sig_given.pkxy.0,
                    &given.issuer_pk_x,
                ),
                self.logic.assert_eq(
                    "issuer_pky_eq",
                    &given.issuer_sig_given.pkxy.1,
                    &given.issuer_pk_y,
                ),
                self.ecdsa
                    .assert_signature(&given.issuer_sig_given, &derived.issuer_sig_derived),
                self.logic
                    .assert0("anchor_set_x_membership", &self.logic.prod(&x_diffs)),
                self.logic
                    .assert0("anchor_set_y_membership", &self.logic.prod(&y_diffs)),
                self.mac.assert_mac(&circuits_mac::circuit::Given {
                    message: given.issuer_sig_e.clone(),
                    mac_av: given.mac_av.clone(),
                    mac_ap: given.mac_ap.clone(),
                    tag: given.mac_tag.clone(),
                }),
            ],
        )
    }
}

/// Allocates sequential wires, with public inputs first in this order:
/// `anchor_set_x, anchor_set_y, mac_tag, mac_av`.
pub fn allocate_given<L: LogicIO>(
    logic: &L,
    bv: &BitvecLogic<L>,
    pos: &mut usize,
) -> (Given<L>, usize, usize) {
    let bitvec_io = circuits_bitvec::BitvecIO::new(bv);

    let anchor_set_x = std::array::from_fn(|_| logic.next(pos));
    let anchor_set_y = std::array::from_fn(|_| logic.next(pos));
    let mac_tag = [bitvec_io.next::<128>(pos), bitvec_io.next::<128>(pos)];
    let mac_av = bitvec_io.next::<128>(pos);
    // Everything allocated above is public input, everything below is private.
    let pub_inputs_count = *pos;

    let issuer_pk_x = logic.next(pos);
    let issuer_pk_y = logic.next(pos);
    let issuer_sig_e = bitvec_io.next::<256>(pos);
    let issuer_sig_given = circuits_ecdsa2::allocate_given_wires(logic, pos);
    let mac_ap = [bitvec_io.next::<128>(pos), bitvec_io.next::<128>(pos)];

    let given = Given {
        anchor_set_x,
        anchor_set_y,
        issuer_pk_x,
        issuer_pk_y,
        issuer_sig_e,
        issuer_sig_given,
        mac_tag,
        mac_av,
        mac_ap,
    };
    (given, pub_inputs_count, 0)
}

/// Allocates private ECDSA intermediate witness values.
pub fn allocate_derived<L: LogicIO>(logic: &L, pos: &mut usize) -> Derived<L> {
    Derived {
        issuer_sig_derived: circuits_ecdsa2::allocate_derived_wires(logic, pos),
    }
}

/// Concrete signature witness construction, Anchor-set validation, and
/// serialization. The coordinate-wise membership check requires padding with
/// real keys and rejecting Y-negation collisions.
pub mod concrete {
    use core_algebra::{AlgebraicField, Curve, HasLookupPoints, Nat, SupportsNatConversions};
    use zeroize::{Zeroize, ZeroizeOnDrop};

    use super::K_MOLE_MAX_ISSUERS;

    /// Concrete signature witness. It zeroizes on drop because it contains the
    /// private digest and MAC pad. Do not log this type.
    #[derive(Clone, Debug, Zeroize, ZeroizeOnDrop)]
    pub struct ConcreteWitness {
        pub issuer_pk: ([u8; 32], [u8; 32]),
        pub digest: [u8; 32],
        pub sig_r: [u8; 32],
        pub sig_s: [u8; 32],
        /// MAC challenge shared with the predicate circuit.
        pub mac_av: u128,
        /// Private MAC pad shared with the predicate circuit.
        pub mac_ap: [u128; 2],
    }

    impl ConcreteWitness {
        /// The honest two-word MAC tag over `digest`.
        #[must_use]
        pub fn mac_tag(&self) -> [u128; 2] {
            circuits_mac::concrete::compute_tag(
                &digest_be_to_le(&self.digest),
                self.mac_av,
                &self.mac_ap,
            )
        }
    }

    /// Converts an external big-endian digest to the MAC's little-endian form.
    fn digest_be_to_le(be: &[u8; 32]) -> [u8; 32] {
        let mut le = *be;
        le.reverse();
        le
    }

    /// Builds the ECDSA circuit's `Given` witness for `witness`'s signature.
    pub fn given<
        const W: usize,
        F: AlgebraicField + SupportsNatConversions<W> + HasLookupPoints,
        Fn: AlgebraicField + SupportsNatConversions<W, N = F::N>,
        C: Curve<W, F = F, N = F::N>,
    >(
        witness: &ConcreteWitness,
        f: &F,
        fn_field: &Fn,
        curve: &C,
    ) -> circuits_ecdsa2::concrete::ConcreteGiven<F> {
        let pkxy = (
            f.reduce_nat(&F::N::from_bytes_be(&witness.issuer_pk.0)),
            f.reduce_nat(&F::N::from_bytes_be(&witness.issuer_pk.1)),
        );
        circuits_ecdsa2::concrete::given(
            curve,
            &pkxy,
            &F::N::from_bytes_be(&witness.digest),
            &F::N::from_bytes_be(&witness.sig_r),
            &F::N::from_bytes_be(&witness.sig_s),
            f,
            fn_field,
        )
    }

    /// Builds the ECDSA circuit's `Derived` witness for `witness`'s
    /// signature.
    pub fn derived<
        const W: usize,
        F: AlgebraicField + SupportsNatConversions<W> + HasLookupPoints,
        Fn: AlgebraicField + SupportsNatConversions<W, N = F::N>,
        C: Curve<W, F = F, N = F::N>,
    >(
        witness: &ConcreteWitness,
        f: &F,
        fn_field: &Fn,
        curve: &C,
    ) -> circuits_ecdsa2::concrete::ConcreteDerived<F> {
        let pkxy = (
            f.reduce_nat(&F::N::from_bytes_be(&witness.issuer_pk.0)),
            f.reduce_nat(&F::N::from_bytes_be(&witness.issuer_pk.1)),
        );
        circuits_ecdsa2::concrete::derived(
            curve,
            &pkxy,
            &F::N::from_bytes_be(&witness.digest),
            &F::N::from_bytes_be(&witness.sig_r),
            &F::N::from_bytes_be(&witness.sig_s),
            f,
            fn_field,
        )
    }

    /// True if `(x, y)` satisfies `curve`'s short Weierstrass equation
    /// `y^2 = x^3 + a*x + b`.
    fn is_on_curve<const W: usize, F: AlgebraicField, C: Curve<W, F = F>>(
        curve: &C,
        f: &F,
        x: &F::E,
        y: &F::E,
    ) -> bool {
        let lhs = f.mulf(y, y);
        let x2 = f.mulf(x, x);
        let x3 = f.mulf(&x2, x);
        let ax = f.mulf(curve.a(), x);
        let rhs = f.addf(&f.addf(&x3, &ax), curve.b());
        lhs == rhs
    }

    /// Validates a P-256 public-key encoding and curve point.
    fn validate_canonical_point<
        const W: usize,
        F: AlgebraicField + SupportsNatConversions<W>,
        C: Curve<W, F = F, N = F::N>,
    >(
        x_be: &[u8; 32],
        y_be: &[u8; 32],
        f: &F,
        curve: &C,
    ) -> Result<(F::E, F::E), String> {
        let nx = F::N::from_bytes_be(x_be);
        let ny = F::N::from_bytes_be(y_be);
        let ex = f.reduce_nat(&nx);
        let ey = f.reduce_nat(&ny);
        if f.to_nat(&ex) != nx || f.to_nat(&ey) != ny {
            return Err("public key coordinate is not a canonical field element".to_string());
        }
        if !is_on_curve(curve, f, &ex, &ey) {
            return Err("public key is not a valid point on the curve".to_string());
        }
        Ok((ex, ey))
    }

    /// Validates the actual issuer public key.
    pub fn validate_issuer_key<
        const W: usize,
        F: AlgebraicField + SupportsNatConversions<W>,
        C: Curve<W, F = F, N = F::N>,
    >(
        pk: &([u8; 32], [u8; 32]),
        f: &F,
        curve: &C,
    ) -> Result<(), String> {
        validate_canonical_point(&pk.0, &pk.1, f, curve).map(|_| ())
    }

    /// Validated, fixed-size Anchor set.
    #[derive(Clone, Debug)]
    pub struct AnchorSet {
        pub x: [[u8; 32]; K_MOLE_MAX_ISSUERS],
        pub y: [[u8; 32]; K_MOLE_MAX_ISSUERS],
    }

    impl AnchorSet {
        /// True when `pk` matches the circuit's coordinate-wise membership
        /// check. Allowlist validation makes this equivalent to key membership.
        #[must_use]
        pub fn contains(&self, pk: &([u8; 32], [u8; 32])) -> bool {
            let x_ok = self.x.iter().any(|x| x == &pk.0);
            let y_ok = self.y.iter().any(|y| y == &pk.1);
            x_ok && y_ok
        }
    }

    /// Validates 1 to `K_MOLE_MAX_ISSUERS` issuer keys and pads the list
    /// to the circuit's fixed size. Rejects malformed keys and Y-negation
    /// collisions after padding.
    pub fn validate_and_pad_anchor_set<
        const W: usize,
        F: AlgebraicField + SupportsNatConversions<W>,
        C: Curve<W, F = F, N = F::N>,
    >(
        anchor_set_x: &[[u8; 32]],
        anchor_set_y: &[[u8; 32]],
        f: &F,
        curve: &C,
    ) -> Result<AnchorSet, String> {
        if anchor_set_x.len() != anchor_set_y.len() {
            return Err(format!(
                "anchor_set_x has {} entries but anchor_set_y has {}",
                anchor_set_x.len(),
                anchor_set_y.len()
            ));
        }
        let count = anchor_set_x.len();
        if count == 0 || count > K_MOLE_MAX_ISSUERS {
            return Err(format!(
                "Anchor set has {count} entries, outside the supported 1..=\
                 {K_MOLE_MAX_ISSUERS} range"
            ));
        }
        for i in 0..count {
            validate_canonical_point(&anchor_set_x[i], &anchor_set_y[i], f, curve)
                .map_err(|e| format!("Anchor set entry {i}: {e}"))?;
        }

        let mut x = [[0u8; 32]; K_MOLE_MAX_ISSUERS];
        let mut y = [[0u8; 32]; K_MOLE_MAX_ISSUERS];
        x[..count].copy_from_slice(anchor_set_x);
        y[..count].copy_from_slice(anchor_set_y);
        for i in count..K_MOLE_MAX_ISSUERS {
            x[i] = x[count - 1];
            y[i] = y[count - 1];
        }

        for i in 0..K_MOLE_MAX_ISSUERS {
            let yi = f.reduce_nat(&F::N::from_bytes_be(&y[i]));
            for y_entry in y.iter().skip(i + 1) {
                let yj = f.reduce_nat(&F::N::from_bytes_be(y_entry));
                if yi == f.neg(&yj) {
                    return Err(
                        "Anchor set has two entries whose Y coordinates negate each other"
                            .to_string(),
                    );
                }
            }
        }

        Ok(AnchorSet { x, y })
    }

    /// Native ECDSA verification used to reject invalid signatures before
    /// witness construction.
    pub fn verify_ecdsa<
        const W: usize,
        F: AlgebraicField + SupportsNatConversions<W>,
        Fn: AlgebraicField + SupportsNatConversions<W, N = F::N>,
        C: Curve<W, F = F, N = F::N>,
    >(
        curve: &C,
        f: &F,
        fn_field: &Fn,
        pkxy: &(F::E, F::E),
        e: &F::N,
        r: &F::N,
        s: &F::N,
    ) -> bool {
        let r_fn = fn_field.reduce_nat(r);
        let s_fn = fn_field.reduce_nat(s);
        if fn_field.is_zero(&r_fn) || fn_field.is_zero(&s_fn) {
            return false;
        }
        let s_inv = fn_field.invert(&s_fn);
        let e_fn = fn_field.reduce_nat(e);
        let u1 = fn_field.to_nat(&fn_field.mulf(&e_fn, &s_inv));
        let u2 = fn_field.to_nat(&fn_field.mulf(&r_fn, &s_inv));

        let g = core_algebra::ec::projective(curve, f, curve.g());
        let pk = core_algebra::ec::projective(curve, f, pkxy);
        let u1_g = core_algebra::ec::scalar_mul(curve, f, 256, &u1, &g);
        let u2_pk = core_algebra::ec::scalar_mul(curve, f, 256, &u2, &pk);
        let sum = core_algebra::ec::add(curve, f, &u1_g, &u2_pk);
        let (rx, _ry) = core_algebra::ec::affine(f, &sum);

        fn_field.reduce_nat(&f.to_nat(&rx)) == r_fn
    }

    /// Pushes public inputs in `allocate_given`'s order.
    pub fn push_public_inputs<F>(
        anchor_set: &AnchorSet,
        mac_tag: [u128; 2],
        mac_av: u128,
        f: &F,
        dest: &mut Vec<F::E>,
    ) where
        F: runtime_algebra::field::RuntimeField<4> + SupportsNatConversions<4>,
    {
        // The compiler counts its reserved constant-one wire as a public input.
        dest.push(f.one());
        for x in &anchor_set.x {
            dest.push(f.reduce_nat(&F::N::from_bytes_be(x)));
        }
        for y in &anchor_set.y {
            dest.push(f.reduce_nat(&F::N::from_bytes_be(y)));
        }
        for word in mac_tag {
            circuits_bitvec::concrete::push_bitvec_u128(f, word, 128, dest);
        }
        circuits_bitvec::concrete::push_bitvec_u128(f, mac_av, 128, dest);
    }

    /// Pushes private inputs in `allocate_given`'s order.
    pub fn push_private_witness<F>(
        witness: &ConcreteWitness,
        issuer_sig_given: &circuits_ecdsa2::concrete::ConcreteGiven<F>,
        f: &F,
        dest: &mut Vec<F::E>,
    ) where
        F: runtime_algebra::field::RuntimeField<4> + SupportsNatConversions<4>,
    {
        dest.push(f.reduce_nat(&F::N::from_bytes_be(&witness.issuer_pk.0)));
        dest.push(f.reduce_nat(&F::N::from_bytes_be(&witness.issuer_pk.1)));
        let digest_le = digest_be_to_le(&witness.digest);
        circuits_bitvec::concrete::push_bitvec_bytes(f, &digest_le, 256, dest);
        issuer_sig_given.push_elements(|e| dest.push(e.clone()));
        for word in witness.mac_ap {
            circuits_bitvec::concrete::push_bitvec_u128(f, word, 128, dest);
        }
    }

    /// Pushes derived inputs in `allocate_derived`'s order.
    pub fn push_derived<F>(
        issuer_sig_derived: &circuits_ecdsa2::concrete::ConcreteDerived<F>,
        dest: &mut Vec<F::E>,
    ) where
        F: runtime_algebra::field::RuntimeField<4> + SupportsNatConversions<4>,
    {
        issuer_sig_derived.push_elements(|e| dest.push(e.clone()));
    }
}
