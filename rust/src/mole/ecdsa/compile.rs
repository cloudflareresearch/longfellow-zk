// SPDX-License-Identifier: Apache-2.0

//! Builds the two circuits. The signature circuit over the P-256 base field
//! verifies the issuer's ECDSA signature on the digest of the signed message,
//! under the Anchor public key at a private index. The hash circuit over
//! GF(2^128) checks that digest and the MOLE checks in `mole::predicate`.
//! The digest is stored once, as bits of the hash circuit's witness.

use crate::{
    circuits::{
        arithmetic::Arithmetic,
        bitvec::{BitvecIO, BitvecLogic, V256},
        boolean::{Boolean, BooleanIO},
        ecdsa2::{Derived, EcdsaCircuit, Given},
        sha256msg::Derived as MsgDerived,
    },
    compile::{
        algebra::{gf2_128::Gf2_128Field, p256::P256Field, secp256r1::Secp256r1},
        compiler::{compile_v2, segment_circuit_v2},
        logic::{Logic, LogicIO, K_FIRST_WIRE_POSITION},
    },
    core::proto::v2::Circuit,
    mdoc::{
        circuits::hash::MsoPreimageBytes,
        proto::hash::constants::{K_HASH_INDEX_BITS, K_MAX_SHA_BLOCKS},
    },
    mole::{
        ecdsa::proto::{hash, signature},
        predicate::{self, MsoHash, Private},
        proto::ANCHORS,
    },
};

fn check_at(position: usize, range: &core::ops::Range<usize>, name: &str) {
    assert_eq!(position, range.start, "MOLE ECDSA input layout: {name}");
}

/// Public inputs: the x coordinates of the 64 Anchors, then their y
/// coordinates.
pub(super) fn signature_circuit(f: &P256Field) -> Circuit<P256Field> {
    let (c, _, _) = compile_v2(f, |logic| {
        let mut pos = K_FIRST_WIRE_POSITION;
        let xs: Vec<_> = (0..ANCHORS).map(|_| logic.next(&mut pos)).collect();
        let ys: Vec<_> = (0..ANCHORS).map(|_| logic.next(&mut pos)).collect();
        let npublic = pos;
        let bits = BooleanIO::new(&logic);
        check_at(pos - npublic, &signature::DIGEST, "digest");
        let digest = V256::new((0..256).map(|_| bits.next(&mut pos)).collect());
        check_at(pos - npublic, &signature::ANCHOR_INDEX, "Anchor index");
        let index: Vec<_> = signature::ANCHOR_INDEX
            .map(|_| bits.next(&mut pos))
            .collect();

        // One-hot selector of the Anchor at the index, most significant bit
        // first, so entry i has the binary digits of i.
        let boolean = Boolean::new(&logic);
        let mut select = vec![logic.one()];
        for bit in index.iter().rev() {
            let b = boolean.as_eltw(bit);
            let not_b = logic.sub(&logic.one(), &b);
            select = select
                .iter()
                .flat_map(|s| [logic.mul(s, &not_b), logic.mul(s, &b)])
                .collect();
        }
        let pick = |coordinates: &[_]| {
            logic.sum(
                &select
                    .iter()
                    .zip(coordinates)
                    .map(|(s, c)| logic.mul(s, c))
                    .collect::<Vec<_>>(),
            )
        };
        let public_key = (pick(&xs), pick(&ys));

        let arithmetic = Arithmetic::new(&logic);
        let e = arithmetic.as_eltw_unsafe(digest.as_array());
        let given = Given::from_fn_with_key(public_key, e, || logic.next(&mut pos));
        let derived = Derived::from_fn(|| logic.next(&mut pos));
        let curve = Secp256r1::new(f);
        let ecdsa = EcdsaCircuit::new(&logic, &curve);
        (
            logic.assert_all(
                "mole_signature",
                &[ecdsa.assert_signature_on_digest(&given, &derived, &digest)],
            ),
            npublic,
        )
    });
    segment_circuit_v2(f, c)
}

/// Private inputs: the digest, the signed message, its length and SHA-256
/// block count, the shared MOLE witness, then the message's SHA-256 values.
pub(super) fn hash_circuit(f: &Gf2_128Field) -> Circuit<Gf2_128Field> {
    let (c, _, _) = compile_v2(f, |l| {
        let mut pos = K_FIRST_WIRE_POSITION;
        let public = predicate::Public::allocate(&l, &mut pos);
        let npublic = pos;
        let bv = BitvecLogic::new(&l);
        let io = BitvecIO::new(&bv);
        check_at(pos - npublic, &hash::DIGEST, "digest");
        let digest = io.next::<256>(&mut pos);
        let value = std::array::from_fn(|_| io.next::<8>(&mut pos));
        let preimage = MsoPreimageBytes {
            value,
            len: io.next::<K_HASH_INDEX_BITS>(&mut pos),
        };
        let nblocks = io.next::<8>(&mut pos);
        let private = Private::allocate(&l, &mut pos);
        let sha = MsgDerived::from_fn(K_MAX_SHA_BLOCKS, || io.next(&mut pos));
        let checks = predicate::assert_predicate(
            &l,
            public,
            private,
            preimage,
            Some(MsoHash {
                nblocks,
                digest,
                sha,
            }),
        );
        (l.assert_all("mole_hash", &checks), npublic)
    });
    segment_circuit_v2(f, c.into_builder().build())
}
