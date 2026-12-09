// SPDX-License-Identifier: Apache-2.0

//! MOLE checks for the issuer-hiding ML-DSA circuit. That circuit verifies an
//! ML-DSA signature on `mu` under the issuer public key `pk = rho || t1`, both
//! private. `mu` is the 64-byte message hash that ML-DSA signs. This adds:
//!
//! - `pk || tr` equals one entry of the public Anchor set, picked by a private
//!   one-hot index. The verifier computes each `tr = SHAKE256(pk, 64)`, so the
//!   circuit does not hash `pk`.
//! - `mu = SHAKE256(tr || 0x00 || 0x00 || M, 64)`, where `M` is the COSE
//!   `Sig_structure` of the MSO, with private length.
//! - The COSE_Sign1 prefix of `M`.
//! - The checks shared with ECDSA, in `mole::predicate`.

use crate::{
    circuits::{
        analog_adder::AnalogAdder,
        arithmetic::Arithmetic,
        bitvec::{Bitvec, BitvecIO, BitvecLogic, V8},
        boolean::{Bitw, Boolean, BooleanIO},
    },
    compile::{
        algebra::{gf2_128::Gf2_128Field as BF, CompileBinaryField},
        logic::{Eltw, LogicIO},
    },
    core::algebra::AlgebraicField,
    mdoc::{
        circuits::hash::{HashIndex, MsoPreimageBytes},
        proto::hash::constants::{K_HASH_INDEX_BITS, K_MSO_PREIMAGE_LEN},
    },
    mldsa::{
        compile::{
            circuits::{allocate_witness_with_rate, Shake256},
            MlDsaPredicate, MlDsaWires,
        },
        proto::{BinaryKeccak, MlDsaParams, N},
    },
    mole::{
        mldsa::proto::{
            anchor_chunks, cose_prefix, MSO_OFFSET, MU_BLOCKS, MU_PREFIX, MU_WITNESS_BYTES,
            SHAKE256_RATE, TR_BYTES,
        },
        predicate::{self, Private},
        proto::{ANCHORS, ANCHOR_INDEX_BITS, SIGNED_MAX},
    },
};

pub(crate) struct MolePredicate;

pub(crate) struct Public<L: LogicIO> {
    /// Anchor entries `pk || tr`, 16 bytes per field element.
    anchors: Vec<Vec<Eltw<L>>>,
    shared: predicate::Public<L>,
}

impl MlDsaPredicate for MolePredicate {
    type Public<L: LogicIO<F = BF>> = Public<L>;

    fn allocate_public<P: MlDsaParams, L: LogicIO<F = BF>>(
        &self,
        l: &L,
        pos: &mut usize,
    ) -> Public<L> {
        Public {
            anchors: (0..ANCHORS)
                .map(|_| (0..anchor_chunks::<P>()).map(|_| l.next(pos)).collect())
                .collect(),
            shared: predicate::Public::allocate(l, pos),
        }
    }

    fn assert_private<P: MlDsaParams, L: LogicIO<F = BF>>(
        &self,
        l: &L,
        pos: &mut usize,
        public: Public<L>,
        mldsa: MlDsaWires<'_, L>,
        keccak: BinaryKeccak,
    ) -> (Vec<L::Assertions>, Vec<(Vec<usize>, Vec<usize>)>) {
        let bv = BitvecLogic::new(l);
        let io = BitvecIO::new(&bv);
        let bio = BooleanIO::new(l);

        // Private witness, in the order the prover writes it.
        let anchor_index: Bitvec<L, ANCHOR_INDEX_BITS> = io.next(pos);
        // tr is checked against the Anchor set.
        let tr: Vec<V8<L>> = (0..TR_BYTES).map(|_| io.next(pos)).collect();
        let message: Vec<V8<L>> = (0..MU_WITNESS_BYTES).map(|_| io.next(pos)).collect();
        let signed_len: HashIndex<L> = io.next(pos);
        let after_end: Vec<Bitw<L>> = (0..MU_WITNESS_BYTES).map(|_| bio.next(pos)).collect();
        let mu_witness = allocate_witness_with_rate(
            &bv,
            pos,
            (MU_BLOCKS - 1) * SHAKE256_RATE,
            1,
            keccak,
            SHAKE256_RATE,
        );
        let shared = Private::allocate(l, pos);

        let links = mu_witness.links(l);
        let shake = Shake256::with_keccak(l, keccak);
        let mut entry = public_key_bytes::<P, L>(&bv, &mldsa);
        entry.extend(tr.iter().cloned());
        let mut checks = vec![assert_anchor(
            l,
            &bv,
            &entry,
            &anchor_index,
            &public.anchors,
        )];

        // mu = SHAKE256(tr || 0x00 || 0x00 || M), and the padding of M.
        let mut buffer = tr.clone();
        buffer.extend([bv.zero(), bv.zero()]);
        buffer.extend(message.iter().cloned());
        let (outputs, mu_check) = shake.assert_absorb_outputs(&buffer, 64, &mu_witness);
        checks.push(mu_check);
        checks.push(assert_message_padding(
            l,
            &message,
            &signed_len,
            &after_end,
            &outputs,
            mldsa.mu,
        ));

        // M as mdoc's MSO preimage.
        let preimage = MsoPreimageBytes {
            value: std::array::from_fn(|i| message[i].clone()),
            len: signed_len,
        };
        let boolean = Boolean::new(l);
        checks.push(boolean.assert_true(
            "signed_len_fits",
            &bv.leq(
                &preimage.len,
                &bv.of_u64::<K_HASH_INDEX_BITS>(SIGNED_MAX as u64),
            ),
        ));
        checks.push(assert_envelope::<P, L>(l, &bv, &preimage));

        checks.extend(predicate::assert_predicate(
            l,
            public.shared,
            shared,
            preimage,
            None,
        ));
        (checks, links)
    }
}

/// `pk = rho || SimpleBitPack(t1, 10)` from the issuer public key bits.
fn public_key_bytes<P: MlDsaParams, L: LogicIO>(
    bv: &BitvecLogic<L>,
    mldsa: &MlDsaWires<'_, L>,
) -> Vec<V8<L>> {
    let t1 = &mldsa.key_bits[P::K * P::L * N * 23..];
    assert_eq!(t1.len(), P::K * N * 10);
    let mut out = mldsa.rho.to_vec();
    out.extend(
        t1.as_chunks::<8>()
            .0
            .iter()
            .map(|bits| bv.from_fn::<8, _>(|i| bits[i].clone())),
    );
    out
}

/// Checks that `pk || tr` equals the Anchor entry at the private index. The
/// one-hot index selects whole entries, so chunks of different Anchors cannot
/// be mixed.
fn assert_anchor<L: LogicIO<F = BF>>(
    l: &L,
    bv: &BitvecLogic<L>,
    entry: &[V8<L>],
    index: &Bitvec<L, ANCHOR_INDEX_BITS>,
    anchors: &[Vec<Eltw<L>>],
) -> L::Assertions {
    let boolean = Boolean::new(l);
    let arithmetic = Arithmetic::new(l);
    let select: Vec<_> = (0..ANCHORS)
        .map(|i| boolean.as_eltw(&bv.eqb(index, &bv.of_u64(i as u64))))
        .collect();
    let bits: Vec<Bitw<L>> = entry
        .iter()
        .flat_map(|byte| (0..8).map(|k| byte.bit(k).clone()))
        .collect();
    assert_eq!(bits.len(), 128 * anchors[0].len());
    l.assert_mapi("anchor_membership", 0..anchors[0].len(), |chunk| {
        let packed = arithmetic.as_eltw_field(&bits[128 * chunk..128 * (chunk + 1)]);
        let selected: Vec<_> = select
            .iter()
            .zip(anchors)
            .map(|(s, a)| l.mul(s, &a[chunk]))
            .collect();
        l.assert_eq("anchor_chunk", &packed, &l.sum(&selected))
    })
}

/// Checks the SHAKE256 padding of `tr || 0x00 || 0x00 || M` for the private
/// length of `M`, and that `mu` is the output after the last block.
///
/// `after_end[i]` is 1 from position `MU_PREFIX + len` on. Its single 0 to 1
/// step at position `T` is tied to the length by `sum_i edge_i x^i = x^T`,
/// with `T = MU_PREFIX + len` and `x` the field generator.
fn assert_message_padding<L: LogicIO<F = BF>>(
    l: &L,
    message: &[V8<L>],
    signed_len: &HashIndex<L>,
    after_end: &[Bitw<L>],
    outputs: &[Vec<V8<L>>],
    mu: &[V8<L>],
) -> L::Assertions {
    let f = l.field();
    let boolean = Boolean::new(l);
    let one = l.one();
    let g = |position: usize| -> Eltw<L> {
        if position < MU_PREFIX {
            l.zero()
        } else {
            boolean.as_eltw(&after_end[position - MU_PREFIX])
        }
    };
    let not = |x: &Eltw<L>| l.add(&one, x);
    let total = MU_BLOCKS * SHAKE256_RATE;
    let mut checks = vec![boolean.assert_true("padding_present", &after_end[after_end.len() - 1])];
    for p in MU_PREFIX + 1..total {
        checks.push(l.assert0("after_end_monotone", &l.mul(&g(p - 1), &not(&g(p)))));
    }
    // The 0 to 1 step of after_end, and the block that contains it.
    let edge: Vec<_> = (MU_PREFIX..total)
        .map(|p| l.mul(&g(p), &not(&g(p - 1))))
        .collect();
    let final_block: Vec<_> = (0..MU_BLOCKS)
        .map(|j| {
            let end = g(SHAKE256_RATE * j + SHAKE256_RATE - 1);
            if SHAKE256_RATE * j < MU_PREFIX + 1 {
                end
            } else {
                l.mul(&end, &not(&g(SHAKE256_RATE * j - 1)))
            }
        })
        .collect();
    let x = f.generator();
    let mut power = f.one();
    let mut powers = Vec::with_capacity(total);
    for _ in 0..total {
        powers.push(power);
        power = f.mulf(&power, &x);
    }
    let located = l.sum(
        &edge
            .iter()
            .enumerate()
            .map(|(i, e)| l.mulk(&powers[MU_PREFIX + i], e))
            .collect::<Vec<_>>(),
    );
    let mut expected = l.konst(&powers[MU_PREFIX]);
    let mut square = x;
    for k in 0..K_HASH_INDEX_BITS {
        let factor = l.add(
            &one,
            &l.mulk(
                &f.addf(&square, &f.one()),
                &boolean.as_eltw(signed_len.bit(k)),
            ),
        );
        expected = l.mul(&expected, &factor);
        square = f.mulf(&square, &square);
    }
    checks.push(l.assert_eq("padding_position", &located, &expected));
    // Padding bytes 0x1f 0x00 ... 0x80, or 0x9f if there is only one.
    for (i, byte) in message.iter().enumerate() {
        let p = MU_PREFIX + i;
        let block = p / SHAKE256_RATE;
        let last = p % SHAKE256_RATE == SHAKE256_RATE - 1;
        let guard = l.mul(&g(p), &final_block[block]);
        for k in 0..8 {
            let mut want = l.mulk(
                &if 0x1f >> k & 1 == 1 {
                    f.one()
                } else {
                    f.zero()
                },
                &edge[i],
            );
            if last && k == 7 {
                want = l.add(&want, &one);
            }
            let diff = l.add(&boolean.as_eltw(byte.bit(k)), &want);
            checks.push(l.assert0("padding_byte", &l.mul(&guard, &diff)));
        }
    }
    // mu is the output after the last block.
    for (m, mu_byte) in mu.iter().enumerate() {
        for k in 0..8 {
            let selected = l.sum(
                &final_block
                    .iter()
                    .zip(outputs)
                    .map(|(h, out)| l.mul(h, &boolean.as_eltw(out[m].bit(k))))
                    .collect::<Vec<_>>(),
            );
            checks.push(l.assert_eq("mu_selected", &boolean.as_eltw(mu_byte.bit(k)), &selected));
        }
    }
    l.assert_all("message_padding", &checks)
}

/// Checks the COSE_Sign1 `Sig_structure` prefix for this parameter set and
/// its two length fields.
///
/// mdoc's offset checks assume the ES256 prefix, which is one byte shorter.
/// So an offset may point at the MSO map header. This is harmless, since no
/// key pattern starts with a map header byte.
fn assert_envelope<P: MlDsaParams, L: LogicIO<F = BF>>(
    l: &L,
    bv: &BitvecLogic<L>,
    preimage: &MsoPreimageBytes<L>,
) -> L::Assertions {
    let prefix = cose_prefix::<P>();
    let b = &preimage.value;
    let boolean = Boolean::new(l);
    let fixed = |at: usize, want: &[u8]| {
        l.assert_mapi("envelope_bytes", 0..want.len(), |i| {
            boolean.assert_true("byte", &bv.eqb(&b[at + i], &bv.of_u8(want[i])))
        })
    };
    let be16 = |at: usize| bv.from_fn::<16, _>(|i| b[at + 1 - i / 8].bit(i % 8).clone());
    let length = bv.zext::<K_HASH_INDEX_BITS, 17>(&preimage.len);
    let adder = AnalogAdder::new(l);
    let outer = adder.assert_wrapping_sum(
        &length,
        &[&[
            bv.zext::<16, 17>(&be16(prefix.len())),
            bv.of_u64::<17>((prefix.len() + 2) as u64),
        ]],
    );
    let inner = adder.assert_wrapping_sum(
        &length,
        &[&[
            bv.zext::<16, 17>(&be16(prefix.len() + 5)),
            bv.of_u64::<17>(MSO_OFFSET as u64),
        ]],
    );
    l.assert_all(
        "envelope",
        &[
            fixed(0, &prefix),
            fixed(prefix.len() + 2, &[0xd8, 0x18, 0x59]),
            outer,
            inner,
            boolean.assert_true("map_type", &bv.eqmask(&b[MSO_OFFSET], 0xa0, 0xe0)),
        ],
    )
}

const _: () = assert!(K_MSO_PREIMAGE_LEN <= MU_WITNESS_BYTES);
