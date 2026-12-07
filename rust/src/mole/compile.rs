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
//! - The COSE_Sign1 prefix of `M`, and the MSO's `docType`, validity and
//!   `secret_com` item, using mdoc's checks.
//! - Commitment and nullifier derivation, and `nf_idx < rate_limit`.

use crate::{
    circuits::{
        analog_adder::AnalogAdder,
        arithmetic::Arithmetic,
        bitvec::{Bitvec, BitvecIO, BitvecLogic, V256, V32, V8},
        boolean::{Bitw, Boolean, BooleanIO},
        sha256msg::{Derived as MsgDerived, Sha256Msg},
    },
    compile::{
        algebra::{gf2_128::Gf2_128Field as BF, CompileBinaryField},
        logic::{Eltw, Logic, LogicIO},
    },
    core::algebra::AlgebraicField,
    mdoc::{
        circuits::{
            hash::{
                AttrDerived, AttrGiven, AttrPreimageBytes, Derived as MdocDerived,
                Given as MdocGiven, HashIndex, MdocHash, MsoPreimageBytes,
            },
            mso_attribute::{AttrSlice, DisclosedAttribute, FieldLocator},
        },
        proto::{
            hash::constants::{
                K_DOC_TYPE_BYTES, K_HASH_INDEX_BITS, K_MSO_PREIMAGE_LEN, K_NAMESPACE_BYTES,
                K_TIMESTAMP_DIGITS,
            },
            mso_attribute::constants::{
                K_ATTR_ID_BYTES, K_ATTR_INDEX_BITS, K_ATTR_PREIMAGE_LEN, K_ATTR_VALUE_BYTES,
            },
        },
    },
    mldsa::{
        compile::{
            circuits::{allocate_witness_with_rate, Shake256},
            MlDsaPredicate, MlDsaWires,
        },
        proto::{BinaryKeccak, MlDsaParams, N},
    },
    mole::proto::{
        cose_prefix, ANCHORS, ANCHOR_INDEX_BITS, COMMIT_DOMAIN_TAG, COMMIT_PREIMAGE_LEN, DOC_TYPE,
        ITEM_BYTES, MSO_OFFSET, MU_BLOCKS, MU_PREFIX, MU_WITNESS_BYTES, NAMESPACE,
        NULLIFIER_DOMAIN_TAG, NULLIFIER_PREIMAGE_LEN, RATE_BITS, SECRET_COM_ID, SHAKE256_RATE,
        SHA_BLOCKS, SIGNED_MAX, TR_BYTES, anchor_chunks,
    },
};

pub(crate) struct MolePredicate;

pub(crate) struct Public<L: Logic> {
    /// Anchor entries `pk || tr`, 16 bytes per field element.
    anchors: Vec<Vec<Eltw<L>>>,
    context_hash: [V8<L>; 32],
    rate_limit: Bitvec<L, RATE_BITS>,
    nullifier: V256<L>,
    /// Digits of `now`.
    now: [V8<L>; K_TIMESTAMP_DIGITS.len()],
}

impl MlDsaPredicate for MolePredicate {
    type Public<L: LogicIO<F = BF>> = Public<L>;

    fn allocate_public<P: MlDsaParams, L: LogicIO<F = BF>>(
        &self,
        l: &L,
        pos: &mut usize,
    ) -> Public<L> {
        let bv = BitvecLogic::new(l);
        let io = BitvecIO::new(&bv);
        Public {
            anchors: (0..ANCHORS)
                .map(|_| (0..anchor_chunks::<P>()).map(|_| l.next(pos)).collect())
                .collect(),
            context_hash: std::array::from_fn(|_| io.next(pos)),
            rate_limit: io.next(pos),
            nullifier: io.next(pos),
            now: std::array::from_fn(|_| io.next(pos)),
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
        let doc_type_offset: HashIndex<L> = io.next(pos);
        let valid_from_offset: HashIndex<L> = io.next(pos);
        let valid_until_offset: HashIndex<L> = io.next(pos);
        let value_digests_offset: HashIndex<L> = io.next(pos);
        let namespace_offset: HashIndex<L> = io.next(pos);
        let digest_offset: HashIndex<L> = io.next(pos);
        let item = AttrPreimageBytes {
            data: std::array::from_fn(|i| {
                if i < ITEM_BYTES {
                    io.next(pos)
                } else {
                    bv.zero()
                }
            }),
            len: io.next(pos),
        };
        let field_locator = FieldLocator {
            slot_position: std::array::from_fn(|_| io.next(pos)),
            length: std::array::from_fn(|_| io.next(pos)),
            permutation: std::array::from_fn(|_| io.next(pos)),
        };
        let item_sha = MsgDerived::from_fn(SHA_BLOCKS, || io.next::<32>(pos));
        let secret: [V8<L>; 32] = std::array::from_fn(|_| io.next(pos));
        let opening: [V8<L>; 32] = std::array::from_fn(|_| io.next(pos));
        let nf_idx: Bitvec<L, RATE_BITS> = io.next(pos);
        let commitment_sha = MsgDerived::from_fn(SHA_BLOCKS, || io.next::<32>(pos));
        let nullifier_sha = MsgDerived::from_fn(SHA_BLOCKS, || io.next::<32>(pos));

        let links = mu_witness.links(l);
        let shake = Shake256::with_keccak(l, keccak);
        let mut entry = public_key_bytes::<P, L>(&bv, &mldsa);
        entry.extend(tr.iter().cloned());
        let mut checks = vec![assert_anchor(l, &bv, &entry, &anchor_index, &public.anchors)];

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

        let sha = Sha256Msg::<L, SHA_BLOCKS>::new(l);
        let commitment = digest_bytes(&bv, &commitment_sha);
        checks.push(assert_fixed_sha(
            &sha,
            l,
            &bv,
            &commit_preimage(&bv, &secret, &opening),
            COMMIT_PREIMAGE_LEN,
            &commitment_sha,
        ));
        checks.push(sha.assert_message_hash(
            &crate::circuits::sha256msg::Given {
                padded_preimage: pad_fixed(
                    &bv,
                    nullifier_message(&bv, &secret, &public.context_hash, &nf_idx),
                    NULLIFIER_PREIMAGE_LEN,
                ),
                nblocks: bv.of_u64::<2>(SHA_BLOCKS as u64),
                length_bytes: bv.of_u64::<64>(NULLIFIER_PREIMAGE_LEN as u64),
                expected_hash: public.nullifier.clone(),
            },
            &nullifier_sha,
        ));
        checks.push(boolean.assert_true(
            "nf_idx_below_rate_limit",
            &bv.lt(&nf_idx, &public.rate_limit),
        ));

        let zero256 = bv.zero::<256>();
        let zero_index = bv.zero::<K_HASH_INDEX_BITS>();
        let mut value = vec![bv.of_u8(0x58), bv.of_u8(0x20)];
        value.extend(commitment.iter().cloned());
        let given = MdocGiven {
            disclosed_attributes: vec![DisclosedAttribute {
                expected_name: constant_slice::<L, K_ATTR_ID_BYTES>(&bv, &text(SECRET_COM_ID)),
                expected_cbor_value: wire_slice::<L, K_ATTR_VALUE_BYTES>(&bv, &value),
                enabled: boolean.trueb(),
                comparison: None,
            }],
            now: public.now,
            suppress_doc_type_check: boolean.falseb(),
            expected_doc_type: constant_slice::<L, K_DOC_TYPE_BYTES>(&bv, DOC_TYPE),
            expected_namespace: constant_slice::<L, K_NAMESPACE_BYTES>(&bv, NAMESPACE),
            preimage,
            nblocks: bv.zero(),
            issuer_sig_e: zero256.clone(),
            device_pk: (zero256.clone(), zero256),
            doc_type_offset_in_preimage: doc_type_offset,
            valid_from_offset_in_preimage: valid_from_offset,
            valid_until_offset_in_preimage: valid_until_offset,
            dev_key_info_offset_in_preimage: zero_index,
            value_digests_offset_in_preimage: value_digests_offset,
            namespace_offset_in_preimage: namespace_offset,
            attribute_given: vec![AttrGiven {
                preimage: item,
                mso_digest_offset_in_preimage: digest_offset,
                field_locator,
            }],
            structure: None,
        };
        let derived = MdocDerived {
            attribute_derived: vec![AttrDerived {
                sha_derived: item_sha,
            }],
            sha_derived: MsgDerived {
                sha_derived: vec![],
            },
        };
        let mdoc = MdocHash::with_required_attributes(l).with_two_block_items();
        let bytes = given.preimage.value.to_vec();
        checks.extend([
            mdoc.assert_mso_doc_type(&given, &bytes),
            mdoc.assert_mso_namespace(&given, &bytes),
            mdoc.assert_mso_validity(&given, &bytes),
            mdoc.assert_mso_value_digests(&given, &bytes),
            mdoc.assert_attributes(&given, &derived, &bytes),
        ]);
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

fn text(s: &[u8]) -> Vec<u8> {
    let mut out = vec![0x60 + s.len() as u8];
    out.extend_from_slice(s);
    out
}

fn constant_slice<L: LogicIO, const W: usize>(
    bv: &BitvecLogic<L>,
    bytes: &[u8],
) -> AttrSlice<L, W> {
    AttrSlice {
        data: std::array::from_fn(|i| bv.of_u8(bytes.get(i).copied().unwrap_or(0))),
        len: bv.of_u64::<K_ATTR_INDEX_BITS>(bytes.len() as u64),
    }
}

fn wire_slice<L: LogicIO, const W: usize>(bv: &BitvecLogic<L>, bytes: &[V8<L>]) -> AttrSlice<L, W> {
    AttrSlice {
        data: std::array::from_fn(|i| bytes.get(i).cloned().unwrap_or_else(|| bv.zero())),
        len: bv.of_u64::<K_ATTR_INDEX_BITS>(bytes.len() as u64),
    }
}

/// SHA-256 padding of a fixed-length message to `SHA_BLOCKS` blocks.
fn pad_fixed<L: LogicIO>(bv: &BitvecLogic<L>, mut msg: Vec<V8<L>>, len: usize) -> Vec<V8<L>> {
    assert_eq!(msg.len(), len);
    let total = SHA_BLOCKS * 64;
    msg.push(bv.of_u8(0x80));
    msg.resize_with(total - 8, || bv.zero());
    msg.extend(((len as u64) * 8).to_be_bytes().map(|b| bv.of_u8(b)));
    msg
}

fn tagged<L: LogicIO>(bv: &BitvecLogic<L>, tag: &[u8]) -> Vec<V8<L>> {
    let mut out = vec![bv.of_u8(tag.len() as u8)];
    out.extend(tag.iter().map(|&b| bv.of_u8(b)));
    out
}

fn commit_preimage<L: LogicIO>(
    bv: &BitvecLogic<L>,
    secret: &[V8<L>; 32],
    opening: &[V8<L>; 32],
) -> Vec<V8<L>> {
    let mut msg = tagged(bv, COMMIT_DOMAIN_TAG);
    msg.extend(secret.iter().cloned());
    msg.extend(opening.iter().cloned());
    pad_fixed(bv, msg, COMMIT_PREIMAGE_LEN)
}

fn nullifier_message<L: LogicIO>(
    bv: &BitvecLogic<L>,
    secret: &[V8<L>; 32],
    context_hash: &[V8<L>; 32],
    nf_idx: &Bitvec<L, RATE_BITS>,
) -> Vec<V8<L>> {
    let mut msg = tagged(bv, NULLIFIER_DOMAIN_TAG);
    msg.extend(secret.iter().cloned());
    msg.extend(context_hash.iter().cloned());
    msg.extend([bv.zero(), bv.zero(), bv.zero()]);
    msg.push(bv.from_fn::<8, _>(|j| {
        if j < RATE_BITS {
            nf_idx.bit(j).clone()
        } else {
            Boolean::new(bv.logic()).falseb()
        }
    }));
    msg
}

/// Fixed-length SHA-256. The digest is read from the SHA intermediate values,
/// without a separate digest witness.
fn assert_fixed_sha<L: LogicIO>(
    sha: &Sha256Msg<'_, L, SHA_BLOCKS>,
    l: &L,
    bv: &BitvecLogic<L>,
    padded: &[V8<L>],
    len: usize,
    derived: &MsgDerived<V32<L>>,
) -> L::Assertions
where
    L::F: crate::circuits::analog_adder::FieldWrappingSum,
{
    let nblocks = bv.of_u64::<2>(SHA_BLOCKS as u64);
    let length = bv.of_u64::<64>(len as u64);
    l.assert_all(
        "fixed_sha",
        &[
            sha.assert_nblocks(&nblocks, &length),
            sha.assert_length(&nblocks, &length, padded),
            sha.assert_intermediate_hashes(padded, &derived.sha_derived),
            sha.assert_sha_padding(&nblocks, &length, padded),
        ],
    )
}

/// Digest bytes from the last block's SHA intermediate values.
fn digest_bytes<L: LogicIO>(bv: &BitvecLogic<L>, derived: &MsgDerived<V32<L>>) -> [V8<L>; 32] {
    let h = &derived.sha_derived[SHA_BLOCKS - 1].h1;
    std::array::from_fn(|i| {
        let word = &h[i / 4];
        let shift = (3 - i % 4) * 8;
        bv.from_fn::<8, _>(|k| word.bit(shift + k).clone())
    })
}

const _: () = assert!(K_MSO_PREIMAGE_LEN <= MU_WITNESS_BYTES);
const _: () = assert!(ITEM_BYTES <= K_ATTR_PREIMAGE_LEN);
