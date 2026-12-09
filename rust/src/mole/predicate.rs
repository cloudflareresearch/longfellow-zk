// SPDX-License-Identifier: Apache-2.0

//! MOLE checks over GF(2^128), shared by both signature schemes: the MSO's
//! `docType`, validity and `secret_com` item, using mdoc's checks; the
//! commitment and nullifier derivation; and `nf_idx < rate_limit`.

use crate::{
    circuits::{
        bitvec::{Bitvec, BitvecIO, BitvecLogic, V256, V32, V8},
        boolean::Boolean,
        sha256msg::{Derived as MsgDerived, Sha256Msg},
    },
    compile::{algebra::gf2_128::Gf2_128Field as BF, logic::LogicIO},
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
                K_DOC_TYPE_BYTES, K_HASH_INDEX_BITS, K_NAMESPACE_BYTES, K_TIMESTAMP_DIGITS,
            },
            mso_attribute::constants::{
                K_ATTR_ID_BYTES, K_ATTR_INDEX_BITS, K_ATTR_PREIMAGE_LEN, K_ATTR_VALUE_BYTES,
            },
        },
    },
    mole::proto::{
        COMMIT_DOMAIN_TAG, COMMIT_PREIMAGE_LEN, DOC_TYPE, ITEM_BYTES, NAMESPACE,
        NULLIFIER_DOMAIN_TAG, NULLIFIER_PREIMAGE_LEN, RATE_BITS, SECRET_COM_ID, SHA_BLOCKS,
    },
};

/// Public inputs, after any scheme-specific ones.
pub(crate) struct Public<L: LogicIO> {
    context_hash: [V8<L>; 32],
    rate_limit: Bitvec<L, RATE_BITS>,
    nullifier: V256<L>,
    /// Digits of `now`.
    now: [V8<L>; K_TIMESTAMP_DIGITS.len()],
}

impl<L: LogicIO<F = BF>> Public<L> {
    pub(crate) fn allocate(l: &L, pos: &mut usize) -> Self {
        let bv = BitvecLogic::new(l);
        let io = BitvecIO::new(&bv);
        Self {
            context_hash: std::array::from_fn(|_| io.next(pos)),
            rate_limit: io.next(pos),
            nullifier: io.next(pos),
            now: std::array::from_fn(|_| io.next(pos)),
        }
    }
}

/// Private witness, after any scheme-specific one.
pub(crate) struct Private<L: LogicIO> {
    /// Locations of `docType`, `validFrom`, `validUntil`, `valueDigests`, the
    /// namespace and the item's digest entry, in the signed message.
    offsets: [HashIndex<L>; 6],
    item: AttrPreimageBytes<L>,
    field_locator: FieldLocator<L>,
    item_sha: MsgDerived<V32<L>>,
    secret: [V8<L>; 32],
    opening: [V8<L>; 32],
    nf_idx: Bitvec<L, RATE_BITS>,
    commitment_sha: MsgDerived<V32<L>>,
    nullifier_sha: MsgDerived<V32<L>>,
}

impl<L: LogicIO<F = BF>> Private<L> {
    pub(crate) fn allocate(l: &L, pos: &mut usize) -> Self {
        let bv = BitvecLogic::new(l);
        let io = BitvecIO::new(&bv);
        Self {
            offsets: std::array::from_fn(|_| io.next(pos)),
            item: AttrPreimageBytes {
                data: std::array::from_fn(|i| {
                    if i < ITEM_BYTES {
                        io.next(pos)
                    } else {
                        bv.zero()
                    }
                }),
                len: io.next(pos),
            },
            field_locator: FieldLocator {
                slot_position: std::array::from_fn(|_| io.next(pos)),
                length: std::array::from_fn(|_| io.next(pos)),
                permutation: std::array::from_fn(|_| io.next(pos)),
            },
            item_sha: MsgDerived::from_fn(SHA_BLOCKS, || io.next::<32>(pos)),
            secret: std::array::from_fn(|_| io.next(pos)),
            opening: std::array::from_fn(|_| io.next(pos)),
            nf_idx: io.next(pos),
            commitment_sha: MsgDerived::from_fn(SHA_BLOCKS, || io.next::<32>(pos)),
            nullifier_sha: MsgDerived::from_fn(SHA_BLOCKS, || io.next::<32>(pos)),
        }
    }
}

/// SHA-256 of the signed message, for a scheme that signs its digest.
pub(crate) struct MsoHash<L: LogicIO> {
    pub(crate) nblocks: V8<L>,
    pub(crate) digest: V256<L>,
    pub(crate) sha: MsgDerived<V32<L>>,
}

/// Asserts the MSO checks on the signed message `preimage`, the commitment,
/// the nullifier and `nf_idx < rate_limit`. With `mso_hash`, also asserts
/// the ES256 `Sig_structure` envelope and the message digest.
pub(crate) fn assert_predicate<L: LogicIO<F = BF>>(
    l: &L,
    public: Public<L>,
    private: Private<L>,
    preimage: MsoPreimageBytes<L>,
    mso_hash: Option<MsoHash<L>>,
) -> Vec<L::Assertions> {
    let bv = BitvecLogic::new(l);
    let boolean = Boolean::new(l);
    let sha = Sha256Msg::<L, SHA_BLOCKS>::new(l);
    let commitment = digest_bytes(&bv, &private.commitment_sha);
    let mut checks = vec![
        assert_fixed_sha(
            &sha,
            l,
            &bv,
            &commit_preimage(&bv, &private.secret, &private.opening),
            COMMIT_PREIMAGE_LEN,
            &private.commitment_sha,
        ),
        sha.assert_message_hash(
            &crate::circuits::sha256msg::Given {
                padded_preimage: pad_fixed(
                    &bv,
                    nullifier_message(&bv, &private.secret, &public.context_hash, &private.nf_idx),
                    NULLIFIER_PREIMAGE_LEN,
                ),
                nblocks: bv.of_u64::<2>(SHA_BLOCKS as u64),
                length_bytes: bv.of_u64::<64>(NULLIFIER_PREIMAGE_LEN as u64),
                expected_hash: public.nullifier,
            },
            &private.nullifier_sha,
        ),
        boolean.assert_true(
            "nf_idx_below_rate_limit",
            &bv.lt(&private.nf_idx, &public.rate_limit),
        ),
    ];

    let zero256 = bv.zero::<256>();
    let mut value = vec![bv.of_u8(0x58), bv.of_u8(0x20)];
    value.extend(commitment.iter().cloned());
    let [doc_type, valid_from, valid_until, value_digests, namespace, digest] = private.offsets;
    let (nblocks, issuer_sig_e, sha_derived) = match mso_hash {
        Some(h) => (h.nblocks, h.digest, h.sha.sha_derived),
        None => (bv.zero(), zero256.clone(), vec![]),
    };
    let hashed = !sha_derived.is_empty();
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
        nblocks,
        issuer_sig_e,
        device_pk: (zero256.clone(), zero256),
        doc_type_offset_in_preimage: doc_type,
        valid_from_offset_in_preimage: valid_from,
        valid_until_offset_in_preimage: valid_until,
        dev_key_info_offset_in_preimage: bv.zero::<K_HASH_INDEX_BITS>(),
        value_digests_offset_in_preimage: value_digests,
        namespace_offset_in_preimage: namespace,
        attribute_given: vec![AttrGiven {
            preimage: private.item,
            mso_digest_offset_in_preimage: digest,
            field_locator: private.field_locator,
        }],
        structure: None,
    };
    let derived = MdocDerived {
        attribute_derived: vec![AttrDerived {
            sha_derived: private.item_sha,
        }],
        sha_derived: MsgDerived { sha_derived },
    };
    let mdoc = MdocHash::with_required_attributes(l).with_two_block_items();
    let bytes = given.preimage.value.to_vec();
    if hashed {
        checks.extend([
            mdoc.assert_mso_sha256_hash(&given, &derived, &bytes),
            mdoc.assert_mso_envelope(&given, &bytes),
        ]);
    }
    checks.extend([
        mdoc.assert_mso_doc_type(&given, &bytes),
        mdoc.assert_mso_namespace(&given, &bytes),
        mdoc.assert_mso_validity(&given, &bytes),
        mdoc.assert_mso_value_digests(&given, &bytes),
        mdoc.assert_attributes(&given, &derived, &bytes),
    ]);
    checks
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

const _: () = assert!(ITEM_BYTES <= K_ATTR_PREIMAGE_LEN);
