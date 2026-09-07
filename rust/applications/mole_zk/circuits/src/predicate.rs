// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

// Predicate circuit for the secret_com application. It authenticates an
// unexpired secret_com commitment, derives a redemption-context nullifier from its
// opening, and enforces `nf_idx < rate_limit`. A shared MAC binds its
// private MSO digest to the signature circuit.
//
// It reuses mdoc's hash, validity, and attribute checks directly because this
// application has no device binding. Unused mdoc inputs are constants, not
// wires.

use circuits_bitvec::{Bitvec, BitvecIO, BitvecLogic, V256, V8};
use circuits_boolean::Boolean;
use compile_logic::{Eltw, LogicIO};
use mdoc_zk_circuits::{
    hash::{
        circuit::{
            AttrDerived as MdocAttrDerived, AttrGiven as MdocAttrGiven, Derived as MdocDerived,
            Given as MdocGiven, HashIndex, MsoPreimageBytes,
        },
        constants::{K_HASH_INDEX_BITS, K_MAX_SHA_BLOCKS},
    },
    mso_attribute::{
        constants::{K_ATTR_INDEX_BITS, K_ATTR_PREIMAGE_LEN},
        AttrSlice, DisclosedAttribute, FieldLocator,
    },
    traits::MdocHashCompileField,
};

use crate::constants::{
    K_COMMIT_DOMAIN_TAG, K_COMMIT_PREIMAGE_LEN, K_MOLE_INDEX_BITS, K_NULLIFIER_DOMAIN_TAG,
    K_NULLIFIER_PREIMAGE_LEN, K_PREIMAGE_SHA_BLOCKS, K_SECRET_COM_DOC_TYPE, K_SECRET_COM_ID,
};

/// Bit-width shared by the private nullifier index (`nf_idx`) and the
/// public rate limit (`rate_limit`).
pub type IndexBits<L> = Bitvec<L, K_MOLE_INDEX_BITS>;

/// Fixed-width `YYYY-MM-DDTHH:MM:SSZ` timestamp.
pub const K_TIMESTAMP_LEN: usize = mdoc_zk_circuits::hash::constants::K_TIMESTAMP_LEN;

pub struct Given<L: LogicIO> {
    // Public inputs.
    pub redemption_context_hash: [V8<L>; 32],
    pub rate_limit: IndexBits<L>,
    pub nullifier: V256<L>,
    // The current time of presenting the credential.
    pub verification_time: [V8<L>; K_TIMESTAMP_LEN],
    /// Shared two-word MAC tag over `issuer_sig_e`.
    pub mac_tag: [Eltw<L>; 2],
    /// Transcript-derived MAC challenge shared with the signature circuit.
    pub mac_av: Eltw<L>,

    // Private witness.
    /// Padded COSE_Sign1-wrapped MSO preimage.
    pub preimage: MsoPreimageBytes<L>,
    pub nblocks: V8<L>,
    /// MSO digest shared privately with the signature circuit.
    pub issuer_sig_e: V256<L>,
    /// Location of the MSO's `docType` key.
    pub doc_type_offset_in_preimage: HashIndex<L>,
    pub valid_from_offset_in_preimage: HashIndex<L>,
    pub valid_until_offset_in_preimage: HashIndex<L>,
    /// Padded bytes of the secret_com `IssuerSignedItem`.
    pub attribute_preimage: AttrSlice<L, K_ATTR_PREIMAGE_LEN>,
    /// Locations of the item's four CBOR fields.
    pub field_locator: FieldLocator<L>,
    /// Location of the item's signed digest entry in the MSO.
    pub mso_digest_offset_in_preimage: HashIndex<L>,

    pub secret: [V8<L>; 32],
    pub opening_randomness: [V8<L>; 32],
    pub nf_idx: IndexBits<L>,

    /// Private MAC pad shared with the signature circuit.
    pub mac_ap: [Eltw<L>; 2],
}

/// Private SHA-256 intermediate witness values.
pub struct Derived<L: LogicIO> {
    pub mso_sha: circuits_sha256msg::Derived<L>,
    pub attribute_sha: circuits_sha256msg::Derived<L>,
    pub commitment_sha: circuits_sha256msg::Derived<L>,
    pub nullifier_sha: circuits_sha256msg::Derived<L>,
}

pub struct MolePredicate<'a, L: LogicIO>
where L::F: MdocHashCompileField
{
    logic: &'a L,
    bv: BitvecLogic<'a, L>,
    boolean: Boolean<'a, L>,
    mdoc_hash: mdoc_zk_circuits::hash::MdocHash<'a, L>,
    sha: circuits_sha256msg::Sha256Msg<'a, L, K_PREIMAGE_SHA_BLOCKS>,
    mac: circuits_mac_gf128::circuit::MAC<'a, L>,
}

impl<'a, L: LogicIO> MolePredicate<'a, L>
where L::F: MdocHashCompileField
{
    pub fn new(logic: &'a L) -> Self {
        Self {
            logic,
            bv: BitvecLogic::new(logic),
            boolean: Boolean::new(logic),
            mdoc_hash: mdoc_zk_circuits::hash::MdocHash::new(logic, 1),
            sha: circuits_sha256msg::Sha256Msg::new(logic),
            mac: circuits_mac_gf128::circuit::MAC::new(logic),
        }
    }

    /// Asserts MSO validity and attribute authentication, commitment and
    /// nullifier derivation, and `nf_idx < rate_limit`.
    pub fn assert_predicate(&self, given: &Given<L>, derived: &Derived<L>) -> L::Assertions {
        self.logic.assert_all(
            "assert_predicate",
            &[
                self.assert_mso_and_attribute(given, derived),
                self.assert_commitment_preimage(given, &derived.commitment_sha),
                self.assert_nullifier(given, &derived.nullifier_sha),
                self.boolean.assert_true(
                    "nf_idx_below_rate_limit",
                    &self.bv.lt(&given.nf_idx, &given.rate_limit),
                ),
            ],
        )
    }

    /// Adds the shared MAC constraint. The prover commits both witnesses before
    /// deriving `mac_av`, preventing adaptation of either MAC pad to a
    /// different digest.
    pub fn assert_predicate_and_mac(
        &self,
        given: &Given<L>,
        derived: &Derived<L>,
    ) -> L::Assertions {
        self.logic.assert_all(
            "assert_predicate_and_mac",
            &[
                self.assert_predicate(given, derived),
                self.assert_mac(given),
            ],
        )
    }

    fn assert_mac(&self, given: &Given<L>) -> L::Assertions {
        self.mac.assert_mac(&circuits_mac_gf128::circuit::Given {
            message: given.issuer_sig_e.clone(),
            mac_av: given.mac_av.clone(),
            mac_ap: given.mac_ap.clone(),
            tag: given.mac_tag.clone(),
        })
    }

    fn assert_mso_and_attribute(&self, given: &Given<L>, derived: &Derived<L>) -> L::Assertions {
        let (mdoc_given, mdoc_derived) = self.build_mdoc_given(given, derived);
        let preimage = mdoc_given.preimage.value.to_vec();
        self.logic.assert_all(
            "assert_mso_and_attribute",
            &[
                self.mdoc_hash
                    .assert_mso_sha256_hash(&mdoc_given, &mdoc_derived, &preimage),
                self.mdoc_hash.assert_mso_doc_type(&mdoc_given, &preimage),
                self.mdoc_hash.assert_mso_validity(&mdoc_given, &preimage),
                self.mdoc_hash
                    .assert_attributes(&mdoc_given, &mdoc_derived, &preimage),
            ],
        )
    }

    /// Builds inputs for the reused mdoc assertions. Unused device-binding
    /// fields are constants so they do not consume witness wires.
    fn build_mdoc_given(
        &self,
        given: &Given<L>,
        derived: &Derived<L>,
    ) -> (MdocGiven<L>, MdocDerived<L>) {
        let zero_v256 = self.bv.zero::<256>();
        let zero_hash_index = self.bv.zero::<K_HASH_INDEX_BITS>();
        let mdoc_given = MdocGiven {
            disclosed_attributes: vec![DisclosedAttribute {
                expected_name: self.secret_com_name(),
                // Read the commitment from the SHA intermediate values.
                expected_cbor_value: self
                    .commitment_cbor_value(&self.commitment_bytes(&derived.commitment_sha)),
            }],
            now: given.verification_time.clone(),
            suppress_doc_type_check: self.boolean.falseb(),
            expected_doc_type: self.secret_com_doc_type(),
            preimage: given.preimage.clone(),
            nblocks: given.nblocks.clone(),
            issuer_sig_e: given.issuer_sig_e.clone(),
            device_pk: (zero_v256.clone(), zero_v256),
            doc_type_offset_in_preimage: given.doc_type_offset_in_preimage.clone(),
            valid_from_offset_in_preimage: given.valid_from_offset_in_preimage.clone(),
            valid_until_offset_in_preimage: given.valid_until_offset_in_preimage.clone(),
            dev_key_info_offset_in_preimage: zero_hash_index.clone(),
            value_digests_offset_in_preimage: zero_hash_index,
            attribute_given: vec![MdocAttrGiven {
                preimage: given.attribute_preimage.clone(),
                mso_digest_offset_in_preimage: given.mso_digest_offset_in_preimage.clone(),
                field_locator: given.field_locator.clone(),
            }],
            mac_e: [self.logic.zero(), self.logic.zero()],
            mac_device_pkx: [self.logic.zero(), self.logic.zero()],
            mac_device_pky: [self.logic.zero(), self.logic.zero()],
            mac_av: self.logic.zero(),
            mac_ap: std::array::from_fn(|_| [self.logic.zero(), self.logic.zero()]),
        };
        let mdoc_derived = MdocDerived {
            attribute_derived: vec![MdocAttrDerived {
                sha_derived: derived.attribute_sha.clone(),
            }],
            sha_derived: derived.mso_sha.clone(),
        };
        (mdoc_given, mdoc_derived)
    }

    /// Constrains the commitment hash without a separate digest witness.
    fn assert_commitment_preimage(
        &self,
        given: &Given<L>,
        derived: &circuits_sha256msg::Derived<L>,
    ) -> L::Assertions {
        let padded_preimage = self.build_commit_preimage(given);
        let nblocks = self.bv.of_u64::<2>(K_PREIMAGE_SHA_BLOCKS as u64);
        let length_bytes = self.bv.of_u64::<64>(K_COMMIT_PREIMAGE_LEN as u64);
        self.logic.assert_all(
            "assert_commitment_preimage",
            &[
                self.sha.assert_nblocks(&nblocks, &length_bytes),
                self.sha
                    .assert_length(&nblocks, &length_bytes, &padded_preimage),
                self.sha
                    .assert_intermediate_hashes(&padded_preimage, derived),
                self.sha
                    .assert_sha_padding(&nblocks, &length_bytes, &padded_preimage),
            ],
        )
    }

    fn assert_nullifier(
        &self,
        given: &Given<L>,
        derived: &circuits_sha256msg::Derived<L>,
    ) -> L::Assertions {
        let sha_given = circuits_sha256msg::Given {
            padded_preimage: self.build_nullifier_preimage(given),
            nblocks: self.bv.of_u64::<2>(K_PREIMAGE_SHA_BLOCKS as u64),
            length_bytes: self.bv.of_u64::<64>(K_NULLIFIER_PREIMAGE_LEN as u64),
            expected_hash: given.nullifier.clone(),
        };
        self.sha.assert_message_hash(&sha_given, derived)
    }

    /// domain("LF-COMMIT-v1", secret[32], opening_randomness[32]).
    fn build_commit_preimage(&self, given: &Given<L>) -> Vec<V8<L>> {
        let mut blk = Vec::with_capacity(K_PREIMAGE_SHA_BLOCKS * 64);
        blk.push(self.bv.of_u8(K_COMMIT_DOMAIN_TAG.len() as u8));
        blk.extend(K_COMMIT_DOMAIN_TAG.iter().map(|&b| self.bv.of_u8(b)));
        blk.extend(given.secret.iter().cloned());
        blk.extend(given.opening_randomness.iter().cloned());
        blk.extend(self.sha_padding(K_COMMIT_PREIMAGE_LEN));
        blk
    }

    /// domain("LF-NULLIFIER-v1", secret[32], redemption_context_hash[32],
    /// u32_be(nf_idx)).
    fn build_nullifier_preimage(&self, given: &Given<L>) -> Vec<V8<L>> {
        let mut blk = Vec::with_capacity(K_PREIMAGE_SHA_BLOCKS * 64);
        blk.push(self.bv.of_u8(K_NULLIFIER_DOMAIN_TAG.len() as u8));
        blk.extend(K_NULLIFIER_DOMAIN_TAG.iter().map(|&b| self.bv.of_u8(b)));
        blk.extend(given.secret.iter().cloned());
        blk.extend(given.redemption_context_hash.iter().cloned());
        // u32_be(nf_idx): nf_idx fits in K_MOLE_INDEX_BITS bits, so only
        // the low bits of the last byte are ever nonzero.
        blk.push(self.bv.of_u8(0));
        blk.push(self.bv.of_u8(0));
        blk.push(self.bv.of_u8(0));
        blk.push(self.nf_idx_byte(&given.nf_idx));
        blk.extend(self.sha_padding(K_NULLIFIER_PREIMAGE_LEN));
        blk
    }

    /// SHA-256 padding for a fixed-length preimage.
    fn sha_padding(&self, msg_len: usize) -> Vec<V8<L>> {
        let total_len = K_PREIMAGE_SHA_BLOCKS * 64;
        let mut out = Vec::with_capacity(total_len - msg_len);
        out.push(self.bv.of_u8(0x80));
        for _ in msg_len + 1..total_len - 8 {
            out.push(self.bv.of_u8(0));
        }
        let bit_len = (msg_len as u64) * 8;
        for i in 0..8 {
            out.push(self.bv.of_u8(((bit_len >> (8 * (7 - i))) & 0xff) as u8));
        }
        out
    }

    fn nf_idx_byte(&self, nf_idx: &IndexBits<L>) -> V8<L> {
        let zero = self.boolean.falseb();
        self.bv.from_fn::<8, _>(|j| {
            if j < K_MOLE_INDEX_BITS {
                nf_idx.bit(j).clone()
            } else {
                zero.clone()
            }
        })
    }

    /// Returns the commitment SHA digest in big-endian byte order.
    fn commitment_bytes(&self, derived: &circuits_sha256msg::Derived<L>) -> [V8<L>; 32] {
        let h1 = &derived[K_PREIMAGE_SHA_BLOCKS - 1].h1;
        std::array::from_fn(|byte_idx| {
            let word = &h1[byte_idx / 4];
            let bit_offset = (3 - byte_idx % 4) * 8;
            self.bv
                .from_fn::<8, _>(|k| word.bit(bit_offset + k).clone())
        })
    }

    /// Padded CBOR text-string encoding of `secret_com`.
    fn secret_com_name(&self) -> AttrSlice<L, 32> {
        let mut data: [V8<L>; 32] = std::array::from_fn(|_| self.bv.of_u8(0));
        data[0] = self.bv.of_u8(0x60 + K_SECRET_COM_ID.len() as u8);
        for (i, &b) in K_SECRET_COM_ID.iter().enumerate() {
            data[1 + i] = self.bv.of_u8(b);
        }
        AttrSlice {
            data,
            len: self
                .bv
                .of_u64::<K_ATTR_INDEX_BITS>(1 + K_SECRET_COM_ID.len() as u64),
        }
    }

    /// Padded CBOR text-string encoding of the required credential profile.
    fn secret_com_doc_type(&self) -> AttrSlice<L, 32> {
        let mut data: [V8<L>; 32] = std::array::from_fn(|_| self.bv.of_u8(0));
        data[..K_SECRET_COM_DOC_TYPE.len()]
            .clone_from_slice(&K_SECRET_COM_DOC_TYPE.map(|byte| self.bv.of_u8(byte)));
        AttrSlice {
            data,
            len: self
                .bv
                .of_u64::<K_ATTR_INDEX_BITS>(K_SECRET_COM_DOC_TYPE.len() as u64),
        }
    }

    /// Padded CBOR byte-string encoding of the commitment.
    fn commitment_cbor_value(&self, commitment: &[V8<L>; 32]) -> AttrSlice<L, 64> {
        let mut data: [V8<L>; 64] = std::array::from_fn(|_| self.bv.of_u8(0));
        data[0] = self.bv.of_u8(0x58);
        data[1] = self.bv.of_u8(0x20);
        data[2..34].clone_from_slice(commitment);
        AttrSlice {
            data,
            len: self.bv.of_u64::<K_ATTR_INDEX_BITS>(34),
        }
    }
}

/// Allocates one SHA word as eight 4-bit plucked values.
fn allocate_plucked_v32<L: LogicIO>(
    logic: &L,
    plucker: &circuits_bit_plucker::BitPlucker<'_, L, { mdoc_zk_circuits::K_SHA_BIT_PLUCKER }>,
    pos: &mut usize,
) -> circuits_bitvec::V32<L> {
    let packed: Vec<_> = (0..32 / mdoc_zk_circuits::K_SHA_BIT_PLUCKER)
        .map(|_| logic.next(pos))
        .collect();
    plucker.unpack::<32>(&packed)
}

/// Allocates one SHA block's intermediate values.
fn allocate_sha_block_derived<L: LogicIO>(
    logic: &L,
    plucker: &circuits_bit_plucker::BitPlucker<'_, L, { mdoc_zk_circuits::K_SHA_BIT_PLUCKER }>,
    pos: &mut usize,
) -> circuits_sha256::Derived<L> {
    circuits_sha256::Derived {
        outw: std::array::from_fn(|_| allocate_plucked_v32(logic, plucker, pos)),
        oute: std::array::from_fn(|_| allocate_plucked_v32(logic, plucker, pos)),
        outa: std::array::from_fn(|_| allocate_plucked_v32(logic, plucker, pos)),
        h1: std::array::from_fn(|_| allocate_plucked_v32(logic, plucker, pos)),
    }
}

/// Allocates intermediate values for all message blocks.
fn allocate_sha_msg_derived<L: LogicIO, const MAX_BLOCKS: usize>(
    logic: &L,
    plucker: &circuits_bit_plucker::BitPlucker<'_, L, { mdoc_zk_circuits::K_SHA_BIT_PLUCKER }>,
    pos: &mut usize,
) -> circuits_sha256msg::Derived<L> {
    (0..MAX_BLOCKS)
        .map(|_| allocate_sha_block_derived(logic, plucker, pos))
        .collect()
}

/// Allocates packed intermediate values for all predicate SHA computations.
pub fn allocate_derived<L: LogicIO>(bv: &BitvecLogic<L>, pos: &mut usize) -> Derived<L> {
    let logic = bv.logic();
    let plucker =
        circuits_bit_plucker::BitPlucker::<L, { mdoc_zk_circuits::K_SHA_BIT_PLUCKER }>::new(logic);
    Derived {
        mso_sha: allocate_sha_msg_derived::<_, K_MAX_SHA_BLOCKS>(logic, &plucker, pos),
        attribute_sha: allocate_sha_msg_derived::<_, K_PREIMAGE_SHA_BLOCKS>(logic, &plucker, pos),
        commitment_sha: allocate_sha_msg_derived::<_, K_PREIMAGE_SHA_BLOCKS>(logic, &plucker, pos),
        nullifier_sha: allocate_sha_msg_derived::<_, K_PREIMAGE_SHA_BLOCKS>(logic, &plucker, pos),
    }
}

/// Allocates predicate inputs and records the boundary before raw `mac_ap`.
pub fn allocate_predicate<L: LogicIO>(
    logic: &L,
    bv: &BitvecLogic<L>,
    pos: &mut usize,
) -> (Given<L>, Derived<L>, usize, usize) {
    let bitvec_io = BitvecIO::new(bv);

    let redemption_context_hash = std::array::from_fn(|_| bitvec_io.next::<8>(pos));
    let rate_limit = bitvec_io.next::<K_MOLE_INDEX_BITS>(pos);
    let nullifier = bitvec_io.next::<256>(pos);
    let verification_time = std::array::from_fn(|_| bitvec_io.next::<8>(pos));
    let mac_tag = [logic.next(pos), logic.next(pos)];
    let mac_av = logic.next(pos);
    // Everything allocated above is public input, everything below is private.
    let pub_inputs_count = *pos;

    let preimage = MsoPreimageBytes {
        value: std::array::from_fn(|_| bitvec_io.next::<8>(pos)),
        len: bitvec_io.next::<K_HASH_INDEX_BITS>(pos),
    };
    let nblocks = bitvec_io.next::<8>(pos);
    let issuer_sig_e = bitvec_io.next::<256>(pos);
    let doc_type_offset_in_preimage = bitvec_io.next::<K_HASH_INDEX_BITS>(pos);
    let valid_from_offset_in_preimage = bitvec_io.next::<K_HASH_INDEX_BITS>(pos);
    let valid_until_offset_in_preimage = bitvec_io.next::<K_HASH_INDEX_BITS>(pos);

    let attribute_preimage = AttrSlice {
        data: std::array::from_fn(|_| bitvec_io.next::<8>(pos)),
        len: bitvec_io.next::<K_ATTR_INDEX_BITS>(pos),
    };
    let field_locator = FieldLocator {
        slot_position: std::array::from_fn(|_| bitvec_io.next::<K_ATTR_INDEX_BITS>(pos)),
        length: std::array::from_fn(|_| bitvec_io.next::<K_ATTR_INDEX_BITS>(pos)),
        permutation: std::array::from_fn(|_| bitvec_io.next::<2>(pos)),
    };
    let mso_digest_offset_in_preimage = bitvec_io.next::<K_HASH_INDEX_BITS>(pos);

    let secret = std::array::from_fn(|_| bitvec_io.next::<8>(pos));
    let opening_randomness = std::array::from_fn(|_| bitvec_io.next::<8>(pos));
    let nf_idx = bitvec_io.next::<K_MOLE_INDEX_BITS>(pos);

    // SHA intermediate values use compact subfield encoding, `mac_ap` does not.
    let derived = allocate_derived(bv, pos);

    let subfield_boundary = *pos;
    let mac_ap = [logic.next(pos), logic.next(pos)];

    let given = Given {
        redemption_context_hash,
        rate_limit,
        nullifier,
        verification_time,
        mac_tag,
        mac_av,
        preimage,
        nblocks,
        issuer_sig_e,
        doc_type_offset_in_preimage,
        valid_from_offset_in_preimage,
        valid_until_offset_in_preimage,
        attribute_preimage,
        field_locator,
        mso_digest_offset_in_preimage,
        secret,
        opening_randomness,
        nf_idx,
        mac_ap,
    };
    (given, derived, pub_inputs_count, subfield_boundary)
}

/// Concrete witness construction and serialization for the predicate circuit.
pub mod concrete {
    use core_algebra::{AlgebraicField, HasLookupPoints, SupportsU128Conversions};
    use mdoc_zk_circuits::hash::constants::{K_COSE1_PREFIX, K_COSE1_PREFIX_LEN, K_MAX_SHA_BLOCKS};
    use sha2::{Digest, Sha256};
    use zeroize::{Zeroize, ZeroizeOnDrop};

    use super::K_TIMESTAMP_LEN;
    use crate::constants::{
        K_COMMIT_DOMAIN_TAG, K_COMMIT_PREIMAGE_LEN, K_MOLE_INDEX_BITS, K_MOLE_N_MAX,
        K_NULLIFIER_DOMAIN_TAG, K_NULLIFIER_PREIMAGE_LEN,
    };

    /// CBOR field locations for the secret_com item. `permutation` maps logical
    /// fields to their encoded positions; the other arrays use those positions.
    #[derive(Clone, Debug, Zeroize)]
    pub struct ItemFieldOffsets {
        pub slot_position: [usize; 4],
        pub length: [usize; 4],
        pub permutation: [usize; 4],
    }

    fn domain(tag: &[u8], fields: &[&[u8]]) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            1 + tag.len() + fields.iter().map(|f| f.len()).sum::<usize>(),
        );
        out.push(tag.len() as u8);
        out.extend_from_slice(tag);
        for f in fields {
            out.extend_from_slice(f);
        }
        out
    }

    /// `SHA256(domain("LF-COMMIT-v1", secret, opening_randomness))`.
    #[must_use]
    pub fn commitment_formula(secret: &[u8; 32], opening_randomness: &[u8; 32]) -> [u8; 32] {
        let preimage = domain(&K_COMMIT_DOMAIN_TAG, &[secret, opening_randomness]);
        debug_assert_eq!(preimage.len(), K_COMMIT_PREIMAGE_LEN);
        Sha256::digest(preimage).into()
    }

    /// `SHA256(domain("LF-NULLIFIER-v1", secret, redemption_context_hash,
    /// u32_be(nf_idx)))`.
    #[must_use]
    pub fn nullifier_formula(
        secret: &[u8; 32],
        redemption_context_hash: &[u8; 32],
        nf_idx: u32,
    ) -> [u8; 32] {
        let preimage = domain(
            &K_NULLIFIER_DOMAIN_TAG,
            &[secret, redemption_context_hash, &nf_idx.to_be_bytes()],
        );
        debug_assert_eq!(preimage.len(), K_NULLIFIER_PREIMAGE_LEN);
        Sha256::digest(preimage).into()
    }

    /// Converts an external big-endian digest to the MAC's little-endian form.
    #[must_use]
    pub fn digest_be_to_le(be: &[u8; 32]) -> [u8; 32] {
        let mut le = *be;
        le.reverse();
        le
    }

    /// Offset of the MSO map within the COSE_Sign1-wrapped preimage.
    pub const K_MSO_PREIMAGE_BASE_OFFSET: usize = K_COSE1_PREFIX_LEN + 7;

    /// Maximum MSO size supported by the circuit's fixed SHA-256 capacity.
    pub const K_MAX_MSO_BYTES: usize = K_MAX_SHA_BLOCKS * 64 - 9 - K_MSO_PREIMAGE_BASE_OFFSET;

    /// Wraps an MSO in the COSE_Sign1 preimage hashed by the issuer signature.
    /// Parser offsets remain relative to the start of `mso_bytes`.
    #[must_use]
    pub fn build_signed_mso_preimage(mso_bytes: &[u8]) -> Vec<u8> {
        let mut buf = Vec::with_capacity(K_MSO_PREIMAGE_BASE_OFFSET + mso_bytes.len());
        buf.extend_from_slice(&K_COSE1_PREFIX);
        let outer_len = 5 + mso_bytes.len();
        buf.push((outer_len >> 8) as u8);
        buf.push(outer_len as u8);
        buf.extend_from_slice(&[0xD8, 0x18, 0x59]);
        buf.push((mso_bytes.len() >> 8) as u8);
        buf.push(mso_bytes.len() as u8);
        buf.extend_from_slice(mso_bytes);
        buf
    }

    /// `SHA256(build_signed_mso_preimage(mso_bytes))`.
    #[must_use]
    pub fn mso_digest(mso_bytes: &[u8]) -> [u8; 32] {
        Sha256::digest(build_signed_mso_preimage(mso_bytes)).into()
    }

    /// Concrete predicate witness. It zeroizes on drop because it contains the
    /// Client secret, opening randomness, and MAC pad. Do not log this type.
    #[derive(Clone, Debug, Zeroize, ZeroizeOnDrop)]
    pub struct ConcreteWitness {
        /// Raw MSO map bytes without the COSE_Sign1 wrapper.
        pub mso_bytes: Vec<u8>,
        /// Byte offset of the `docType` key, relative to `mso_bytes`.
        pub doc_type_offset: usize,
        /// Byte offset of the `validFrom` key, relative to `mso_bytes`.
        pub valid_from_offset: usize,
        /// Byte offset of the `validUntil` key, relative to `mso_bytes`.
        pub valid_until_offset: usize,
        /// Offset of the item's digest entry in the MSO's `valueDigests` table.
        pub digest_offset: usize,
        /// Raw bytes of the secret_com `IssuerSignedItem`.
        pub secret_com_item_bytes: Vec<u8>,
        pub secret_com_item_offsets: ItemFieldOffsets,
        pub secret: [u8; 32],
        pub opening_randomness: [u8; 32],
        pub nf_idx: u32,
        pub redemption_context_hash: [u8; 32],
        pub rate_limit: u32,
        /// Verifier-selected time checked against the MSO validity window.
        pub verification_time: [u8; K_TIMESTAMP_LEN],
        /// MAC challenge shared with the signature circuit.
        pub mac_av: u128,
        /// Private MAC pad shared with the signature circuit.
        pub mac_ap: [u128; 2],
    }

    impl ConcreteWitness {
        /// The honest nullifier value for this witness.
        #[must_use]
        pub fn nullifier(&self) -> [u8; 32] {
            nullifier_formula(&self.secret, &self.redemption_context_hash, self.nf_idx)
        }

        /// The honest commitment value for this witness.
        #[must_use]
        pub fn commitment_value(&self) -> [u8; 32] {
            commitment_formula(&self.secret, &self.opening_randomness)
        }

        /// The MSO digest this witness's `mso_bytes` actually hashes to;
        /// shared with the signature circuit's own witness.
        #[must_use]
        pub fn mso_digest(&self) -> [u8; 32] {
            mso_digest(&self.mso_bytes)
        }

        /// The honest two-word MAC tag over the MSO digest.
        #[must_use]
        pub fn mac_tag(&self) -> [u128; 2] {
            circuits_mac_gf128::concrete::compute_tag(
                &digest_be_to_le(&self.mso_digest()),
                self.mac_av,
                &self.mac_ap,
            )
        }
    }

    /// Validates the public rate limit against the circuit's 5-bit range.
    pub fn validate_rate_limit(rate_limit: u32) -> Result<(), String> {
        if rate_limit == 0 {
            return Err("rate_limit must not be zero".to_string());
        }
        if (rate_limit as usize) > K_MOLE_N_MAX {
            return Err(format!(
                "rate_limit={rate_limit} exceeds the maximum supported value {K_MOLE_N_MAX}"
            ));
        }
        Ok(())
    }

    /// Validates that the item fits the circuit's two SHA-256 blocks.
    pub fn validate_secret_com_item_bytes_len(secret_com_item_bytes: &[u8]) -> Result<(), String> {
        let max = mdoc_zk_circuits::mso_attribute::constants::K_MAX_ATTR_CBOR_LEN;
        if secret_com_item_bytes.len() > max {
            return Err(format!(
                "secret_com item is {} bytes, exceeding the {max}-byte limit for a 2-block \
                 SHA-256 preimage",
                secret_com_item_bytes.len()
            ));
        }
        Ok(())
    }

    /// Validates that the MSO fits the circuit's SHA-256 capacity.
    pub fn validate_mso_bytes_len(mso_bytes: &[u8]) -> Result<(), String> {
        if mso_bytes.is_empty() || mso_bytes.len() > K_MAX_MSO_BYTES {
            return Err(format!(
                "MSO is {} bytes, outside the 1..={K_MAX_MSO_BYTES}-byte range this circuit's \
                 SHA-256 capacity supports",
                mso_bytes.len()
            ));
        }
        Ok(())
    }

    /// Validates that `nf_idx` fits the circuit's index bit width.
    pub fn validate_nf_idx(nf_idx: u32) -> Result<(), String> {
        if (nf_idx as usize) > K_MOLE_N_MAX {
            return Err(format!(
                "nf_idx={nf_idx} exceeds the maximum supported value {K_MOLE_N_MAX}"
            ));
        }
        Ok(())
    }

    /// Validates the fixed `YYYY-MM-DDTHH:MM:SSZ` wire format.
    pub fn validate_timestamp_format(t: &[u8; K_TIMESTAMP_LEN]) -> Result<(), String> {
        const DIGIT_POSITIONS: [usize; 14] = [0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18];
        for &p in &DIGIT_POSITIONS {
            if !t[p].is_ascii_digit() {
                return Err(format!("verification_time byte {p} is not an ASCII digit"));
            }
        }
        if t[4] != b'-'
            || t[7] != b'-'
            || t[10] != b'T'
            || t[13] != b':'
            || t[16] != b':'
            || t[19] != b'Z'
        {
            return Err(
                "verification_time is not in YYYY-MM-DDTHH:MM:SSZ format".to_string(),
            );
        }
        Ok(())
    }

    /// Validates MSO offsets against the input length and circuit wire range.
    pub fn validate_mso_offsets(
        mso_bytes: &[u8],
        doc_type_offset: usize,
        valid_from_offset: usize,
        valid_until_offset: usize,
        digest_offset: usize,
    ) -> Result<(), String> {
        use mdoc_zk_circuits::hash::constants::{
            K_HASH_INDEX_BITS, K_TAG32, K_VALID_FROM_LEN, K_VALID_UNTIL_LEN,
        };

        let max_wire_offset = (1usize << K_HASH_INDEX_BITS) - 1;
        let fields: [(&str, usize, usize); 4] = [
            ("doc_type_offset", doc_type_offset, 35),
            ("valid_from_offset", valid_from_offset, K_VALID_FROM_LEN + K_TIMESTAMP_LEN),
            ("valid_until_offset", valid_until_offset, K_VALID_UNTIL_LEN + K_TIMESTAMP_LEN),
            ("digest_offset", digest_offset, K_TAG32.len() + 32),
        ];
        for (name, offset, width) in fields {
            let preimage_offset = K_MSO_PREIMAGE_BASE_OFFSET + offset;
            if preimage_offset > max_wire_offset {
                return Err(format!(
                    "{name}={offset} does not fit the circuit's offset wires"
                ));
            }
            let end = offset
                .checked_add(width)
                .ok_or_else(|| format!("{name}={offset} overflows"))?;
            if end > mso_bytes.len() {
                return Err(format!(
                    "{name}={offset} plus its {width}-byte field width exceeds the \
                     {}-byte MSO",
                    mso_bytes.len()
                ));
            }
        }
        Ok(())
    }

    /// Pushes public inputs in `allocate_given`'s order.
    #[allow(clippy::too_many_arguments)]
    pub fn push_public_inputs<F>(
        redemption_context_hash: &[u8; 32],
        rate_limit: u32,
        nullifier: &[u8; 32],
        verification_time: &[u8; K_TIMESTAMP_LEN],
        mac_tag: [u128; 2],
        mac_av: u128,
        f: &F,
        dest: &mut Vec<F::E>,
    ) where
        F: runtime_algebra::field::RuntimeField<2> + SupportsU128Conversions,
    {
        // The compiler counts its reserved constant-one wire as a public input.
        dest.push(f.one());
        circuits_bitvec::concrete::push_bitvec_bytes(f, redemption_context_hash, 256, dest);
        circuits_bitvec::concrete::push_bitvec_u64(
            f,
            u64::from(rate_limit),
            K_MOLE_INDEX_BITS,
            dest,
        );
        circuits_bitvec::concrete::push_bitvec_bytes(f, &digest_be_to_le(nullifier), 256, dest);
        circuits_bitvec::concrete::push_bitvec_bytes(
            f,
            verification_time,
            K_TIMESTAMP_LEN * 8,
            dest,
        );
        for word in mac_tag {
            dest.push(f.u128_to_element(word));
        }
        dest.push(f.u128_to_element(mac_av));
    }

    /// Pushes private inputs before the SHA intermediate values and `mac_ap`.
    pub fn push_private_witness<F>(witness: &ConcreteWitness, f: &F, dest: &mut Vec<F::E>)
    where F: runtime_algebra::field::RuntimeField<2> + SupportsU128Conversions {
        // Circuit offsets are relative to mso_bytes but hashing includes its COSE wrapper.
        let wrapped_preimage = build_signed_mso_preimage(&witness.mso_bytes);
        let mso_sha_given = circuits_sha256msg::concrete::given(
            &wrapped_preimage,
            &circuits_sha256::constants::INITIAL,
            K_MAX_SHA_BLOCKS,
        )
        .expect("caller must call validate_mso_bytes_len before push_private_witness");

        circuits_bitvec::concrete::push_bitvec_bytes(
            f,
            &mso_sha_given.padded_preimage,
            mso_sha_given.padded_preimage.len() * 8,
            dest,
        );
        circuits_bitvec::concrete::push_bitvec_u64(
            f,
            wrapped_preimage.len() as u64,
            mdoc_zk_circuits::hash::constants::K_HASH_INDEX_BITS,
            dest,
        );
        circuits_bitvec::concrete::push_bitvec_u64(f, mso_sha_given.nblocks as u64, 8, dest);
        circuits_bitvec::concrete::push_bitvec_bytes(
            f,
            &digest_be_to_le(&u32x8_to_be_bytes(&mso_sha_given.expected_hash)),
            256,
            dest,
        );
        circuits_bitvec::concrete::push_bitvec_u64(
            f,
            (K_MSO_PREIMAGE_BASE_OFFSET + witness.doc_type_offset) as u64,
            mdoc_zk_circuits::hash::constants::K_HASH_INDEX_BITS,
            dest,
        );
        circuits_bitvec::concrete::push_bitvec_u64(
            f,
            (K_MSO_PREIMAGE_BASE_OFFSET + witness.valid_from_offset) as u64,
            mdoc_zk_circuits::hash::constants::K_HASH_INDEX_BITS,
            dest,
        );
        circuits_bitvec::concrete::push_bitvec_u64(
            f,
            (K_MSO_PREIMAGE_BASE_OFFSET + witness.valid_until_offset) as u64,
            mdoc_zk_circuits::hash::constants::K_HASH_INDEX_BITS,
            dest,
        );

        push_attribute_preimage(witness, f, dest);
        push_field_locator(&witness.secret_com_item_offsets, f, dest);
        circuits_bitvec::concrete::push_bitvec_u64(
            f,
            (K_MSO_PREIMAGE_BASE_OFFSET + witness.digest_offset) as u64,
            mdoc_zk_circuits::hash::constants::K_HASH_INDEX_BITS,
            dest,
        );

        circuits_bitvec::concrete::push_bitvec_bytes(f, &witness.secret, 256, dest);
        circuits_bitvec::concrete::push_bitvec_bytes(f, &witness.opening_randomness, 256, dest);
        // The commitment comes from the SHA intermediate values.
        circuits_bitvec::concrete::push_bitvec_u64(
            f,
            u64::from(witness.nf_idx),
            K_MOLE_INDEX_BITS,
            dest,
        );
    }

    /// Pushes SHA intermediate values and then `mac_ap`.
    pub fn push_sha_derived_and_mac_ap<F>(
        witness: &ConcreteWitness,
        f: &F,
        dest: &mut Vec<F::E>,
    )
    where F: runtime_algebra::field::RuntimeField<2> + SupportsU128Conversions + HasLookupPoints {
        // Match the wrapped preimage pushed by `push_private_witness`.
        let wrapped_preimage = build_signed_mso_preimage(&witness.mso_bytes);
        let mso_sha_given = circuits_sha256msg::concrete::given(
            &wrapped_preimage,
            &circuits_sha256::constants::INITIAL,
            K_MAX_SHA_BLOCKS,
        )
        .expect("caller must call validate_mso_bytes_len before pushing derived witness");
        push_sha256msg_plucked(
            f,
            &circuits_sha256msg::concrete::derived(&mso_sha_given, K_MAX_SHA_BLOCKS).sha_derived,
            dest,
        );

        let attribute_sha = circuits_sha256msg::concrete::given(
            &witness.secret_com_item_bytes,
            &circuits_sha256::constants::INITIAL,
            2,
        )
        .expect("caller must validate secret_com item length before pushing derived witness");
        push_sha256msg_plucked(
            f,
            &circuits_sha256msg::concrete::derived(&attribute_sha, 2).sha_derived,
            dest,
        );

        let commit_preimage = domain(
            &K_COMMIT_DOMAIN_TAG,
            &[&witness.secret, &witness.opening_randomness],
        );
        let commit_sha = circuits_sha256msg::concrete::given(
            &commit_preimage,
            &circuits_sha256::constants::INITIAL,
            2,
        )
        .expect("commit preimage length is a compile-time constant within block bounds");
        push_sha256msg_plucked(
            f,
            &circuits_sha256msg::concrete::derived(&commit_sha, 2).sha_derived,
            dest,
        );

        let nullifier_preimage = domain(
            &K_NULLIFIER_DOMAIN_TAG,
            &[
                &witness.secret,
                &witness.redemption_context_hash,
                &witness.nf_idx.to_be_bytes(),
            ],
        );
        let nullifier_sha = circuits_sha256msg::concrete::given(
            &nullifier_preimage,
            &circuits_sha256::constants::INITIAL,
            2,
        )
        .expect("nullifier preimage length is a compile-time constant within block bounds");
        push_sha256msg_plucked(
            f,
            &circuits_sha256msg::concrete::derived(&nullifier_sha, 2).sha_derived,
            dest,
        );

        for word in witness.mac_ap {
            dest.push(f.u128_to_element(word));
        }
    }

    /// Encodes a SHA word as 4-bit chunks, low nibble first.
    fn push_v32_plucked<F: AlgebraicField + HasLookupPoints>(
        f: &F,
        val: u32,
        dest: &mut Vec<F::E>,
    ) {
        const WIDTH: usize = mdoc_zk_circuits::K_SHA_BIT_PLUCKER;
        let mut cur = val;
        for _ in 0..(32 / WIDTH) {
            let nibble = (cur & ((1 << WIDTH) - 1)) as usize;
            dest.push(circuits_bit_plucker::encoding_point::<F, WIDTH>(f, nibble));
            cur >>= WIDTH;
        }
    }

    /// Pushes one packed SHA block in `modern_elements` order.
    fn push_sha256_block_plucked<F: AlgebraicField + HasLookupPoints>(
        f: &F,
        block: &circuits_sha256::concrete::ConcreteDerived,
        dest: &mut Vec<F::E>,
    ) {
        for val in block.modern_elements() {
            push_v32_plucked(f, val, dest);
        }
    }

    /// Pushes packed intermediate values for all message blocks.
    fn push_sha256msg_plucked<F: AlgebraicField + HasLookupPoints>(
        f: &F,
        blocks: &[circuits_sha256::concrete::ConcreteDerived],
        dest: &mut Vec<F::E>,
    ) {
        for block in blocks {
            push_sha256_block_plucked(f, block, dest);
        }
    }

    /// Serializes a SHA state as a big-endian digest.
    fn u32x8_to_be_bytes(h: &[u32; 8]) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, word) in h.iter().enumerate() {
            out[4 * i..4 * i + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    fn push_attribute_preimage<F>(witness: &ConcreteWitness, f: &F, dest: &mut Vec<F::E>)
    where F: runtime_algebra::field::RuntimeField<2> + SupportsU128Conversions {
        // The SHA witness requires standard SHA-256 padding, not zero padding.
        let (_, _, padded) =
            circuits_sha256msg::concrete::pad_sha256_message(&witness.secret_com_item_bytes, 2)
                .expect("caller must call validate_secret_com_item_bytes_len before push_private_witness");
        circuits_bitvec::concrete::push_bitvec_bytes(f, &padded, padded.len() * 8, dest);
        circuits_bitvec::concrete::push_bitvec_u64(
            f,
            witness.secret_com_item_bytes.len() as u64,
            mdoc_zk_circuits::mso_attribute::constants::K_ATTR_INDEX_BITS,
            dest,
        );
    }

    fn push_field_locator<F>(offsets: &ItemFieldOffsets, f: &F, dest: &mut Vec<F::E>)
    where F: AlgebraicField {
        const ATTR_INDEX_BITS: usize =
            mdoc_zk_circuits::mso_attribute::constants::K_ATTR_INDEX_BITS;
        for &v in &offsets.slot_position {
            push_bits(f, v as u64, ATTR_INDEX_BITS, dest);
        }
        for &v in &offsets.length {
            push_bits(f, v as u64, ATTR_INDEX_BITS, dest);
        }
        for &v in &offsets.permutation {
            push_bits(f, v as u64, 2, dest);
        }
    }

    fn push_bits<F: AlgebraicField>(f: &F, mut val: u64, nbits: usize, dest: &mut Vec<F::E>) {
        for _ in 0..nbits {
            dest.push(if val & 1 == 1 { f.one() } else { f.zero() });
            val >>= 1;
        }
    }
}
