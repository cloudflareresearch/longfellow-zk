// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Circuits for the issuer signature and MSO hash/validity benchmark.

use circuits_bitvec::{BitvecLogic, V128, V256, V8};
use circuits_ecdsa2::{Derived as EcdsaDerived, EcdsaCircuit, Given as EcdsaGiven};
use circuits_memcmp::Memcmp;
use circuits_routing::Routing;
use circuits_sha256msg::Sha256Msg;
use compile_algebra::Curve;
use compile_logic::{Eltw, Logic, LogicIO};

use crate::{
    hash::{
        circuit::{HashIndex, MsoPreimageBytes},
        constants::{
            K_HASH_INDEX_BITS, K_MAX_SHA_BLOCKS, K_TIMESTAMP_LEN, K_VALID_FROM_CHECK_CBOR,
            K_VALID_FROM_LEN, K_VALID_UNTIL_CHECK_CBOR, K_VALID_UNTIL_LEN,
        },
    },
    traits::{MdocHashCompileField, MdocSigCompileField},
};

/// Signature-circuit MAC wires.
pub struct SigMac<L: Logic> {
    pub tag: [V128<L>; 2],
    pub mac_av: V128<L>,
    pub mac_ap: [V128<L>; 2],
}

pub struct SigGiven<L: LogicIO> {
    pub issuer_pk: (Eltw<L>, Eltw<L>),
    pub issuer_sig_e: V256<L>,
    pub issuer_sig_given: EcdsaGiven<L>,
    pub mac: Option<SigMac<L>>,
}

pub struct SigDerived<L: Logic> {
    pub issuer_sig_derived: EcdsaDerived<L>,
}

/// Checks the issuer signature and optional digest MAC.
pub struct StatementSignature<'a, const W: usize, C: Curve<W>, L: LogicIO<F = C::F>> {
    logic: &'a L,
    ecdsa: EcdsaCircuit<'a, W, C, L>,
    mac_circuit: circuits_mac::circuit::MAC<'a, L>,
    bv: BitvecLogic<'a, L>,
}

impl<'a, C, L, F> StatementSignature<'a, 4, C, L>
where
    C: Curve<4, F = F, N = F::N>,
    L: LogicIO<F = F>,
    F: MdocSigCompileField,
{
    pub fn new(logic: &'a L, curve: &'a C) -> Self {
        Self {
            logic,
            ecdsa: EcdsaCircuit::new(logic, curve),
            mac_circuit: circuits_mac::circuit::MAC::new(logic),
            bv: BitvecLogic::new(logic),
        }
    }

    pub fn assert_statement(&self, given: &SigGiven<L>, derived: &SigDerived<L>) -> L::Assertions {
        let issuer_e_elt = self.logic.precious(&self.bv.as_eltw_unsafe(&given.issuer_sig_e));

        let mut assertions = vec![
            self.logic
                .assert_eq("issuer_e_eq", &given.issuer_sig_given.e, &issuer_e_elt),
            self.logic.assert_eq(
                "issuer_pkx_eq",
                &given.issuer_sig_given.pkxy.0,
                &given.issuer_pk.0,
            ),
            self.logic.assert_eq(
                "issuer_pky_eq",
                &given.issuer_sig_given.pkxy.1,
                &given.issuer_pk.1,
            ),
            self.ecdsa
                .assert_signature(&given.issuer_sig_given, &derived.issuer_sig_derived),
        ];

        if let Some(mac) = &given.mac {
            assertions.push(self.mac_circuit.assert_mac(&circuits_mac::circuit::Given {
                message: given.issuer_sig_e.clone(),
                mac_av: mac.mac_av.clone(),
                mac_ap: mac.mac_ap.clone(),
                tag: mac.tag.clone(),
            }));
        }

        self.logic.assert_all("statement_signature", &assertions)
    }
}

/// Hash-circuit MAC wires.
pub struct HashMac<L: Logic> {
    pub tag: [Eltw<L>; 2],
    pub mac_av: Eltw<L>,
    pub mac_ap: [Eltw<L>; 2],
}

pub struct HashGiven<L: LogicIO> {
    pub now: [V8<L>; K_TIMESTAMP_LEN],
    pub issuer_sig_e: V256<L>,
    pub preimage: MsoPreimageBytes<L>,
    pub nblocks: V8<L>,
    pub valid_from_offset_in_preimage: HashIndex<L>,
    pub valid_until_offset_in_preimage: HashIndex<L>,
    pub mac: Option<HashMac<L>>,
}

pub struct HashDerived<L: LogicIO> {
    pub sha_derived: circuits_sha256msg::Derived<L>,
}

/// Checks the MSO hash, validity interval, and optional digest MAC.
pub struct StatementHash<'a, L: LogicIO>
where
    L::F: MdocHashCompileField,
{
    logic: &'a L,
    mac_circuit: circuits_mac_gf128::circuit::MAC<'a, L>,
    shamsg_mso: Sha256Msg<'a, L, K_MAX_SHA_BLOCKS>,
    routing: Routing<'a, L>,
    boolean: circuits_boolean::Boolean<'a, L>,
    bv: BitvecLogic<'a, L>,
    cmp_helper: Memcmp<'a, L>,
}

impl<'a, L: LogicIO> StatementHash<'a, L>
where
    L::F: MdocHashCompileField,
{
    pub fn new(logic: &'a L) -> Self {
        Self {
            logic,
            mac_circuit: circuits_mac_gf128::circuit::MAC::new(logic),
            shamsg_mso: Sha256Msg::new(logic),
            routing: Routing::new(logic),
            boolean: circuits_boolean::Boolean::new(logic),
            bv: BitvecLogic::new(logic),
            cmp_helper: Memcmp::new(logic),
        }
    }

    pub fn assert_statement(
        &self,
        given: &HashGiven<L>,
        derived: &HashDerived<L>,
    ) -> L::Assertions {
        let preimage = given.preimage.value.to_vec();

        let mut assertions = vec![
            self.assert_mso_sha256_hash(given, derived, &preimage),
            self.assert_mso_validity(given, &preimage),
        ];

        if let Some(mac) = &given.mac {
            assertions.push(
                self.mac_circuit
                    .assert_mac(&circuits_mac_gf128::circuit::Given {
                        message: given.issuer_sig_e.clone(),
                        mac_av: mac.mac_av.clone(),
                        mac_ap: mac.mac_ap.clone(),
                        tag: mac.tag.clone(),
                    }),
            );
        }

        self.logic.assert_all("statement_hash", &assertions)
    }

    fn assert_mso_sha256_hash(
        &self,
        given: &HashGiven<L>,
        derived: &HashDerived<L>,
        preimage: &[V8<L>],
    ) -> L::Assertions {
        let preimage_len_64 = self
            .bv
            .zext::<{ K_HASH_INDEX_BITS }, 64>(&given.preimage.len);
        let nblocks_ext = self.bv.zext::<8, { K_MAX_SHA_BLOCKS }>(&given.nblocks);

        let shamsg_given = circuits_sha256msg::circuit::Given {
            padded_preimage: preimage.to_vec(),
            nblocks: nblocks_ext,
            length_bytes: preimage_len_64,
            expected_hash: given.issuer_sig_e.clone(),
        };

        self.shamsg_mso
            .assert_message_hash(&shamsg_given, &derived.sha_derived)
    }

    fn assert_mso_validity(&self, given: &HashGiven<L>, preimage: &[V8<L>]) -> L::Assertions {
        let zz = self.bv.zero::<8>();

        let (valid_from_shifted, from_assertions) = self.shift_preimage(
            &given.valid_from_offset_in_preimage,
            &given.preimage.len,
            3,
            K_VALID_FROM_LEN + K_TIMESTAMP_LEN,
            preimage,
            &zz,
        );
        let cmp_from = self.cmp_helper.leq(
            &valid_from_shifted[K_VALID_FROM_LEN..K_VALID_FROM_LEN + K_TIMESTAMP_LEN],
            &given.now,
        );

        let (valid_until_shifted, until_assertions) = self.shift_preimage(
            &given.valid_until_offset_in_preimage,
            &given.preimage.len,
            3,
            K_VALID_UNTIL_LEN + K_TIMESTAMP_LEN,
            preimage,
            &zz,
        );
        let cmp_until = self.cmp_helper.leq(
            &given.now,
            &valid_until_shifted[K_VALID_UNTIL_LEN..K_VALID_UNTIL_LEN + K_TIMESTAMP_LEN],
        );

        let from_assertion = self.logic.assert_all(
            "valid_from",
            &[
                from_assertions,
                self.assert_bytes_at(
                    K_VALID_FROM_LEN,
                    &valid_from_shifted[0..K_VALID_FROM_LEN],
                    &K_VALID_FROM_CHECK_CBOR,
                ),
                self.boolean.assert_true("cmp_from", &cmp_from),
            ],
        );

        let until_assertion = self.logic.assert_all(
            "valid_until",
            &[
                until_assertions,
                self.assert_bytes_at(
                    K_VALID_UNTIL_LEN,
                    &valid_until_shifted[0..K_VALID_UNTIL_LEN],
                    &K_VALID_UNTIL_CHECK_CBOR,
                ),
                self.boolean.assert_true("cmp_until", &cmp_until),
            ],
        );

        self.logic
            .assert_all("assert_mso_validity", &[from_assertion, until_assertion])
    }

    #[allow(clippy::too_many_arguments)]
    fn shift_preimage(
        &self,
        offset: &HashIndex<L>,
        preimage_length_bytes: &HashIndex<L>,
        shift_base_bits: usize,
        len_bytes: usize,
        preimage: &[V8<L>],
        zz: &V8<L>,
    ) -> (Vec<V8<L>>, L::Assertions) {
        let five = self.bv.of_u64::<16>(5);
        let ge_five = self.bv.leq(&five, offset);
        let lt = self.bv.lt(offset, preimage_length_bytes);

        let assertions = self.logic.assert_all(
            "shift_preimage_bounds",
            &[
                self.boolean.assert_true("ge_five", &ge_five),
                self.boolean.assert_true("lt", &lt),
            ],
        );

        let shifted = self
            .routing
            .shift_bitvec(shift_base_bits, offset, len_bytes, preimage, zz);

        (shifted, assertions)
    }

    fn assert_bytes_at(&self, len: usize, buf: &[V8<L>], want: &[u8]) -> L::Assertions {
        self.logic.assert_mapi("assert_bytes_at", 0..len, |i| {
            self.bv
                .assert_eq("bytes_at", &buf[i], &self.bv.of_u8(want[i]))
        })
    }
}
