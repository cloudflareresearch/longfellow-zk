// SPDX-License-Identifier: Apache-2.0

//! Test fixtures: deterministic ML-DSA key generation and signing (FIPS 204,
//! `rnd = 0`) and a credential issuer. Not for production use.

use crate::{
    core::algebra::fp24::Q,
    mdoc::cbor::mdoc::FieldLocator,
    mldsa::{
        proto::{MlDsaParams, N},
        runtime::reference::{
            decompose, encode_w1, expand_a, inverse_ntt, ntt, pointwise_mul, sample_in_ball,
            shake256_witness, simple_bit_pack, verify, Polynomial,
        },
    },
    mole::{
        proto::{
            commitment, nullifier, signed_message, Statement, DOC_TYPE, NAMESPACE,
            SECRET_COM_ID, TIMESTAMP_LEN,
        },
        runtime::{ClientSecret, Credential, MsoOffsets},
    },
};

const D: usize = 13;

fn shake256(input: &[u8], len: usize) -> Vec<u8> {
    shake256_witness(input, len).0
}

fn add(a: u32, b: u32) -> u32 {
    ((u64::from(a) + u64::from(b)) % u64::from(Q)) as u32
}

fn sub(a: u32, b: u32) -> u32 {
    ((u64::from(a) + u64::from(Q) - u64::from(b)) % u64::from(Q)) as u32
}

fn signed(a: u32) -> i64 {
    if a > Q / 2 {
        i64::from(a) - i64::from(Q)
    } else {
        i64::from(a)
    }
}

fn of_signed(a: i64) -> u32 {
    a.rem_euclid(i64::from(Q)) as u32
}

fn norm(p: &[Polynomial]) -> u64 {
    p.iter()
        .flatten()
        .map(|&c| signed(c).unsigned_abs())
        .max()
        .unwrap_or(0)
}

fn ntt_of(p: &Polynomial) -> Polynomial {
    let mut out = *p;
    ntt(&mut out);
    out
}

fn inverse_of(p: Polynomial) -> Polynomial {
    let mut out = p;
    inverse_ntt(&mut out);
    out
}

/// `A_hat * v_hat` in the coefficient domain.
fn matrix_times(a_hat: &[Vec<Polynomial>], v_hat: &[Polynomial]) -> Vec<Polynomial> {
    a_hat
        .iter()
        .map(|row| {
            let mut acc = [0u32; N];
            for (a, v) in row.iter().zip(v_hat) {
                let product = pointwise_mul(a, v);
                for i in 0..N {
                    acc[i] = add(acc[i], product[i]);
                }
            }
            inverse_of(acc)
        })
        .collect()
}

fn rej_bounded<P: MlDsaParams>(seed: &[u8]) -> Polynomial {
    let eta = P::REJECTION_BOUND as usize / P::TAU;
    let stream = shake256(seed, 1024);
    let mut out = [0u32; N];
    let mut j = 0;
    let coefficient = |b: u8| -> Option<i64> {
        match eta {
            2 if b < 15 => Some(2 - i64::from(b % 5)),
            4 if b < 9 => Some(4 - i64::from(b)),
            _ => None,
        }
    };
    for &byte in &stream {
        for half in [byte & 15, byte >> 4] {
            if j < N {
                if let Some(c) = coefficient(half) {
                    out[j] = of_signed(c);
                    j += 1;
                }
            }
        }
        if j == N {
            return out;
        }
    }
    panic!("rejection sampling exhausted the fixture stream");
}

/// Issuer ML-DSA secret key, for tests.
pub struct SigningKey<P: MlDsaParams> {
    pub public_key: Vec<u8>,
    a_hat: Vec<Vec<Polynomial>>,
    key: Vec<u8>,
    tr: Vec<u8>,
    s1_hat: Vec<Polynomial>,
    s2_hat: Vec<Polynomial>,
    t0_hat: Vec<Polynomial>,
    _params: std::marker::PhantomData<P>,
}

impl<P: MlDsaParams> SigningKey<P> {
    /// FIPS 204 ML-DSA.KeyGen_internal.
    pub fn from_seed(xi: &[u8; 32]) -> Self {
        let mut input = xi.to_vec();
        input.extend([P::K as u8, P::L as u8]);
        let expanded = shake256(&input, 128);
        let (rho, rho_prime, key) = (&expanded[..32], &expanded[32..96], &expanded[96..]);
        let a_hat = expand_a::<P>(rho).expect("fixture matrix expansion");
        let sample = |r: usize| {
            let mut seed = rho_prime.to_vec();
            seed.extend((r as u16).to_le_bytes());
            rej_bounded::<P>(&seed)
        };
        let s1: Vec<_> = (0..P::L).map(sample).collect();
        let s2: Vec<_> = (P::L..P::L + P::K).map(sample).collect();
        let s1_hat: Vec<_> = s1.iter().map(ntt_of).collect();
        let t: Vec<Polynomial> = matrix_times(&a_hat, &s1_hat)
            .iter()
            .zip(&s2)
            .map(|(a, s)| std::array::from_fn(|i| add(a[i], s[i])))
            .collect();
        let mut public_key = rho.to_vec();
        let mut t0 = Vec::with_capacity(P::K);
        for poly in &t {
            let mut t1 = [0u32; N];
            let mut low = [0u32; N];
            for i in 0..N {
                let r = i64::from(poly[i]);
                let half = 1i64 << (D - 1);
                let mut r0 = r.rem_euclid(1 << D);
                if r0 > half {
                    r0 -= 1 << D;
                }
                t1[i] = ((r - r0) >> D) as u32;
                low[i] = of_signed(r0);
            }
            public_key.extend(simple_bit_pack(&t1, 1023).expect("t1 range"));
            t0.push(low);
        }
        let tr = shake256(&public_key, 64);
        Self {
            a_hat,
            key: key.to_vec(),
            tr,
            s1_hat,
            s2_hat: s2.iter().map(ntt_of).collect(),
            t0_hat: t0.iter().map(ntt_of).collect(),
            public_key,
            _params: std::marker::PhantomData,
        }
    }

    /// FIPS 204 ML-DSA.Sign with an empty context and `rnd = 0`.
    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        let mut mu_input = self.tr.clone();
        mu_input.extend([0, 0]);
        mu_input.extend(message);
        let mu = shake256(&mu_input, 64);
        let mut seed = self.key.clone();
        seed.extend([0u8; 32]);
        seed.extend(&mu);
        let rho_pp = shake256(&seed, 64);
        let z_bits = P::z_coefficient_bits();
        let gamma2 = i64::from(P::GAMMA2);
        let beta = i64::from(P::REJECTION_BOUND);
        let mut kappa = 0u16;
        loop {
            let y: Vec<Polynomial> = (0..P::L)
                .map(|r| {
                    let mut s = rho_pp.clone();
                    s.extend((kappa + r as u16).to_le_bytes());
                    let v = shake256(&s, 32 * z_bits);
                    std::array::from_fn(|i| {
                        let mut value = 0u64;
                        for b in 0..z_bits {
                            let bit = i * z_bits + b;
                            value |= u64::from(v[bit / 8] >> (bit % 8) & 1) << b;
                        }
                        of_signed(i64::from(P::GAMMA1) - value as i64)
                    })
                })
                .collect();
            kappa += P::L as u16;
            let y_hat: Vec<_> = y.iter().map(ntt_of).collect();
            let w = matrix_times(&self.a_hat, &y_hat);
            let w1: Vec<Polynomial> = w
                .iter()
                .map(|p| std::array::from_fn(|i| decompose::<P>(p[i] as i32).0 as u32))
                .collect();
            let mut c_input = mu.clone();
            c_input.extend(encode_w1::<P>(&w1).expect("w1 range"));
            let c_tilde = shake256(&c_input, P::C_TILDE_BYTES);
            let (c, _) = sample_in_ball::<P>(&c_tilde).expect("challenge sampling");
            let c_hat = ntt_of(&c);
            let times_c = |v: &[Polynomial]| -> Vec<Polynomial> {
                v.iter()
                    .map(|p| inverse_of(pointwise_mul(&c_hat, p)))
                    .collect()
            };
            let cs1 = times_c(&self.s1_hat);
            let cs2 = times_c(&self.s2_hat);
            let z: Vec<Polynomial> = y
                .iter()
                .zip(&cs1)
                .map(|(a, b)| std::array::from_fn(|i| add(a[i], b[i])))
                .collect();
            let w_minus: Vec<Polynomial> = w
                .iter()
                .zip(&cs2)
                .map(|(a, b)| std::array::from_fn(|i| sub(a[i], b[i])))
                .collect();
            let r0_norm = w_minus
                .iter()
                .flatten()
                .map(|&c| i64::from(decompose::<P>(c as i32).1).abs())
                .max()
                .unwrap_or(0);
            if norm(&z) >= u64::from(P::GAMMA1) - beta as u64 || r0_norm >= gamma2 - beta {
                continue;
            }
            let ct0 = times_c(&self.t0_hat);
            if norm(&ct0) >= gamma2 as u64 {
                continue;
            }
            // h = MakeHint(-ct0, w - cs2 + ct0).
            let mut hints = vec![[false; N]; P::K];
            let mut count = 0;
            for row in 0..P::K {
                for i in 0..N {
                    let r = add(w_minus[row][i], ct0[row][i]);
                    let high = decompose::<P>(r as i32).0;
                    let moved = decompose::<P>(sub(r, ct0[row][i]) as i32).0;
                    hints[row][i] = high != moved;
                    count += usize::from(high != moved);
                }
            }
            if count > P::OMEGA {
                continue;
            }
            let mut out = c_tilde;
            for p in &z {
                let mut packed = vec![0u8; 32 * z_bits];
                for (i, &c) in p.iter().enumerate() {
                    let value = (i64::from(P::GAMMA1) - signed(c)) as u64;
                    for b in 0..z_bits {
                        let bit = i * z_bits + b;
                        packed[bit / 8] |= ((value >> b & 1) as u8) << (bit % 8);
                    }
                }
                out.extend(packed);
            }
            let mut hint_bytes = vec![0u8; P::OMEGA + P::K];
            let mut index = 0;
            for (row, h) in hints.iter().enumerate() {
                for (i, &set) in h.iter().enumerate() {
                    if set {
                        hint_bytes[index] = i as u8;
                        index += 1;
                    }
                }
                hint_bytes[P::OMEGA + row] = index as u8;
            }
            out.extend(hint_bytes);
            return out;
        }
    }
}

fn cbor_head(major: u8, value: usize) -> Vec<u8> {
    let m = major << 5;
    match value {
        0..=23 => vec![m | value as u8],
        24..=255 => vec![m | 24, value as u8],
        _ => {
            let mut out = vec![m | 25];
            out.extend((value as u16).to_be_bytes());
            out
        }
    }
}

fn text(s: &[u8]) -> Vec<u8> {
    let mut out = cbor_head(3, s.len());
    out.extend_from_slice(s);
    out
}

fn bytes(b: &[u8]) -> Vec<u8> {
    let mut out = cbor_head(2, b.len());
    out.extend_from_slice(b);
    out
}

fn map(entries: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    let mut out = cbor_head(5, entries.len());
    for (k, v) in entries {
        out.extend(k);
        out.extend(v);
    }
    out
}

fn tdate(s: &str) -> Vec<u8> {
    let mut out = vec![0xc0];
    out.extend(text(s.as_bytes()));
    out
}

fn find(haystack: &[u8], needle: &[u8]) -> usize {
    haystack
        .windows(needle.len())
        .position(|w| w == needle)
        .expect("fixture field present")
}

/// A credential and its Client secrets.
pub struct Fixture {
    pub credential: Credential,
    pub client: ClientSecret,
}

/// Issues a credential signed with `key`, valid from 2020 to 2030.
pub fn issue<P: MlDsaParams>(key: &SigningKey<P>, client: ClientSecret) -> Fixture {
    let commitment = commitment(&client.secret, &client.opening);
    let item_map = map(&[
        (text(b"digestID"), vec![0x00]),
        (text(b"random"), bytes(&[0xa5; 16])),
        (text(b"elementIdentifier"), text(SECRET_COM_ID)),
        (text(b"elementValue"), bytes(&commitment)),
    ]);
    let mut item = vec![0xd8, 0x18, 0x58, item_map.len() as u8];
    item.extend(&item_map);
    let digest: [u8; 32] = <sha2::Sha256 as sha2::Digest>::digest(&item).into();
    let mso = map(&[
        (text(b"version"), text(b"1.0")),
        (text(b"digestAlgorithm"), text(b"SHA-256")),
        (text(b"docType"), text(DOC_TYPE)),
        (
            text(b"valueDigests"),
            map(&[(text(NAMESPACE), map(&[(vec![0x00], bytes(&digest))]))]),
        ),
        (
            text(b"deviceKeyInfo"),
            map(&[(
                text(b"deviceKey"),
                map(&[
                    (vec![0x01], vec![0x02]),
                    (vec![0x21], bytes(&[0x11; 32])),
                    (vec![0x22], bytes(&[0x22; 32])),
                ]),
            )]),
        ),
        (
            text(b"validityInfo"),
            map(&[
                (text(b"signed"), tdate("2020-01-01T00:00:00Z")),
                (text(b"validFrom"), tdate("2020-01-01T00:00:00Z")),
                (text(b"validUntil"), tdate("2030-01-01T00:00:00Z")),
            ]),
        ),
    ]);
    let signature = key.sign(&signed_message::<P>(&mso).expect("fixture MSO fits"));
    // The item's map header 0xa4 is at byte 4, then four fields.
    let fields = [
        text(b"digestID").len() + 1,
        text(b"random").len() + bytes(&[0xa5; 16]).len(),
        text(b"elementIdentifier").len() + text(SECRET_COM_ID).len(),
        text(b"elementValue").len() + bytes(&commitment).len(),
    ];
    let mut slot_position = [5usize; 4];
    for i in 1..4 {
        slot_position[i] = slot_position[i - 1] + fields[i - 1];
    }
    let mut ns = text(NAMESPACE);
    ns.truncate(1);
    let value_digests = find(&mso, &text(b"valueDigests"));
    let credential = Credential {
        public_key: key.public_key.clone(),
        signature,
        offsets: MsoOffsets {
            doc_type: find(&mso, &text(b"docType")),
            valid_from: find(&mso, &text(b"validFrom")),
            valid_until: find(&mso, &text(b"validUntil")),
            value_digests,
            namespace: value_digests + find(&mso[value_digests..], &text(NAMESPACE)),
            digest: find(&mso, &bytes(&digest)),
        },
        item,
        item_locator: FieldLocator {
            slot_position,
            length: fields,
            permutation: 0b11_10_01_00,
        },
        mso,
    };
    Fixture { credential, client }
}

/// Anchor keys, a credential and a statement. The last Anchor issues the
/// credential.
pub struct Presentation<P: MlDsaParams> {
    pub keys: Vec<SigningKey<P>>,
    pub fixture: Fixture,
    pub statement: Statement,
}

pub fn presentation<P: MlDsaParams>(anchors: usize) -> Presentation<P> {
    let keys: Vec<_> = (0..anchors)
        .map(|i| SigningKey::<P>::from_seed(&[i as u8 + 1; 32]))
        .collect();
    let client = ClientSecret {
        secret: std::array::from_fn(|i| 0x10 + i as u8),
        opening: std::array::from_fn(|i| 0x20 + i as u8),
        nf_idx: 0,
    };
    // The last Anchor issues, so the index is not 0.
    let fixture = issue(&keys[anchors - 1], client);
    assert!(verify::<P>(
        &fixture.credential.public_key,
        &fixture.credential.signature,
        &signed_message::<P>(&fixture.credential.mso).unwrap(),
        &[],
    ));
    let context_hash = std::array::from_fn(|i| 0x30 + i as u8);
    let now: [u8; TIMESTAMP_LEN] = *b"2026-12-07T12:00:00Z";
    let statement = Statement {
        anchors: keys.iter().map(|k| k.public_key.clone()).collect(),
        context_hash,
        rate_limit: 1,
        nullifier: nullifier(&fixture.client.secret, &context_hash, 0),
        now,
        challenge: [0xab; 32],
    };
    Presentation {
        keys,
        fixture,
        statement,
    }
}
