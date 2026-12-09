// SPDX-License-Identifier: Apache-2.0

//! Deterministic P-256 ECDSA keys and signing, with a nonce derived from the
//! key and the message.

use sha2::{Digest, Sha256};

use super::{client, issue, statement, Presentation};
use crate::{
    core::algebra::{
        ec::{affine, projective, scalar_mul, Curve},
        AlgebraicField, Nat, SupportsNatConversions,
    },
    mole::ecdsa::proto::COSE_PREFIX,
    runtime::algebra::{p256::P256Field, q256::Q256Field, secp256r1::Secp256r1, RuntimeNat},
};

/// Issuer ECDSA secret key, for tests.
pub struct SigningKey {
    /// Uncompressed SEC1 point.
    pub public_key: Vec<u8>,
    secret: RuntimeNat<4>,
}

fn be32(n: &RuntimeNat<4>) -> [u8; 32] {
    let mut bytes = n.to_bytes_le();
    bytes.resize(32, 0);
    bytes.reverse();
    bytes.try_into().unwrap()
}

/// `k G` in affine coordinates, big-endian.
fn times_g(k: &RuntimeNat<4>) -> ([u8; 32], [u8; 32]) {
    let p256 = P256Field::new();
    let curve = Secp256r1::new(&p256);
    let g = projective(&curve, &p256, curve.g());
    let (x, y) = affine(&p256, &scalar_mul(&curve, &p256, 256, k, &g));
    (be32(&p256.to_nat(&x)), be32(&p256.to_nat(&y)))
}

/// A scalar in `[1, n)` from `seed`.
fn scalar(seed: &[u8]) -> RuntimeNat<4> {
    let q256 = Q256Field::new();
    let k = q256.reduce_nat(&RuntimeNat::<4>::from_bytes_be(&Sha256::digest(seed)));
    if q256.is_zero(&k) {
        RuntimeNat::<4>::from_u64(1)
    } else {
        q256.to_nat(&k)
    }
}

impl SigningKey {
    pub fn from_seed(seed: &[u8]) -> Self {
        let secret = scalar(seed);
        let (x, y) = times_g(&secret);
        let mut public_key = vec![0x04];
        public_key.extend(x);
        public_key.extend(y);
        Self { public_key, secret }
    }

    /// ECDSA over SHA-256, `r || s`.
    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        let q256 = Q256Field::new();
        let e = q256.reduce_nat(&RuntimeNat::<4>::from_bytes_be(&Sha256::digest(message)));
        let mut seed = be32(&self.secret).to_vec();
        seed.extend(message);
        let k = scalar(&seed);
        let (rx, _) = times_g(&k);
        let r = q256.reduce_nat(&RuntimeNat::<4>::from_bytes_be(&rx));
        let d = q256.reduce_nat(&self.secret);
        let s = q256.mulf(
            &q256.invert(&q256.reduce_nat(&k)),
            &q256.addf(&e, &q256.mulf(&r, &d)),
        );
        let mut out = be32(&q256.to_nat(&r)).to_vec();
        out.extend(be32(&q256.to_nat(&s)));
        out
    }
}

/// The last of `anchors` Anchors issues the credential.
pub fn presentation(anchors: usize) -> Presentation<SigningKey> {
    let keys: Vec<_> = (0..anchors)
        .map(|i| SigningKey::from_seed(&[i as u8 + 1; 32]))
        .collect();
    let issuer = &keys[anchors - 1];
    let fixture = issue(issuer.public_key.clone(), &COSE_PREFIX, |m| issuer.sign(m), client());
    let statement = statement(keys.iter().map(|k| k.public_key.clone()).collect(), &fixture);
    Presentation {
        keys,
        fixture,
        statement,
    }
}
