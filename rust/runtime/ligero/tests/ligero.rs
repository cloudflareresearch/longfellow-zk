// Copyright 2026 Google LLC.
//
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

use std::cell::Cell;

use core_algebra::SerializableField;
use runtime_algebra::{
    gf2_128::Gf2_128RuntimeField, lch14_reed_solomon::Lch14InterpolatorFactory,
    subfield::BinarySubfield, AlgebraicField, ElementOf, Interpolator, RuntimeField, Subfield,
    SupportsSampling,
};
use runtime_ligero::{
    estimate_proof_size, estimate_proof_size_with_boundary, optimize_geometry,
    optimize_geometry_with_boundary, LigeroCommitment, LigeroConfig, LigeroError,
    LigeroLinearConstraint, LigeroParam, LigeroProof, LigeroProver, LigeroQuadraticConstraint,
    LigeroVerifier, PreparedInterpolators,
};
use runtime_merkle::{Digest, MerkleError};
use runtime_random::{RandomEngine, Transcript};

struct SimpleRng {
    state: u64,
}
impl RandomEngine for SimpleRng {
    fn bytes(&mut self, len: usize) -> Vec<u8> {
        let mut buf = Vec::with_capacity(len);
        for _ in 0..len {
            self.state = self
                .state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            buf.push((self.state >> 32) as u8);
        }
        buf
    }
}

struct BadInterpolator<I> {
    real: I,
    should_fail: bool,
    n: usize,
    m: usize,
}

impl<const W: usize, F: RuntimeField<W>, I: Interpolator<W, F>> Interpolator<W, F>
    for BadInterpolator<I>
{
    fn interpolate(&self, y: &mut [F::E]) {
        self.real.interpolate(y);
        if self.should_fail && self.m > self.n {
            let first = y[self.n].clone();
            for i in self.n..self.m - 1 {
                y[i] = y[i + 1].clone();
            }
            y[self.m - 1] = first;
        }
    }
}
struct BadInterpolatorFactory<'a, IF> {
    real: &'a IF,
    calls: std::cell::Cell<usize>,
    should_fail_at: usize,
}

impl<
        const W: usize,
        F: RuntimeField<W>,
        IF: runtime_algebra::interpolator::InterpolatorFactory<W, F>,
    > runtime_algebra::interpolator::InterpolatorFactory<W, F> for BadInterpolatorFactory<'_, IF>
{
    type Interpolator = BadInterpolator<IF::Interpolator>;

    fn make(&self, n: usize, m: usize) -> Self::Interpolator {
        let real = self.real.make(n, m);
        self.calls.set(self.calls.get() + 1);
        let should_fail = self.calls.get() == self.should_fail_at;
        BadInterpolator {
            real,
            should_fail,
            n,
            m,
        }
    }

    fn can_encode(&self, ylen: usize, block_enc: usize) -> bool {
        self.real.can_encode(ylen, block_enc)
    }
}
struct SlowMiddleProduct<'a, const W: usize, F: RuntimeField<W>> {
    f: &'a F,
    y: Vec<F::E>,
}

impl<const W: usize, F: RuntimeField<W>> runtime_algebra::middle_product::MiddleProduct<W, F>
    for SlowMiddleProduct<'_, W, F>
{
    fn middle_product(&self, x: &[F::E], z: &mut [F::E]) {
        let n = x.len();
        for (k, z_val) in z.iter_mut().enumerate().skip(n - 1) {
            let s = (0..n).fold(self.f.zero(), |acc, i| {
                if k >= i && (k - i) < self.y.len() {
                    let term = self.f.mulf(&x[i], &self.y[k - i]);
                    self.f.addf(&acc, &term)
                } else {
                    acc
                }
            });
            *z_val = s;
        }
    }
}

struct SlowInterpolator<
    'a,
    const W: usize,
    F: RuntimeField<W> + core_algebra::SupportsU64Conversions,
> {
    rs: runtime_algebra::reed_solomon::ReedSolomon<'a, W, F, SlowMiddleProduct<'a, W, F>>,
}

impl<const W: usize, F: RuntimeField<W> + core_algebra::SupportsU64Conversions> Interpolator<W, F>
    for SlowInterpolator<'_, W, F>
{
    fn interpolate(&self, y: &mut [F::E]) {
        self.rs.interpolate(y);
    }
}
struct SlowInterpolatorFactory<
    'a,
    const W: usize,
    F: RuntimeField<W> + core_algebra::SupportsU64Conversions,
> {
    f: &'a F,
}

impl<'a, const W: usize, F: RuntimeField<W> + core_algebra::SupportsU64Conversions>
    runtime_algebra::interpolator::InterpolatorFactory<W, F> for SlowInterpolatorFactory<'a, W, F>
{
    type Interpolator = SlowInterpolator<'a, W, F>;

    fn make(&self, n: usize, m: usize) -> Self::Interpolator {
        let rs = runtime_algebra::reed_solomon::ReedSolomon::new(n, m, self.f, |inverses| {
            SlowMiddleProduct {
                f: self.f,
                y: inverses.to_vec(),
            }
        });
        SlowInterpolator { rs }
    }

    fn can_encode(&self, _ylen: usize, _block_enc: usize) -> bool {
        true
    }
}
#[allow(clippy::too_many_arguments)]
fn ligero_test<
    const W: usize,
    F: RuntimeField<W> + SerializableField + SupportsSampling<W> + Sync,
    IF: runtime_algebra::interpolator::InterpolatorFactory<W, F>,
    SF: Subfield<E = ElementOf<F>>,
>(
    make_interpolator: &IF,
    f: &F,
    sf: &SF,
    nw: usize,
    nq: usize,
    nreq: usize,
    nl: usize,
    block_enc: usize,
) where
    ElementOf<F>: Send + Sync,
    IF::Interpolator: Sync,
{
    let param = LigeroParam::new(
        nw,
        nq,
        LigeroConfig {
            rateinv: 4,
            nreq,
            block_enc,
        },
        &make_interpolator,
    );

    let mut rng = SimpleRng { state: 42 };

    let mut w = vec![f.zero(); nw];
    let mut a = vec![f.zero(); nw];
    for i in 0..nw {
        w[i] = f.sample(|buf| rng.bytes(buf));
        a[i] = f.sample(|buf| rng.bytes(buf));
    }

    let mut lqc = vec![LigeroQuadraticConstraint { x: 0, y: 0, z: 0 }; nq];
    for i in 0..nq {
        lqc[i].z = 2 * i + 1;
        lqc[i].x = 2 * (((rng.state as usize) % nw) / 2);
        rng.state = rng.state.wrapping_add(1);
        lqc[i].y = 2 * (((rng.state as usize) % nw) / 2);
        rng.state = rng.state.wrapping_add(1);
        w[lqc[i].z] = f.mulf(&w[lqc[i].x], &w[lqc[i].y]);
    }

    let mut llterm = Vec::new();
    let mut b = vec![f.zero(); nl];
    for w_idx in 0..nw {
        let term = LigeroLinearConstraint {
            c: w_idx % nl,
            w: w_idx,
            k: a[w_idx].clone(),
        };
        llterm.push(term);
        b[w_idx % nl] = f.subf(&b[w_idx % nl], &f.mulf(&w[w_idx], &a[w_idx]));
    }

    let mut ts_prover = Transcript::new(b"test");
    let (prover, commitment) = LigeroProver::commit(
        0,
        &w,
        param,
        &mut ts_prover,
        &lqc,
        &make_interpolator,
        &mut rng,
        f,
        sf,
    );

    let hash_of_ligero_statement = Digest {
        data: [
            0xba, 0xad, 0xf0, 0x0d, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0,
        ],
    };
    let proof = prover.prove(
        &b,
        &mut ts_prover,
        &llterm,
        &hash_of_ligero_statement,
        &lqc,
        &make_interpolator,
        f,
    );

    let mut ts_verifier = Transcript::new(b"test");
    let mut verifier = LigeroVerifier::new(&mut ts_verifier, &param);
    verifier.receive_commitment(&commitment);
    let verify_res = verifier.verify(
        &b,
        &commitment,
        &proof,
        &llterm,
        &hash_of_ligero_statement,
        &lqc,
        &make_interpolator,
        f,
    );
    assert_eq!(verify_res, Ok(()));

    let buf_prover = ts_prover.bytes(256);
    let buf_verifier = ts_verifier.bytes(256);
    assert_eq!(
        buf_prover, buf_verifier,
        "Prover and verifier transcripts differ!"
    );

    let serialized = proof
        .write(&param.geom, f, sf)
        .expect("Failed to serialize LigeroProof");
    let mut r_slice = serialized.as_slice();
    let proof_back = LigeroProof::read(&mut r_slice, &param.geom, f, sf)
        .expect("Failed to deserialize LigeroProof");
    assert!(r_slice.is_empty());

    let mut ts_verifier_back = Transcript::new(b"test");
    let mut verifier_back = LigeroVerifier::new(&mut ts_verifier_back, &param);
    verifier_back.receive_commitment(&commitment);
    let verify_res_back = verifier_back.verify(
        &b,
        &commitment,
        &proof_back,
        &llterm,
        &hash_of_ligero_statement,
        &lqc,
        &make_interpolator,
        f,
    );
    assert_eq!(verify_res_back, Ok(()));

    let buf_verifier_back = ts_verifier_back.bytes(256);
    assert_eq!(
        buf_prover, buf_verifier_back,
        "Prover and verifier_back transcripts differ!"
    );

    let prepared = PreparedInterpolators::new(&param, &make_interpolator);
    let mut ts_verifier_prepared = Transcript::new(b"test");
    let mut verifier_prepared = LigeroVerifier::new(&mut ts_verifier_prepared, &param);
    verifier_prepared.receive_commitment(&commitment);
    let verify_res_prepared = verifier_prepared.verify_prepared(
        &b,
        &commitment,
        &proof,
        &llterm,
        &hash_of_ligero_statement,
        &lqc,
        &prepared,
        f,
    );
    assert_eq!(verify_res_prepared, Ok(()));

    let buf_verifier_prepared = ts_verifier_prepared.bytes(256);
    assert_eq!(
        buf_prover, buf_verifier_prepared,
        "Prover and verifier_prepared transcripts differ!"
    );

}

fn test_ligero_verifier_failures_generic<
    const W: usize,
    F: RuntimeField<W> + SerializableField + SupportsSampling<W>,
    IF: runtime_algebra::interpolator::InterpolatorFactory<W, F>,
    SF: Subfield<E = ElementOf<F>>,
>(
    make_interpolator: &IF,
    f: &F,
    sf: &SF,
) {
    let nw = 300;
    let nq = 30;
    let nreq = 18;
    let nl = 7;
    let param = LigeroParam::new(
        nw,
        nq,
        LigeroConfig {
            rateinv: 4,
            nreq,
            block_enc: 256,
        },
        &make_interpolator,
    );

    let mut rng = SimpleRng { state: 100 };

    let mut w = vec![f.zero(); nw];
    let mut a = vec![f.zero(); nw];
    for i in 0..nw {
        w[i] = f.sample(|buf| rng.bytes(buf));
        a[i] = f.sample(|buf| rng.bytes(buf));
    }

    let mut lqc = vec![LigeroQuadraticConstraint { x: 0, y: 0, z: 0 }; nq];
    for i in 0..nq {
        lqc[i].z = 3 * i + 2;
        lqc[i].x = 3 * i;
        lqc[i].y = 3 * i + 1;
        w[lqc[i].z] = f.mulf(&w[lqc[i].x], &w[lqc[i].y]);
    }

    let mut llterm = Vec::new();
    let mut b = vec![f.zero(); nl];
    for w_idx in 0..nw {
        let term = LigeroLinearConstraint {
            c: w_idx % nl,
            w: w_idx,
            k: a[w_idx].clone(),
        };
        llterm.push(term);
        b[w_idx % nl] = f.subf(&b[w_idx % nl], &f.mulf(&w[w_idx], &a[w_idx]));
    }

    let mut ts_prover = Transcript::new(b"test");
    let (prover, commitment) = LigeroProver::commit(
        0,
        &w,
        param,
        &mut ts_prover,
        &lqc,
        &make_interpolator,
        &mut rng,
        f,
        sf,
    );

    let hash_of_ligero_statement = Digest {
        data: [
            0xba, 0xad, 0xf0, 0x0d, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0,
        ],
    };
    let proof = prover.prove(
        &b,
        &mut ts_prover,
        &llterm,
        &hash_of_ligero_statement,
        &lqc,
        &make_interpolator,
        f,
    );

    // 1. merkle_check failed
    {
        let mut ts = Transcript::new(b"test");
        let mut verifier = LigeroVerifier::new(&mut ts, &param);
        let mut bad_comm = commitment.clone();
        bad_comm.root.data[0] ^= 1;
        verifier.receive_commitment(&bad_comm);
        let verify_res = verifier.verify(
            &b,
            &bad_comm,
            &proof,
            &llterm,
            &hash_of_ligero_statement,
            &lqc,
            &make_interpolator,
            f,
        );
        match (W, verify_res) {
            (
                2,
                Err(LigeroError::MerkleCheckFailed(MerkleError::ProofLengthMismatch {
                    expected: 46,
                    found: 45,
                })),
            ) => {}
            (
                4,
                Err(LigeroError::MerkleCheckFailed(MerkleError::RootMismatch { expected, found })),
            ) => {
                assert_eq!(expected, bad_comm.root);
                assert_ne!(found, bad_comm.root);
            }
            (_, other) => panic!("wrong error for corrupted Merkle commitment: {other:?}"),
        }
    }

    // 2. wrong dot product
    {
        let mut ts = Transcript::new(b"test");
        let mut verifier = LigeroVerifier::new(&mut ts, &param);
        verifier.receive_commitment(&commitment);
        let mut bad_b = b.clone();
        bad_b[0] = f.addf(&bad_b[0], &f.one());
        let verify_res = verifier.verify(
            &bad_b,
            &commitment,
            &proof,
            &llterm,
            &hash_of_ligero_statement,
            &lqc,
            &make_interpolator,
            f,
        );
        assert_eq!(verify_res, Err(LigeroError::LinearInnerProductMismatch));
    }

    // 3. dot_check failed
    {
        let mut ts = Transcript::new(b"test");
        let mut verifier = LigeroVerifier::new(&mut ts, &param);
        verifier.receive_commitment(&commitment);
        let mut bad_llterm = llterm.clone();
        bad_llterm[0].k = f.addf(&bad_llterm[0].k, &f.one());
        let verify_res = verifier.verify(
            &b,
            &commitment,
            &proof,
            &bad_llterm,
            &hash_of_ligero_statement,
            &lqc,
            &make_interpolator,
            f,
        );
        assert_eq!(verify_res, Err(LigeroError::DotCheckFailed));
    }

    // 4. low_degree_check failed
    {
        let mut ts = Transcript::new(b"test");
        let mut verifier = LigeroVerifier::new(&mut ts, &param);
        verifier.receive_commitment(&commitment);
        let bad_interpolator = BadInterpolatorFactory {
            real: make_interpolator,
            calls: Cell::new(0),
            should_fail_at: 1,
        };
        let verify_res = verifier.verify(
            &b,
            &commitment,
            &proof,
            &llterm,
            &hash_of_ligero_statement,
            &lqc,
            &bad_interpolator,
            f,
        );
        assert_eq!(verify_res, Err(LigeroError::LowDegreeCheckFailed));
    }

    // 5. quadratic_check failed
    {
        let mut ts = Transcript::new(b"test");
        let mut verifier = LigeroVerifier::new(&mut ts, &param);
        verifier.receive_commitment(&commitment);
        let bad_interpolator = BadInterpolatorFactory {
            real: make_interpolator,
            calls: Cell::new(0),
            should_fail_at: 4,
        };
        let verify_res = verifier.verify(
            &b,
            &commitment,
            &proof,
            &llterm,
            &hash_of_ligero_statement,
            &lqc,
            &bad_interpolator,
            f,
        );
        assert_eq!(verify_res, Err(LigeroError::QuadraticCheckFailed));
    }

    // 6. out of bounds linear constraint fails cleanly without panicking
    {
        let mut ts = Transcript::new(b"test");
        let mut verifier = LigeroVerifier::new(&mut ts, &param);
        verifier.receive_commitment(&commitment);
        let mut bad_llterm = llterm.clone();
        bad_llterm[0].w = nw + 100;
        let verify_res = verifier.verify(
            &b,
            &commitment,
            &proof,
            &bad_llterm,
            &hash_of_ligero_statement,
            &lqc,
            make_interpolator,
            f,
        );
        assert_eq!(
            verify_res,
            Err(LigeroError::InvalidProof(
                "linear constraint index out of bounds".to_string()
            ))
        );
    }

    // 7. out of bounds quadratic constraint fails cleanly without panicking
    {
        let mut ts = Transcript::new(b"test");
        let mut verifier = LigeroVerifier::new(&mut ts, &param);
        verifier.receive_commitment(&commitment);
        let mut bad_lqc = lqc.clone();
        bad_lqc[0].x = nw + 100;
        let verify_res = verifier.verify(
            &b,
            &commitment,
            &proof,
            &llterm,
            &hash_of_ligero_statement,
            &bad_lqc,
            make_interpolator,
            f,
        );
        assert_eq!(
            verify_res,
            Err(LigeroError::InvalidProof(
                "quadratic constraint index out of bounds".to_string()
            ))
        );
    }
}

#[test]
fn test_debug_try_new() {
    let nw_hash = 77998;
    let nq_hash = 20;
    let config_hash = runtime_ligero::param::LigeroConfig {
        rateinv: 7,
        nreq: 132,
        block_enc: 451,
    };
    let gf2_runtime = Gf2_128RuntimeField::new();
    let subfield = BinarySubfield::new(&core_algebra::proto::GF2_16_BASIS_V1);
    let factory =
        runtime_algebra::lch14_reed_solomon::Lch14InterpolatorFactory::new(&gf2_runtime, &subfield);
    let res = runtime_ligero::param::LigeroParam::try_new(nw_hash, nq_hash, config_hash, &factory);
    println!("DEBUG TEST RES: {res:?}");
}

#[test]
fn test_ligero_gf2_128() {
    let f = Gf2_128RuntimeField::new();
    let sf = runtime_algebra::subfield::BinarySubfield::new(&core_algebra::proto::GF2_16_BASIS_V1);
    let make_interpolator = Lch14InterpolatorFactory::new(&f, &sf);
    ligero_test(&make_interpolator, &f, &sf, 3000, 300, 189, 7, 4096);
    test_ligero_verifier_failures_generic(&make_interpolator, &f, &sf);
}

#[test]
fn test_ligero_p256() {
    let f = runtime_algebra::p256::P256Field::new();
    let sf = runtime_algebra::p256::P256Subfield::new(&f);
    let make_slow_rs = SlowInterpolatorFactory { f: &f };
    ligero_test(&make_slow_rs, &f, &sf, 300, 30, 18, 7, 256);
    test_ligero_verifier_failures_generic(&make_slow_rs, &f, &sf);
}

/// `PreparedInterpolators` is meant to be built once per `LigeroParam` and reused across many
/// proofs; this checks that reuse doesn't corrupt state across verifications by verifying
/// several independently generated proofs with a single shared instance.
#[test]
fn test_ligero_prepared_interpolators_reused_across_proofs() {
    let f = Gf2_128RuntimeField::new();
    let sf = BinarySubfield::new(&core_algebra::proto::GF2_16_BASIS_V1);
    let make_interpolator = Lch14InterpolatorFactory::new(&f, &sf);

    let nw = 300;
    let nq = 30;
    let nreq = 18;
    let nl = 7;
    let param = LigeroParam::new(
        nw,
        nq,
        LigeroConfig {
            rateinv: 4,
            nreq,
            block_enc: 256,
        },
        &make_interpolator,
    );

    // Built once, ahead of the loop, and reused for every proof below.
    let prepared = PreparedInterpolators::new(&param, &make_interpolator);

    for seed in [7u64, 99u64, 4242u64] {
        let mut rng = SimpleRng { state: seed };

        let mut w = vec![f.zero(); nw];
        let mut a = vec![f.zero(); nw];
        for i in 0..nw {
            w[i] = f.sample(|buf| rng.bytes(buf));
            a[i] = f.sample(|buf| rng.bytes(buf));
        }

        let mut lqc = vec![LigeroQuadraticConstraint { x: 0, y: 0, z: 0 }; nq];
        for i in 0..nq {
            lqc[i].z = 2 * i + 1;
            lqc[i].x = 2 * (((rng.state as usize) % nw) / 2);
            rng.state = rng.state.wrapping_add(1);
            lqc[i].y = 2 * (((rng.state as usize) % nw) / 2);
            rng.state = rng.state.wrapping_add(1);
            w[lqc[i].z] = f.mulf(&w[lqc[i].x], &w[lqc[i].y]);
        }

        let mut llterm = Vec::new();
        let mut b = vec![f.zero(); nl];
        for w_idx in 0..nw {
            let term = LigeroLinearConstraint {
                c: w_idx % nl,
                w: w_idx,
                k: a[w_idx],
            };
            llterm.push(term);
            b[w_idx % nl] = f.subf(&b[w_idx % nl], &f.mulf(&w[w_idx], &a[w_idx]));
        }

        let mut ts_prover = Transcript::new(b"test_reused");
        let (prover, commitment) = LigeroProver::commit(
            0,
            &w,
            param,
            &mut ts_prover,
            &lqc,
            &make_interpolator,
            &mut rng,
            &f,
            &sf,
        );

        let hash_of_ligero_statement = Digest {
            data: [
                0xba, 0xad, 0xf0, 0x0d, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 0, 0, 0, 0,
            ],
        };
        let proof = prover.prove(
            &b,
            &mut ts_prover,
            &llterm,
            &hash_of_ligero_statement,
            &lqc,
            &make_interpolator,
            &f,
        );

        let mut ts_verifier = Transcript::new(b"test_reused");
        let mut verifier = LigeroVerifier::new(&mut ts_verifier, &param);
        verifier.receive_commitment(&commitment);
        let verify_res = verifier.verify_prepared(
            &b,
            &commitment,
            &proof,
            &llterm,
            &hash_of_ligero_statement,
            &lqc,
            &prepared,
            &f,
        );
        assert_eq!(
            verify_res,
            Ok(()),
            "seed {seed} failed to verify with reused prepared interpolators"
        );
        assert_eq!(
            ts_prover.bytes(256),
            ts_verifier.bytes(256),
            "seed {seed}: prover and verifier transcripts differ"
        );
    }
}

/// A corrupted linear constraint must fail `dot_check`'s row loop whether the bad row is the
/// first or the last one processed, under whatever worker count this geometry naturally
/// selects (see `dot_check_worker_count`).
#[test]
fn test_ligero_verify_prepared_dot_check_failure_in_first_or_last_row() {
    let f = Gf2_128RuntimeField::new();
    let sf = BinarySubfield::new(&core_algebra::proto::GF2_16_BASIS_V1);
    let make_interpolator = Lch14InterpolatorFactory::new(&f, &sf);

    let nw = 300;
    let nq = 30;
    let nreq = 18;
    let nl = 7;
    let param = LigeroParam::new(
        nw,
        nq,
        LigeroConfig {
            rateinv: 4,
            nreq,
            block_enc: 256,
        },
        &make_interpolator,
    );
    // Enough witness rows that index 0 and nw - 1 below land in different tableau rows.
    assert!(
        param.nwqrow > 4,
        "test geometry must have enough rows for first/last witnesses to land in different rows"
    );

    let mut rng = SimpleRng { state: 100 };

    let mut w = vec![f.zero(); nw];
    let mut a = vec![f.zero(); nw];
    for i in 0..nw {
        w[i] = f.sample(|buf| rng.bytes(buf));
        a[i] = f.sample(|buf| rng.bytes(buf));
    }

    let mut lqc = vec![LigeroQuadraticConstraint { x: 0, y: 0, z: 0 }; nq];
    for i in 0..nq {
        lqc[i].z = 3 * i + 2;
        lqc[i].x = 3 * i;
        lqc[i].y = 3 * i + 1;
        w[lqc[i].z] = f.mulf(&w[lqc[i].x], &w[lqc[i].y]);
    }

    let mut llterm = Vec::new();
    let mut b = vec![f.zero(); nl];
    for w_idx in 0..nw {
        let term = LigeroLinearConstraint {
            c: w_idx % nl,
            w: w_idx,
            k: a[w_idx],
        };
        llterm.push(term);
        b[w_idx % nl] = f.subf(&b[w_idx % nl], &f.mulf(&w[w_idx], &a[w_idx]));
    }

    let mut ts_prover = Transcript::new(b"test");
    let (prover, commitment) = LigeroProver::commit(
        0,
        &w,
        param,
        &mut ts_prover,
        &lqc,
        &make_interpolator,
        &mut rng,
        &f,
        &sf,
    );

    let hash_of_ligero_statement = Digest {
        data: [
            0xba, 0xad, 0xf0, 0x0d, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0,
        ],
    };
    let proof = prover.prove(
        &b,
        &mut ts_prover,
        &llterm,
        &hash_of_ligero_statement,
        &lqc,
        &make_interpolator,
        &f,
    );

    let prepared = PreparedInterpolators::new(&param, &make_interpolator);

    // Corrupt the first witness's coefficient (tableau row 0) and the last one (a later row),
    // and check dot_check catches it either way.
    for &corrupt_idx in &[0usize, nw - 1] {
        let mut bad_llterm = llterm.clone();
        bad_llterm[corrupt_idx].k = f.addf(&bad_llterm[corrupt_idx].k, &f.one());

        let mut ts_verifier = Transcript::new(b"test");
        let mut verifier = LigeroVerifier::new(&mut ts_verifier, &param);
        verifier.receive_commitment(&commitment);
        let verify_res = verifier.verify_prepared(
            &b,
            &commitment,
            &proof,
            &bad_llterm,
            &hash_of_ligero_statement,
            &lqc,
            &prepared,
            &f,
        );
        assert_eq!(
            verify_res,
            Err(LigeroError::DotCheckFailed),
            "corrupt_idx={corrupt_idx}: expected DotCheckFailed"
        );
    }
}

/// Bigger geometry than the test above: enough row-work for `dot_check_worker_count` to pick
/// more than one worker when the host reports multiple cores (on a single-core host it still
/// runs serially). Either way, a corrupted row must still be caught.
#[test]
fn test_ligero_verify_prepared_dot_check_failure_with_parallel_capable_geometry() {
    let f = Gf2_128RuntimeField::new();
    let sf = BinarySubfield::new(&core_algebra::proto::GF2_16_BASIS_V1);
    let make_interpolator = Lch14InterpolatorFactory::new(&f, &sf);

    let nw = 3000;
    let nq = 300;
    let nreq = 189;
    let nl = 7;
    let param = LigeroParam::new(
        nw,
        nq,
        LigeroConfig {
            rateinv: 4,
            nreq,
            block_enc: 4096,
        },
        &make_interpolator,
    );
    // Sufficient (not exact) condition for `dot_check_worker_count` to pick more than one
    // worker: comfortably more than two work units of row elements, and more than one row.
    assert!(
        param.nwqrow >= 2 && param.nwqrow.saturating_mul(param.block_enc) >= 4 * 4096,
        "test geometry must have enough row work for more than one dot-check worker on hosts \
         reporting at least 2 available cores"
    );

    let mut rng = SimpleRng { state: 100 };

    let mut w = vec![f.zero(); nw];
    let mut a = vec![f.zero(); nw];
    for i in 0..nw {
        w[i] = f.sample(|buf| rng.bytes(buf));
        a[i] = f.sample(|buf| rng.bytes(buf));
    }

    let mut lqc = vec![LigeroQuadraticConstraint { x: 0, y: 0, z: 0 }; nq];
    for i in 0..nq {
        lqc[i].z = 2 * i + 1;
        lqc[i].x = 2 * (((rng.state as usize) % nw) / 2);
        rng.state = rng.state.wrapping_add(1);
        lqc[i].y = 2 * (((rng.state as usize) % nw) / 2);
        rng.state = rng.state.wrapping_add(1);
        w[lqc[i].z] = f.mulf(&w[lqc[i].x], &w[lqc[i].y]);
    }

    let mut llterm = Vec::new();
    let mut b = vec![f.zero(); nl];
    for w_idx in 0..nw {
        let term = LigeroLinearConstraint {
            c: w_idx % nl,
            w: w_idx,
            k: a[w_idx],
        };
        llterm.push(term);
        b[w_idx % nl] = f.subf(&b[w_idx % nl], &f.mulf(&w[w_idx], &a[w_idx]));
    }

    let mut ts_prover = Transcript::new(b"test");
    let (prover, commitment) = LigeroProver::commit(
        0,
        &w,
        param,
        &mut ts_prover,
        &lqc,
        &make_interpolator,
        &mut rng,
        &f,
        &sf,
    );

    let hash_of_ligero_statement = Digest {
        data: [
            0xba, 0xad, 0xf0, 0x0d, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0,
        ],
    };
    let proof = prover.prove(
        &b,
        &mut ts_prover,
        &llterm,
        &hash_of_ligero_statement,
        &lqc,
        &make_interpolator,
        &f,
    );

    let prepared = PreparedInterpolators::new(&param, &make_interpolator);

    // Corrupt a witness near the start and one near the end, so the bad row falls in a
    // different worker range regardless of exactly how the rows get split.
    for &corrupt_idx in &[0usize, nw - 1] {
        let mut bad_llterm = llterm.clone();
        bad_llterm[corrupt_idx].k = f.addf(&bad_llterm[corrupt_idx].k, &f.one());

        let mut ts_verifier = Transcript::new(b"test");
        let mut verifier = LigeroVerifier::new(&mut ts_verifier, &param);
        verifier.receive_commitment(&commitment);
        let verify_res = verifier.verify_prepared(
            &b,
            &commitment,
            &proof,
            &bad_llterm,
            &hash_of_ligero_statement,
            &lqc,
            &prepared,
            &f,
        );
        assert_eq!(
            verify_res,
            Err(LigeroError::DotCheckFailed),
            "corrupt_idx={corrupt_idx}: expected DotCheckFailed"
        );
    }
}

#[test]
fn test_cpp_roundtrip_gf2_128() {
    let data = include_bytes!("ligero_test_vector.bin");
    let mut offset = 0;

    let read_u64 = |buf: &[u8], off: &mut usize| {
        let val = u64::from_le_bytes(buf[*off..*off + 8].try_into().unwrap());
        *off += 8;
        val as usize
    };

    let nw = read_u64(data, &mut offset);
    let nq = read_u64(data, &mut offset);
    let nreq = read_u64(data, &mut offset);
    let nl = read_u64(data, &mut offset);
    let subfield_boundary = read_u64(data, &mut offset);

    let f = Gf2_128RuntimeField::new();
    let subfield = BinarySubfield::new(&core_algebra::proto::GF2_16_BASIS_V1);

    // Read W
    let mut w = Vec::with_capacity(nw);
    for _ in 0..nw {
        let mut slice = &data[offset..];
        let val = runtime_proto::util::read_elt_field(&mut slice, &f).unwrap();
        offset += f.serialized_size_bytes();
        w.push(val);
    }

    // Read A
    let mut a = Vec::with_capacity(nw);
    for _ in 0..nw {
        let mut slice = &data[offset..];
        let val = runtime_proto::util::read_elt_field(&mut slice, &f).unwrap();
        offset += f.serialized_size_bytes();
        a.push(val);
    }

    // Read lqc
    let mut lqc = Vec::with_capacity(nq);
    for _ in 0..nq {
        let x = read_u64(data, &mut offset);
        let y = read_u64(data, &mut offset);
        let z = read_u64(data, &mut offset);
        lqc.push(LigeroQuadraticConstraint { x, y, z });
    }

    // Read llterm
    let llterm_size = read_u64(data, &mut offset);
    let mut llterm = Vec::with_capacity(llterm_size);
    for _ in 0..llterm_size {
        let c = read_u64(data, &mut offset);
        let w_idx = read_u64(data, &mut offset);
        let mut slice = &data[offset..];
        let val = runtime_proto::util::read_elt_field(&mut slice, &f).unwrap();
        offset += f.serialized_size_bytes();
        llterm.push(LigeroLinearConstraint {
            c,
            w: w_idx,
            k: val,
        });
    }

    // Read b
    let mut b = Vec::with_capacity(nl);
    for _ in 0..nl {
        let mut slice = &data[offset..];
        let val = runtime_proto::util::read_elt_field(&mut slice, &f).unwrap();
        offset += f.serialized_size_bytes();
        b.push(val);
    }

    // Read hash_of_ligero_statement
    let mut hash_bytes = [0u8; 32];
    hash_bytes.copy_from_slice(&data[offset..offset + 32]);
    offset += 32;
    let hash_of_ligero_statement = Digest { data: hash_bytes };

    // Read commitment root
    let mut root_bytes = [0u8; 32];
    root_bytes.copy_from_slice(&data[offset..offset + 32]);
    offset += 32;
    let commitment = LigeroCommitment {
        root: Digest { data: root_bytes },
    };

    // Read proof
    let proof_len = read_u64(data, &mut offset);
    let cpp_proof_bytes = &data[offset..offset + proof_len];
    let make_interpolator = Lch14InterpolatorFactory::new(&f, &subfield);
    let param = LigeroParam::new(
        nw,
        nq,
        LigeroConfig {
            rateinv: 4,
            nreq,
            block_enc: 4096,
        },
        &make_interpolator,
    );

    let sf = runtime_algebra::subfield::BinarySubfield::new(&core_algebra::proto::GF2_16_BASIS_V1);
    // 1. Deserialize C++ proof using Rust's reader
    let mut r_slice = cpp_proof_bytes;
    let cpp_proof = LigeroProof::read(&mut r_slice, &param.geom, &f, &sf)
        .expect("Failed to deserialize C++ proof");
    assert!(r_slice.is_empty());

    // 2. Verify the C++ proof using Rust verifier
    let mut ts_verifier = Transcript::new(b"test");
    let mut verifier = LigeroVerifier::new(&mut ts_verifier, &param);
    verifier.receive_commitment(&commitment);
    let verify_res = verifier.verify(
        &b,
        &commitment,
        &cpp_proof,
        &llterm,
        &hash_of_ligero_statement,
        &lqc,
        &make_interpolator,
        &f,
    );
    assert_eq!(verify_res, Ok(()));

    // 3. Generate the proof locally in Rust with same seed (100) and check byte compatibility!
    let mut rng = SimpleRng { state: 100 };
    let mut ts_prover = Transcript::new(b"test");
    let (prover, commitment_rust) = LigeroProver::commit(
        subfield_boundary,
        &w,
        param,
        &mut ts_prover,
        &lqc,
        &make_interpolator,
        &mut rng,
        &f,
        &sf,
    );

    assert_eq!(
        commitment_rust.root.data, commitment.root.data,
        "Commitment roots do not match!"
    );

    let proof_rust = prover.prove(
        &b,
        &mut ts_prover,
        &llterm,
        &hash_of_ligero_statement,
        &lqc,
        &make_interpolator,
        &f,
    );

    let rust_proof_bytes = proof_rust
        .write(&param.geom, &f, &sf)
        .expect("Failed to serialize Rust proof");

    assert_eq!(
        rust_proof_bytes, cpp_proof_bytes,
        "Rust proof bytes do not match C++ proof bytes!"
    );
}

#[test]
fn estimate_proof_size_with_boundary_treats_crossing_and_quadratic_rows_as_full_field() {
    let f = Gf2_128RuntimeField::new();
    let sf = BinarySubfield::new(&core_algebra::proto::GF2_16_BASIS_V1);
    let make_interpolator = Lch14InterpolatorFactory::new(&f, &sf);

    let nw = 3000;
    let nq = 300;
    let rateinv = 7;
    let nreq = 132;
    // Creates both compact and full-field witness rows.
    let subfield_boundary = 2000;
    let k_bytes = 16;
    let k_subfield_bytes = 2;

    let config = LigeroConfig {
        rateinv,
        nreq,
        block_enc: 4096,
    };
    let param = LigeroParam::new(nw, nq, config, &make_interpolator);
    // Mirrors the estimator's own row split, using only the public
    // `LigeroParam` fields it is built from.
    let compact_rows = (subfield_boundary / param.w).min(param.nwrow);
    let full_rows = param.nwqrow - compact_rows;
    assert!(
        compact_rows > 0,
        "expected at least one fully compact witness row"
    );
    assert!(
        full_rows > param.nqtriples * 3,
        "expected at least one full-field witness row in addition to the quadratic rows"
    );

    let boundary_aware = estimate_proof_size_with_boundary::<2, _, _>(
        nw,
        nq,
        subfield_boundary,
        config,
        k_bytes,
        k_subfield_bytes,
        &make_interpolator,
    )
    .unwrap();
    // The existing estimator assumes every row is compact.
    let all_compact_estimate = estimate_proof_size::<2, _, _>(
        nw,
        nq,
        config,
        k_bytes,
        k_subfield_bytes,
        &make_interpolator,
    )
    .unwrap();

    let expected_delta = full_rows * param.geom.nreq * (k_bytes - k_subfield_bytes);
    assert_eq!(boundary_aware - all_compact_estimate, expected_delta);
}

#[test]
fn optimize_geometry_with_boundary_selection_is_no_worse_than_blind_selection() {
    let f = Gf2_128RuntimeField::new();
    let sf = BinarySubfield::new(&core_algebra::proto::GF2_16_BASIS_V1);
    let make_interpolator = Lch14InterpolatorFactory::new(&f, &sf);

    let nw = 3000;
    let nq = 300;
    let rateinv = 7;
    let nreq = 132;
    let subfield_boundary = 2000;
    let k_bytes = 16;
    let k_subfield_bytes = 2;

    let all_compact_block_enc = optimize_geometry::<2, _, _>(
        nw,
        nq,
        rateinv,
        nreq,
        k_bytes,
        k_subfield_bytes,
        &make_interpolator,
    );
    let boundary_block_enc = optimize_geometry_with_boundary::<2, _, _>(
        nw,
        nq,
        subfield_boundary,
        rateinv,
        nreq,
        k_bytes,
        k_subfield_bytes,
        &make_interpolator,
    );
    assert_ne!(
        all_compact_block_enc, 0,
        "all-compact optimizer must find a feasible geometry"
    );
    assert_ne!(
        boundary_block_enc, 0,
        "boundary-aware optimizer must find a feasible geometry for this (nw, nq)"
    );

    let score = |block_enc: usize| {
        estimate_proof_size_with_boundary::<2, _, _>(
            nw,
            nq,
            subfield_boundary,
            LigeroConfig {
                rateinv,
                nreq,
                block_enc,
            },
            k_bytes,
            k_subfield_bytes,
            &make_interpolator,
        )
        .unwrap()
    };

    assert!(
        score(boundary_block_enc) <= score(all_compact_block_enc),
        "boundary-aware selection ({boundary_block_enc}) must not score worse than all-compact selection ({all_compact_block_enc}) under the corrected estimator"
    );
}
