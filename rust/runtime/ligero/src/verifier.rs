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

use std::{num::NonZeroUsize, ops::Range, thread};

use core_algebra::ElementOf;
use runtime_algebra::{blas, Interpolator, InterpolatorFactory, RuntimeField, SupportsSampling};
use runtime_proto::LigeroProof;
use runtime_random::Transcript;
use sha2::digest::Update;

use crate::{
    common::{inner_product_vector, layout_aext_into},
    param::{
        LigeroCommitment, LigeroLinearConstraint, LigeroParam, LigeroQuadraticConstraint,
        PreparedInterpolators,
    },
    transcript::TranscriptLigero,
    LigeroError,
};

pub struct LigeroVerifier<'a> {
    ts: &'a mut Transcript,
    param: &'a LigeroParam,
}

impl<'a> LigeroVerifier<'a> {
    pub fn new(ts: &'a mut Transcript, param: &'a LigeroParam) -> Self {
        Self { ts, param }
    }

    /// Replays commitment transmission from P to V.
    pub fn receive_commitment(&mut self, commitment: &LigeroCommitment) {
        // P -> V
        self.ts.write_commitment(commitment);
    }

    /// Main verification algorithm for Ligero arguments.
    ///
    /// Uncached fallback: It builds a fresh interpolator from `make_interpolator` for each call.
    /// Prefer [`Self::verify_prepared`] when verifying multiple proofs under the same
    /// `LigeroParam`, since it builds each interpolator once and reuses it.
    #[allow(clippy::too_many_arguments)]
    pub fn verify<
        const W: usize,
        F: RuntimeField<W> + core_algebra::SerializableField + SupportsSampling<W>,
        IF: InterpolatorFactory<W, F>,
    >(
        &mut self,
        linear_evals: &[ElementOf<F>],
        commitment: &LigeroCommitment,
        proof: &LigeroProof<W, F>,
        linear_constraints: &[LigeroLinearConstraint<W, F>],
        hash_of_ligero_statement: &runtime_merkle::Digest,
        quadratic_constraints: &[LigeroQuadraticConstraint],
        make_interpolator: &IF,
        f: &F,
    ) -> Result<(), LigeroError> {
        self.validate_shapes(
            proof,
            linear_evals,
            linear_constraints,
            quadratic_constraints,
        )?;

        let (u_ldt, alphal, alphaq, u_quad, idx) = {
            let _phase = util::phase_guard!("ligero.challenge_replay");
            self.replay_challenges(linear_evals.len(), proof, hash_of_ligero_statement, f)
        };

        // P -> V (final message) - Omitted to match C++ behavior
        {
            let _phase = util::phase_guard!("ligero.merkle");
            self.merkle_check(&idx, commitment, proof, f)
                .map_err(LigeroError::MerkleCheckFailed)?;
        }

        {
            let _phase = util::phase_guard!("ligero.low_degree");
            let interp_block = make_interpolator.make(self.param.block, self.param.block_enc);
            if !self.low_degree_check(&idx, &u_ldt, proof, &interp_block, f) {
                return Err(LigeroError::LowDegreeCheckFailed);
            }
        }

        // Linear check
        let a = {
            let _phase = util::phase_guard!("ligero.linear_constraints");
            inner_product_vector(
                self.param,
                linear_constraints,
                &alphal,
                quadratic_constraints,
                &alphaq,
                f,
            )
        };

        {
            let _phase = util::phase_guard!("ligero.dot_openings");
            let interp_block = make_interpolator.make(self.param.block, self.param.block_enc);
            let interp_dblock = make_interpolator.make(self.param.dblock, self.param.block_enc);
            if !self.dot_check(&idx, &a, proof, &interp_block, &interp_dblock, f) {
                return Err(LigeroError::DotCheckFailed);
            }
        }

        self.check_dot_claim(linear_evals, &alphal, proof, f)?;

        {
            let _phase = util::phase_guard!("ligero.quadratic");
            let interp_dblock = make_interpolator.make(self.param.dblock, self.param.block_enc);
            if !self.quadratic_check(&idx, &u_quad, proof, &interp_dblock, f) {
                return Err(LigeroError::QuadraticCheckFailed);
            }
        }

        Ok(())
    }

    /// Like [`Self::verify`], but reuses interpolators prepared once for this geometry
    /// instead of building fresh ones.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_prepared<
        const W: usize,
        F: RuntimeField<W> + core_algebra::SerializableField + SupportsSampling<W> + Sync,
        I: Interpolator<W, F> + Sync,
    >(
        &mut self,
        linear_evals: &[ElementOf<F>],
        commitment: &LigeroCommitment,
        proof: &LigeroProof<W, F>,
        linear_constraints: &[LigeroLinearConstraint<W, F>],
        hash_of_ligero_statement: &runtime_merkle::Digest,
        quadratic_constraints: &[LigeroQuadraticConstraint],
        prepared: &PreparedInterpolators<I>,
        f: &F,
    ) -> Result<(), LigeroError>
    where
        F::E: Send + Sync,
    {
        self.validate_shapes(
            proof,
            linear_evals,
            linear_constraints,
            quadratic_constraints,
        )?;

        let (u_ldt, alphal, alphaq, u_quad, idx) = {
            let _phase = util::phase_guard!("ligero.challenge_replay");
            self.replay_challenges(linear_evals.len(), proof, hash_of_ligero_statement, f)
        };

        {
            let _phase = util::phase_guard!("ligero.merkle");
            self.merkle_check(&idx, commitment, proof, f)
                .map_err(LigeroError::MerkleCheckFailed)?;
        }

        {
            let _phase = util::phase_guard!("ligero.low_degree");
            if !self.low_degree_check(&idx, &u_ldt, proof, &prepared.block, f) {
                return Err(LigeroError::LowDegreeCheckFailed);
            }
        }

        // Linear check
        let a = {
            let _phase = util::phase_guard!("ligero.linear_constraints");
            inner_product_vector(
                self.param,
                linear_constraints,
                &alphal,
                quadratic_constraints,
                &alphaq,
                f,
            )
        };

        {
            let _phase = util::phase_guard!("ligero.dot_openings");
            if !self.dot_check_prepared(
                &idx,
                &a,
                proof,
                &prepared.block,
                &prepared.dblock,
                f,
            ) {
                return Err(LigeroError::DotCheckFailed);
            }
        }

        self.check_dot_claim(linear_evals, &alphal, proof, f)?;

        {
            let _phase = util::phase_guard!("ligero.quadratic");
            if !self.quadratic_check(&idx, &u_quad, proof, &prepared.dblock, f) {
                return Err(LigeroError::QuadraticCheckFailed);
            }
        }

        Ok(())
    }

    fn validate_shapes<const W: usize, F: RuntimeField<W> + core_algebra::SerializableField>(
        &self,
        proof: &LigeroProof<W, F>,
        linear_evals: &[ElementOf<F>],
        linear_constraints: &[LigeroLinearConstraint<W, F>],
        quadratic_constraints: &[LigeroQuadraticConstraint],
    ) -> Result<(), LigeroError> {
        if proof.y_ldt.len() != self.param.block {
            return Err(LigeroError::InvalidProof(
                "invalid y_ldt length".to_string(),
            ));
        }
        if proof.y_dot.len() != self.param.dblock {
            return Err(LigeroError::InvalidProof(
                "invalid y_dot length".to_string(),
            ));
        }
        if proof.y_quad_0.len() != self.param.r {
            return Err(LigeroError::InvalidProof(
                "invalid y_quad_0 length".to_string(),
            ));
        }
        if proof.y_quad_2.len() != self.param.dblock - self.param.block {
            return Err(LigeroError::InvalidProof(
                "invalid y_quad_2 length".to_string(),
            ));
        }
        if proof.req.len() != self.param.nrow * self.param.nreq {
            return Err(LigeroError::InvalidProof("invalid req length".to_string()));
        }

        for term in linear_constraints {
            if term.w >= self.param.nw || term.c >= linear_evals.len() {
                return Err(LigeroError::InvalidProof(
                    "linear constraint index out of bounds".to_string(),
                ));
            }
        }
        if quadratic_constraints.len() < self.param.nq {
            return Err(LigeroError::InvalidProof(
                "invalid quadratic constraints length".to_string(),
            ));
        }
        for l in &quadratic_constraints[..self.param.nq] {
            if l.x >= self.param.nw || l.y >= self.param.nw || l.z >= self.param.nw {
                return Err(LigeroError::InvalidProof(
                    "quadratic constraint index out of bounds".to_string(),
                ));
            }
        }

        Ok(())
    }

    // Replays the protocol in order to compute all the challenges.
    //
    // `u_ldt`/`alphal`/`alphaq`/`u_quad` are sampled before `y_ldt`/`y_dot`/`y_quad` are
    // written to the transcript below. This is sound because column verification checks the
    // claimed linear combinations against rows opened from the Merkle commitment. Only `idx`,
    // sampled after the writes, must depend on them, so a mismatch is still caught there.
    fn replay_challenges<
        const W: usize,
        F: RuntimeField<W> + core_algebra::SerializableField + SupportsSampling<W>,
    >(
        &mut self,
        nl: usize,
        proof: &LigeroProof<W, F>,
        hash_of_ligero_statement: &runtime_merkle::Digest,
        f: &F,
    ) -> (Vec<F::E>, Vec<F::E>, Vec<[F::E; 3]>, Vec<F::E>, Vec<usize>) {
        self.ts.write_ligero_statement(hash_of_ligero_statement);
        let u_ldt = self.ts.gen_uldt(self.param, f);
        let alphal = self.ts.gen_alphal(nl, f);
        let alphaq = self.ts.gen_alphaq(self.param, f);
        let u_quad = self.ts.gen_uquad(self.param, f);
        self.ts.write_elt_field_slice(&proof.y_ldt, f);
        self.ts.write_elt_field_slice(&proof.y_dot, f);
        self.ts.write_elt_field_slice(&proof.y_quad_0, f);
        self.ts.write_elt_field_slice(&proof.y_quad_2, f);
        let idx = self.ts.gen_idx(self.param);
        (u_ldt, alphal, alphaq, u_quad, idx)
    }

    // Checks the claimed value of the inner product for linear constraint A w + b = 0.
    // proof_dot = alpha_L . (A w)
    // want_dot  = alpha_L . b
    // Requirement: proof_dot + want_dot == 0
    fn check_dot_claim<const W: usize, F: RuntimeField<W> + core_algebra::SerializableField>(
        &self,
        linear_evals: &[ElementOf<F>],
        alphal: &[F::E],
        proof: &LigeroProof<W, F>,
        f: &F,
    ) -> Result<(), LigeroError> {
        let _phase = util::phase_guard!("ligero.dot_claim");
        let want_dot = blas::dot(linear_evals, alphal, f);
        let proof_dot = blas::dot1(&proof.y_dot[self.param.r..self.param.r + self.param.w], f);
        let mut sum = proof_dot;
        f.add(&mut sum, &want_dot);
        if sum != f.zero() {
            return Err(LigeroError::LinearInnerProductMismatch);
        }
        Ok(())
    }

    fn interpolate_req_columns<const W: usize, F: RuntimeField<W>, I: Interpolator<W, F>>(
        &self,
        ylen: usize,
        idx: &[usize],
        y: &[F::E],
        interpolator: &I,
        f: &F,
    ) -> Vec<F::E> {
        let mut yext = y[..ylen].to_vec();
        yext.resize(self.param.block_enc, f.zero());
        interpolator.interpolate(&mut yext);

        let mut yp = Vec::with_capacity(self.param.nreq);
        for &i in idx {
            yp.push(yext[self.param.dblock + i].clone());
        }
        yp
    }

    fn merkle_check<const W: usize, F: RuntimeField<W> + core_algebra::SerializableField>(
        &self,
        idx: &[usize],
        commitment: &LigeroCommitment,
        proof: &LigeroProof<W, F>,
        f: &F,
    ) -> Result<(), runtime_merkle::MerkleError> {
        let len = f.serialized_size_bytes();
        let mut updhash = |r: usize, _col_idx: usize, sha: &mut sha2::Sha256| {
            let mut buf = [0u8; 128];
            for i in 0..self.param.nrow {
                let val = &proof.req[i * self.param.nreq + r];
                f.to_bytes_into(val, &mut buf[..len]);
                sha.update(&buf[..len]);
            }
        };

        runtime_merkle::verify(
            self.param.block_enc - self.param.dblock,
            &commitment.root,
            idx,
            &proof.merkle,
            &mut updhash,
        )
    }

    fn low_degree_check<
        const W: usize,
        F: RuntimeField<W> + core_algebra::SerializableField,
        I: Interpolator<W, F>,
    >(
        &self,
        idx: &[usize],
        u_ldt: &[F::E],
        proof: &LigeroProof<W, F>,
        interp_block: &I,
        f: &F,
    ) -> bool {
        // The ILDT blinding row with coefficient 1
        let mut yc = proof.req
            [self.param.ildt * self.param.nreq..(self.param.ildt + 1) * self.param.nreq]
            .to_vec();

        // All remaining witness and quadratic rows with coefficient u_ldt[]
        for (i, u_ldt_elt) in u_ldt.iter().enumerate().take(self.param.nwqrow) {
            blas::axpy(
                &mut yc,
                u_ldt_elt,
                &proof.req[(i + self.param.iw) * self.param.nreq
                    ..(i + self.param.iw + 1) * self.param.nreq],
                f,
            );
        }

        let yp = self.interpolate_req_columns(self.param.block, idx, &proof.y_ldt, interp_block, f);

        blas::equal(&yp, &yc)
    }

    /// Serial dot-product opening check used only by [`Self::verify`]. See
    /// [`Self::dot_check_prepared`] for the parallel counterpart used by
    /// [`Self::verify_prepared`].
    fn dot_check<
        const W: usize,
        F: RuntimeField<W> + core_algebra::SerializableField,
        IB: Interpolator<W, F>,
        ID: Interpolator<W, F>,
    >(
        &self,
        idx: &[usize],
        a: &[F::E],
        proof: &LigeroProof<W, F>,
        interp_block: &IB,
        interp_dblock: &ID,
        f: &F,
    ) -> bool {
        // The IDOT blinding row with coefficient 1
        let mut yc = proof.req
            [self.param.idot * self.param.nreq..(self.param.idot + 1) * self.param.nreq]
            .to_vec();

        {
            let mut a_ext = vec![f.zero(); self.param.block_enc];
            for i in 0..self.param.nwqrow {
                layout_aext_into(self.param, i, a, &mut a_ext, f);
                interp_block.interpolate(&mut a_ext);
                let a_req = blas::gather(idx, &a_ext[self.param.dblock..]);

                // Accumulate yc += A[i] \otimes W[i].
                blas::vaxpy(
                    &mut yc,
                    &a_req,
                    &proof.req[(i + self.param.iw) * self.param.nreq
                        ..(i + self.param.iw + 1) * self.param.nreq],
                    f,
                );
            }
        }

        let yp =
            self.interpolate_req_columns(self.param.dblock, idx, &proof.y_dot, interp_dblock, f);
        blas::equal(&yp, &yc)
    }

    /// Parallel counterpart to [`Self::dot_check`], used only by [`Self::verify_prepared`].
    /// `interp_block` and `interp_dblock` share one interpolator type because both come from
    /// the same [`PreparedInterpolators`].
    #[allow(clippy::too_many_arguments)]
    fn dot_check_prepared<
        const W: usize,
        F: RuntimeField<W> + core_algebra::SerializableField + Sync,
        I: Interpolator<W, F> + Sync,
    >(
        &self,
        idx: &[usize],
        a: &[F::E],
        proof: &LigeroProof<W, F>,
        interp_block: &I,
        interp_dblock: &I,
        f: &F,
    ) -> bool
    where
        F::E: Send + Sync,
    {
        let yc = self.dot_check_row_sum(idx, a, proof, interp_block, f);
        let yp =
            self.interpolate_req_columns(self.param.dblock, idx, &proof.y_dot, interp_dblock, f);
        blas::equal(&yp, &yc)
    }

    /// Computes the dot-opening row accumulator, splitting large inputs across scoped threads.
    #[allow(clippy::too_many_arguments)]
    fn dot_check_row_sum<
        const W: usize,
        F: RuntimeField<W> + core_algebra::SerializableField + Sync,
        I: Interpolator<W, F> + Sync,
    >(
        &self,
        idx: &[usize],
        a: &[F::E],
        proof: &LigeroProof<W, F>,
        interp_block: &I,
        f: &F,
    ) -> Vec<F::E>
    where
        F::E: Send + Sync,
    {
        let mut yc = proof.req
            [self.param.idot * self.param.nreq..(self.param.idot + 1) * self.param.nreq]
            .to_vec();

        let param = *self.param;
        let available = thread::available_parallelism()
            .map(NonZeroUsize::get)
            .unwrap_or(1);
        let workers = dot_check_worker_count(available, param.nwqrow, param.block_enc);

        if workers <= 1 {
            let mut a_ext = vec![f.zero(); param.block_enc];
            for i in 0..param.nwqrow {
                dot_check_accumulate_row(
                    &param,
                    i,
                    idx,
                    a,
                    &proof.req,
                    interp_block,
                    &mut a_ext,
                    &mut yc,
                    f,
                );
            }
        } else {
            let partial =
                dot_check_row_sum_parallel(&param, workers, idx, a, &proof.req, interp_block, f);
            blas::add(&mut yc, &partial, f);
        }

        yc
    }

    fn quadratic_check<
        const W: usize,
        F: RuntimeField<W> + core_algebra::SerializableField,
        I: Interpolator<W, F>,
    >(
        &self,
        idx: &[usize],
        u_quad: &[F::E],
        proof: &LigeroProof<W, F>,
        interp_dblock: &I,
        f: &F,
    ) -> bool {
        // The IQUAD blinding row with coefficient 1
        let mut yc = proof.req
            [self.param.iquad * self.param.nreq..(self.param.iquad + 1) * self.param.nreq]
            .to_vec();

        {
            let (iqx, iqy, iqz) = (
                self.param.iq,
                self.param.iq + self.param.nqtriples,
                self.param.iq + 2 * self.param.nqtriples,
            );

            let mut tmp = vec![f.zero(); self.param.nreq];
            // All quadratic triples with coefficient u_quad[]
            for (i, u_quad_elt) in u_quad.iter().enumerate().take(self.param.nqtriples) {
                // yc += u_quad[i] * (z[i] - x[i] * y[i])

                // tmp = z[i]
                blas::copy(
                    &mut tmp,
                    &proof.req[(iqz + i) * self.param.nreq..(iqz + i + 1) * self.param.nreq],
                );

                // tmp -= x[i] \otimes y[i]
                blas::vymax(
                    &mut tmp,
                    &proof.req[(iqx + i) * self.param.nreq..(iqx + i + 1) * self.param.nreq],
                    &proof.req[(iqy + i) * self.param.nreq..(iqy + i + 1) * self.param.nreq],
                    f,
                );

                // yc += u_quad[i] * tmp
                blas::axpy(&mut yc, u_quad_elt, &tmp, f);
            }
        }

        // Reconstruct y_quad from the two parts in the proof
        let mut yquad = proof.y_quad_0.clone();
        yquad.resize(self.param.block, f.zero());
        yquad.extend_from_slice(&proof.y_quad_2);

        // Interpolate y_quad at the opened columns
        let yp = self.interpolate_req_columns(self.param.dblock, idx, &yquad, interp_dblock, f);

        blas::equal(&yp, &yc)
    }
}

/// Minimum tableau row-elements (`row_count * block_enc`) per `dot_check_prepared` worker;
/// below this, thread spawn/join overhead isn't worth it.
const DOT_CHECK_MIN_ELEMENTS_PER_WORKER: usize = 4096;

/// Number of worker threads for `dot_check_prepared`'s row loop: bounded by available
/// parallelism, row count and total work (i.e., small proofs stay serial).
fn dot_check_worker_count(
    available_parallelism: usize,
    row_count: usize,
    block_enc: usize,
) -> usize {
    let total_elements = row_count.saturating_mul(block_enc);
    available_parallelism
        .min(row_count)
        .min(total_elements / DOT_CHECK_MIN_ELEMENTS_PER_WORKER)
        .max(1)
}

/// Splits `row_count` rows into `workers` contiguous, ascending, non-overlapping ranges that
/// together cover `0..row_count`. The first `row_count % workers` ranges get one extra row, so
/// sizes differ by at most one. Requires `workers >= 1`.
fn dot_check_row_ranges(row_count: usize, workers: usize) -> Vec<Range<usize>> {
    debug_assert!(workers >= 1, "dot_check_row_ranges requires workers >= 1");
    let base = row_count / workers;
    let remainder = row_count % workers;
    let mut ranges = Vec::with_capacity(workers);
    let mut start = 0;
    for w in 0..workers {
        let len = base + usize::from(w < remainder);
        let end = start + len;
        ranges.push(start..end);
        start = end;
    }
    ranges
}

/// Applies tableau row `i`'s contribution (`A[i] (x) W[i]`, gathered at the opened columns) to
/// `acc`. Shared by `dot_check_row_sum`'s serial loop and the parallel workers in
/// `dot_check_row_sum_parallel` below so both compute identical arithmetic.
#[allow(clippy::too_many_arguments)]
fn dot_check_accumulate_row<const W: usize, F: RuntimeField<W>, I: Interpolator<W, F>>(
    param: &LigeroParam,
    i: usize,
    idx: &[usize],
    a: &[F::E],
    req: &[F::E],
    interp_block: &I,
    a_ext: &mut [F::E],
    acc: &mut [F::E],
    f: &F,
) {
    layout_aext_into(param, i, a, a_ext, f);
    interp_block.interpolate(a_ext);
    let row = &req[(i + param.iw) * param.nreq..(i + param.iw + 1) * param.nreq];
    for position in 0..idx.len() {
        f.fma(&mut acc[position], &a_ext[param.dblock + idx[position]], &row[position]);
    }
}

/// Computes `sum_{i in 0..param.nwqrow} A[i] (x) W[i]` (the same quantity `dot_check`'s serial
/// loop accumulates), splitting the rows into `workers` ranges (see `dot_check_row_ranges`)
/// and running each on a [`std::thread::scope`] worker. The partials sums are added back in
/// ascending row-range order, so the result never depends on thread scheduling.
#[allow(clippy::too_many_arguments)]
fn dot_check_row_sum_parallel<
    const W: usize,
    F: RuntimeField<W> + Sync,
    I: Interpolator<W, F> + Sync,
>(
    param: &LigeroParam,
    workers: usize,
    idx: &[usize],
    a: &[F::E],
    req: &[F::E],
    interp_block: &I,
    f: &F,
) -> Vec<F::E>
where
    F::E: Send + Sync,
{
    let ranges = dot_check_row_ranges(param.nwqrow, workers);
    let partials: Vec<Vec<F::E>> = thread::scope(|scope| {
        // The calling thread takes the first range itself instead of spawning a worker for it.
        let handles: Vec<_> = ranges
            .iter()
            .skip(1)
            .map(|range| {
                scope.spawn(move || {
                    let mut acc = vec![f.zero(); idx.len()];
                    let mut a_ext = vec![f.zero(); param.block_enc];
                    for i in range.clone() {
                        dot_check_accumulate_row(
                            param,
                            i,
                            idx,
                            a,
                            req,
                            interp_block,
                            &mut a_ext,
                            &mut acc,
                            f,
                        );
                    }
                    acc
                })
            })
            .collect();

        let caller_range = &ranges[0];
        let mut caller_acc = vec![f.zero(); idx.len()];
        let mut caller_a_ext = vec![f.zero(); param.block_enc];
        for i in caller_range.clone() {
            dot_check_accumulate_row(
                param,
                i,
                idx,
                a,
                req,
                interp_block,
                &mut caller_a_ext,
                &mut caller_acc,
                f,
            );
        }

        // `handles` preserves creation order regardless of completion order, so this stays in
        // ascending row-range order.
        std::iter::once(caller_acc)
            .chain(
                handles
                    .into_iter()
                    .map(|handle| handle.join().expect("dot-check worker thread panicked")),
            )
            .collect()
    });

    let mut total = vec![f.zero(); idx.len()];
    for partial in &partials {
        blas::add(&mut total, partial, f);
    }
    total
}

#[cfg(test)]
mod tests {
    use super::{dot_check_row_ranges, dot_check_worker_count};

    #[test]
    fn worker_count_is_one_with_a_single_available_core() {
        assert_eq!(dot_check_worker_count(1, 1000, 100_000), 1);
    }

    #[test]
    fn worker_count_is_one_with_zero_or_one_row() {
        assert_eq!(dot_check_worker_count(8, 0, 100_000), 1);
        assert_eq!(dot_check_worker_count(8, 1, 100_000), 1);
    }

    #[test]
    fn worker_count_never_exceeds_row_count() {
        assert_eq!(dot_check_worker_count(8, 3, 1_000_000), 3);
    }

    #[test]
    fn worker_count_respects_minimum_work_threshold() {
        // Just under one work unit (4096 elements): stays serial.
        assert_eq!(dot_check_worker_count(8, 1, 4095), 1);
        // Exactly enough total work for 2 units, but only 1 row to split: capped by row_count.
        assert_eq!(dot_check_worker_count(8, 1, 8192), 1);
        // 2 rows, 4096 elements each: 2 work units, 2 rows, plenty of cores.
        assert_eq!(dot_check_worker_count(8, 2, 4096), 2);
    }

    #[test]
    fn worker_count_uses_saturating_arithmetic() {
        // row_count * block_enc would overflow usize::MAX; must not panic.
        assert_eq!(dot_check_worker_count(8, usize::MAX, usize::MAX), 8);
    }

    #[test]
    fn row_ranges_cover_all_rows_without_overlap_or_gaps() {
        for row_count in [0, 1, 2, 5, 7, 10, 100] {
            for workers in 1..=8 {
                let ranges = dot_check_row_ranges(row_count, workers);
                assert_eq!(ranges.len(), workers);
                let mut next = 0;
                for range in &ranges {
                    assert_eq!(range.start, next, "gap or overlap before {range:?}");
                    next = range.end;
                }
                assert_eq!(next, row_count, "ranges must cover 0..row_count exactly");
            }
        }
    }

    #[test]
    fn row_ranges_sizes_differ_by_at_most_one() {
        let uneven_lens: Vec<usize> = dot_check_row_ranges(10, 3)
            .iter()
            .map(|r| r.len())
            .collect();
        assert_eq!(uneven_lens, vec![4, 3, 3]);

        let even_lens: Vec<usize> = dot_check_row_ranges(5, 5).iter().map(|r| r.len()).collect();
        assert_eq!(even_lens, vec![1, 1, 1, 1, 1]);
    }

    #[test]
    fn row_ranges_more_workers_than_rows_yields_trailing_empty_ranges() {
        let ranges = dot_check_row_ranges(2, 5);
        let lens: Vec<usize> = ranges.iter().map(|r| r.len()).collect();
        assert_eq!(lens, vec![1, 1, 0, 0, 0]);
    }
}
