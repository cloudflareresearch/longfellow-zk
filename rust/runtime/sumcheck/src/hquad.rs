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

use std::{num::NonZeroUsize, thread};

use runtime_algebra::RuntimeField;

use crate::dense::{affine_interpolation, affine_interpolation_nz_z, affine_interpolation_z_nz};

const PARALLEL_TABLE_MIN_ENTRIES_PER_WORKER: usize = 4096;

/// two "hand" variables
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HCorner {
    pub h: [u32; 2],
}

/// Representation of the quad after `bind_g`, in which case g = 0
/// and we don't need to store it.
///
/// Ideally we would write
///   struct hcorner {
///     `quad_corner_t` h[2];
///     Elt v;
///   };
/// However, Elt may be 128-bit aligned, causing holes in the struct.
/// Thus we store an array of H and an array of V.
pub struct HQuad<const W: usize, F: RuntimeField<W>> {
    pub hc: Vec<HCorner>,
    pub vc: Vec<F::E>,
}

impl<const W: usize, F: RuntimeField<W> + core_algebra::SerializableField> HQuad<W, F> {
    #[allow(clippy::too_many_arguments)]
    pub fn bind_g(
        layer: &core_proto::circuit::Layer<F>,
        constants: &[F::E],
        logv: usize,
        nv: usize,
        g0: &[F::E],
        g1: &[F::E],
        alpha: &F::E,
        beta: &F::E,
        f: &F,
    ) -> Self {
        let cap = layer.nterms_after_bind_g();
        let mut hc: Vec<HCorner> = Vec::with_capacity(cap);
        let mut vc: Vec<F::E> = Vec::with_capacity(cap);
        assert!(crate::sane_logw(logv), "logv must be sane");
        let dot = crate::eq::eq2(logv, nv, g0, g1, alpha, f);
        let mut prev_h0 = !0u32;
        let mut prev_h1 = !0u32;
        layer.for_each_term(
            constants,
            #[inline(always)]
            |term| {
                let dot_val = dot
                    .get(term.g as usize)
                    .expect("term.g out of bounds for dot");
                let vcc = if f.is_zero(&term.k) {
                    f.mulf(beta, dot_val)
                } else {
                    f.mulf(&term.k, dot_val)
                };
                if term.h0 == prev_h0 && term.h1 == prev_h1 {
                    if let Some(last) = vc.last_mut() {
                        f.add(last, &vcc);
                    }
                } else {
                    hc.push(HCorner {
                        h: [term.h0, term.h1],
                    });
                    vc.push(vcc);
                    prev_h0 = term.h0;
                    prev_h1 = term.h1;
                }
            },
        );
        Self { hc, vc }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn bind_g_parallel(
        layer: &core_proto::circuit::Layer<F>,
        constants: &[F::E],
        logv: usize,
        nv: usize,
        g0: &[F::E],
        g1: &[F::E],
        alpha: &F::E,
        beta: &F::E,
        f: &F,
    ) -> Self
    where
        F: Sync,
        F::E: Send + Sync,
    {
        let available = thread::available_parallelism()
            .map(NonZeroUsize::get)
            .unwrap_or(1);
        Self::bind_g_parallel_with_workers(
            layer, constants, logv, nv, g0, g1, alpha, beta, available, f,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn bind_g_parallel_with_workers(
        layer: &core_proto::circuit::Layer<F>,
        constants: &[F::E],
        logv: usize,
        nv: usize,
        g0: &[F::E],
        g1: &[F::E],
        alpha: &F::E,
        beta: &F::E,
        available: usize,
        f: &F,
    ) -> Self
    where
        F: Sync,
        F::E: Send + Sync,
    {
        let checkpoints = layer.checkpoints();
        let workers = available
            .min(8)
            .min(checkpoints.len())
            .min(layer.num_terms() / core_proto::circuit::CHECKPOINT_INTERVAL)
            .max(1);
        if workers == 1 {
            return Self::bind_g(layer, constants, logv, nv, g0, g1, alpha, beta, f);
        }

        assert!(crate::sane_logw(logv), "logv must be sane");
        let dot = crate::eq::eq2_parallel(logv, nv, g0, g1, alpha, f);
        // Divide the terms into ranges for individual threads. Each gets its own partial HQuad.
        let ranges = split_ranges(checkpoints.len(), workers);
        let partials = thread::scope(|scope| {
            // Keep the first range for this main thread; spawn workers only for the remaining ranges.
            let handles = ranges
                .iter()
                .skip(1)
                .map(|range| {
                    let dot_values = &dot;
                    scope.spawn(move || {
                        let checkpoint = &checkpoints[range.start];
                        let end_term = checkpoints
                            .get(range.end)
                            .map_or_else(|| layer.num_terms(), |next| next.term_index);
                        let mut partial = Self {
                            hc: Vec::new(),
                            vc: Vec::new(),
                        };
                        layer.for_each_term_range(
                            constants,
                            checkpoint,
                            end_term - checkpoint.term_index,
                            |term| accumulate_term(&mut partial, term, dot_values, beta, f),
                        );
                        partial
                    })
                })
                .collect::<Vec<_>>();

            // The main thread calculates the first range while the worker threads calculate the rest.
            let caller_range = &ranges[0];
            let checkpoint = &checkpoints[caller_range.start];
            let end_term = checkpoints
                .get(caller_range.end)
                .map_or_else(|| layer.num_terms(), |next| next.term_index);
            let mut caller_partial = Self {
                hc: Vec::new(),
                vc: Vec::new(),
            };
            layer.for_each_term_range(
                constants,
                checkpoint,
                end_term - checkpoint.term_index,
                |term| accumulate_term(&mut caller_partial, term, &dot, beta, f),
            );

            // Keep partial results in term-range order before aggregating them below.
            std::iter::once(caller_partial)
                .chain(
                    handles
                        .into_iter()
                        .map(|handle| handle.join().expect("HQuad worker thread panicked")),
                )
                .collect::<Vec<_>>()
        });

        let mut result = Self {
            hc: Vec::with_capacity(layer.nterms_after_bind_g()),
            vc: Vec::with_capacity(layer.nterms_after_bind_g()),
        };
        for partial in partials {
            for (corner, value) in partial.hc.into_iter().zip(partial.vc) {
                if result.hc.last() == Some(&corner) {
                    f.add(result.vc.last_mut().unwrap(), &value);
                } else {
                    result.hc.push(corner);
                    result.vc.push(value);
                }
            }
        }
        result
    }

    pub fn bind_h(&mut self, r: &F::E, hand: usize, f: &F) {
        let n = self.hc.len();
        assert_eq!(self.vc.len(), n, "hc and vc must have equal length");
        let ohand = 1 - hand;
        let mut rd = 0;
        let mut wr = 0;
        let hc_slice = &mut self.hc[..n];
        let vc_slice = &mut self.vc[..n];

        while rd < n {
            let hc_rd = &hc_slice[rd];
            let mut hcc = HCorner { h: [0, 0] };
            hcc.h[hand] = hc_rd.h[hand] >> 1;
            hcc.h[ohand] = hc_rd.h[ohand];

            let vcc;
            let rd1 = rd + 1;
            if rd1 < n
                && hc_rd.h[ohand] == hc_slice[rd1].h[ohand]
                && (hc_rd.h[hand] >> 1) == (hc_slice[rd1].h[hand] >> 1)
                && hc_slice[rd1].h[hand] == hc_rd.h[hand] + 1
            {
                // we have two corners.
                vcc = affine_interpolation(r, &vc_slice[rd], &vc_slice[rd1], f);
                rd += 2;
            } else {
                // we have one corner and the other one is zero.
                if (hc_rd.h[hand] & 1) == 0 {
                    vcc = affine_interpolation_nz_z(r, &vc_slice[rd], f);
                } else {
                    vcc = affine_interpolation_z_nz(r, &vc_slice[rd], f);
                }
                rd = rd1;
            }

            hc_slice[wr] = hcc;
            vc_slice[wr] = vcc;
            wr += 1;
        }

        self.hc.truncate(wr);
        self.vc.truncate(wr);
    }

    #[must_use]
    pub fn scalar(&self) -> F::E {
        assert_eq!(self.hc.len(), 1, "HQuad size must be 1");
        assert_eq!(self.hc[0].h[0], 0, "HQuad index h0 must be 0");
        assert_eq!(self.hc[0].h[1], 0, "HQuad index h1 must be 0");
        assert_eq!(self.vc.len(), 1, "HQuad vc length must be 1");
        self.vc[0].clone()
    }
}

/// Evaluates a layer's wiring polynomial after all G and H variables have been bound.
///
/// Unlike [`HQuad::bind_g`], this verifier-only path does not materialize the intermediate
/// sparse HQuad or fold it once per H challenge. All challenges are available when symbolic
/// verification calls this function, so each term can be evaluated directly.
#[allow(clippy::too_many_arguments)]
pub fn bind_gh_all<const W: usize, F: RuntimeField<W> + core_algebra::SerializableField>(
    layer: &core_proto::circuit::Layer<F>,
    constants: &[F::E],
    logv: usize,
    nv: usize,
    g0: &[F::E],
    g1: &[F::E],
    alpha: &F::E,
    logw: usize,
    nw: usize,
    h0: &[F::E],
    h1: &[F::E],
    beta: &F::E,
    f: &F,
) -> F::E {
    let zero = f.zero();
    let eqg = crate::eq::eq2(logv, nv, g0, g1, alpha, f);
    let eqh0 = crate::eq::eq2(logw, nw, h0, h0, &zero, f);
    let eqh1 = crate::eq::eq2(logw, nw, h1, h1, &zero, f);
    evaluate_all_terms(layer, constants, &eqg, &eqh0, &eqh1, beta, f)
}

/// Parallel counterpart to [`bind_gh_all`]. Term ranges start at precomputed checkpoints, so
/// their delta-encoded indices can be decoded independently.
#[allow(clippy::too_many_arguments)]
pub fn bind_gh_all_parallel<
    const W: usize,
    F: RuntimeField<W> + core_algebra::SerializableField + Sync,
>(
    layer: &core_proto::circuit::Layer<F>,
    constants: &[F::E],
    logv: usize,
    nv: usize,
    g0: &[F::E],
    g1: &[F::E],
    alpha: &F::E,
    logw: usize,
    nw: usize,
    h0: &[F::E],
    h1: &[F::E],
    beta: &F::E,
    f: &F,
) -> F::E
where
    F::E: Send + Sync,
{
    let available = thread::available_parallelism()
        .map(NonZeroUsize::get)
        .unwrap_or(1);
    bind_gh_all_parallel_with_available(
        layer, constants, logv, nv, g0, g1, alpha, logw, nw, h0, h1, beta, available, f,
    )
}

#[allow(clippy::too_many_arguments)]
fn bind_gh_all_parallel_with_available<
    const W: usize,
    F: RuntimeField<W> + core_algebra::SerializableField + Sync,
>(
    layer: &core_proto::circuit::Layer<F>,
    constants: &[F::E],
    logv: usize,
    nv: usize,
    g0: &[F::E],
    g1: &[F::E],
    alpha: &F::E,
    logw: usize,
    nw: usize,
    h0: &[F::E],
    h1: &[F::E],
    beta: &F::E,
    available: usize,
    f: &F,
) -> F::E
where
    F::E: Send + Sync,
{
    let checkpoints = layer.checkpoints();
    let workers = available
        .min(8)
        .min(checkpoints.len())
        .min(layer.num_terms() / core_proto::circuit::CHECKPOINT_INTERVAL)
        .max(1);
    if workers == 1 {
        return bind_gh_all(
            layer, constants, logv, nv, g0, g1, alpha, logw, nw, h0, h1, beta, f,
        );
    }

    let (eqg, eqh0, eqh1) =
        build_bound_eq_tables(logv, nv, g0, g1, alpha, logw, nw, h0, h1, available, f);
    // Divide the terms into ranges for individual threads. Each gets its own partial sum.
    let ranges = split_ranges(checkpoints.len(), workers);
    let partials = thread::scope(|scope| {
        let eqg = &eqg;
        let eqh0 = &eqh0;
        let eqh1 = &eqh1;
        // Keep the first range for this thread; spawn workers only for the remaining ranges.
        let handles = ranges
            .iter()
            .skip(1)
            .map(|range| {
                scope.spawn(move || {
                    let checkpoint = &checkpoints[range.start];
                    let end_term = checkpoints
                        .get(range.end)
                        .map_or_else(|| layer.num_terms(), |next| next.term_index);
                    evaluate_term_range(
                        layer,
                        constants,
                        checkpoint,
                        end_term - checkpoint.term_index,
                        eqg,
                        eqh0,
                        eqh1,
                        beta,
                        f,
                    )
                })
            })
            .collect::<Vec<_>>();

        // The main thread calculates the first range while the worker threads calculate the rest.
        let caller_range = &ranges[0];
        let checkpoint = &checkpoints[caller_range.start];
        let end_term = checkpoints
            .get(caller_range.end)
            .map_or_else(|| layer.num_terms(), |next| next.term_index);
        let caller_partial = evaluate_term_range(
            layer,
            constants,
            checkpoint,
            end_term - checkpoint.term_index,
            eqg,
            eqh0,
            eqh1,
            beta,
            f,
        );

        // Keep partial results in term-range order before summing them below.
        std::iter::once(caller_partial)
            .chain(
                handles
                    .into_iter()
                    .map(|handle| handle.join().expect("combined GKR worker thread panicked")),
            )
            .collect::<Vec<_>>()
    });

    let mut total = f.zero();
    for partial in partials {
        f.add(&mut total, &partial);
    }
    total
}

#[allow(clippy::too_many_arguments)]
fn build_bound_eq_tables<
    const W: usize,
    F: RuntimeField<W> + core_algebra::SerializableField + Sync,
>(
    logv: usize,
    nv: usize,
    g0: &[F::E],
    g1: &[F::E],
    alpha: &F::E,
    logw: usize,
    nw: usize,
    h0: &[F::E],
    h1: &[F::E],
    available: usize,
    f: &F,
) -> (Vec<F::E>, Vec<F::E>, Vec<F::E>)
where
    F::E: Send + Sync,
{
    let table_entries = nv.saturating_add(nw.saturating_mul(2));
    if available >= 3 && table_entries / 3 >= PARALLEL_TABLE_MIN_ENTRIES_PER_WORKER {
        // The G table's recursive split occupies two workers; build both H tables on a third.
        return thread::scope(|scope| {
            let h_tables = scope.spawn(|| {
                (
                    crate::eq::eq(logw, nw, h0, f),
                    crate::eq::eq(logw, nw, h1, f),
                )
            });
            let eqg = crate::eq::eq2_parallel(logv, nv, g0, g1, alpha, f);
            let (eqh0, eqh1) = h_tables
                .join()
                .expect("combined GKR EQ-table worker thread panicked");
            (eqg, eqh0, eqh1)
        });
    }

    (
        crate::eq::eq2_parallel(logv, nv, g0, g1, alpha, f),
        crate::eq::eq(logw, nw, h0, f),
        crate::eq::eq(logw, nw, h1, f),
    )
}

fn evaluate_all_terms<const W: usize, F: RuntimeField<W> + core_algebra::SerializableField>(
    layer: &core_proto::circuit::Layer<F>,
    constants: &[F::E],
    eqg: &[F::E],
    eqh0: &[F::E],
    eqh1: &[F::E],
    beta: &F::E,
    f: &F,
) -> F::E {
    let mut total = f.zero_accum();
    layer.for_each_term(constants, |term| {
        accumulate_bound_term(&mut total, term, eqg, eqh0, eqh1, beta, f)
    });
    f.accum_reduce(&total)
}

#[allow(clippy::too_many_arguments)]
fn evaluate_term_range<const W: usize, F: RuntimeField<W> + core_algebra::SerializableField>(
    layer: &core_proto::circuit::Layer<F>,
    constants: &[F::E],
    checkpoint: &core_proto::circuit::TermCheckpoint,
    count: usize,
    eqg: &[F::E],
    eqh0: &[F::E],
    eqh1: &[F::E],
    beta: &F::E,
    f: &F,
) -> F::E {
    let mut total = f.zero_accum();
    layer.for_each_term_range(constants, checkpoint, count, |term| {
        accumulate_bound_term(&mut total, term, eqg, eqh0, eqh1, beta, f)
    });
    f.accum_reduce(&total)
}

fn accumulate_bound_term<const W: usize, F: RuntimeField<W> + core_algebra::SerializableField>(
    total: &mut F::Accum,
    term: core_proto::circuit::Term<F>,
    eqg: &[F::E],
    eqh0: &[F::E],
    eqh1: &[F::E],
    beta: &F::E,
    f: &F,
) {
    let mut value = if f.is_zero(&term.k) {
        f.mulf(beta, &eqg[term.g as usize])
    } else {
        f.mulf(&term.k, &eqg[term.g as usize])
    };
    f.mul(&mut value, &eqh0[term.h0 as usize]);
    f.mac(total, &value, &eqh1[term.h1 as usize]);
}

fn split_ranges(len: usize, workers: usize) -> Vec<std::ops::Range<usize>> {
    let base = len / workers;
    let remainder = len % workers;
    let mut start = 0;
    (0..workers)
        .map(|worker| {
            let end = start + base + usize::from(worker < remainder);
            let range = start..end;
            start = end;
            range
        })
        .collect()
}

fn accumulate_term<const W: usize, F: RuntimeField<W> + core_algebra::SerializableField>(
    quad: &mut HQuad<W, F>,
    term: core_proto::circuit::Term<F>,
    dot: &[F::E],
    beta: &F::E,
    f: &F,
) {
    let dot_val = dot
        .get(term.g as usize)
        .expect("term.g out of bounds for dot");
    let value = if f.is_zero(&term.k) {
        f.mulf(beta, dot_val)
    } else {
        f.mulf(&term.k, dot_val)
    };
    let corner = HCorner {
        h: [term.h0, term.h1],
    };
    if quad.hc.last() == Some(&corner) {
        f.add(quad.vc.last_mut().unwrap(), &value);
    } else {
        quad.hc.push(corner);
        quad.vc.push(value);
    }
}

#[cfg(test)]
mod tests {
    use core_algebra::{AlgebraicField, SupportsU64Conversions};
    use core_proto::circuit::{Layer, TermDelta, CHECKPOINT_INTERVAL};
    use runtime_algebra::p256::P256Field;

    use super::{bind_gh_all, bind_gh_all_parallel_with_available, HQuad};

    #[test]
    fn parallel_bind_g_merges_checkpoint_boundary_corners() {
        let f = P256Field::new();
        let layer = Layer::new(
            1,
            0,
            vec![TermDelta {
                g: 0,
                h: [0, 0],
                k_index: 0,
            }],
            vec![vec![0]],
            vec![0; 2 * CHECKPOINT_INTERVAL + 1],
        );
        let constants = vec![f.one()];
        let serial =
            HQuad::<4, _>::bind_g(&layer, &constants, 0, 1, &[], &[], &f.one(), &f.one(), &f);
        let parallel = HQuad::<4, _>::bind_g_parallel_with_workers(
            &layer,
            &constants,
            0,
            1,
            &[],
            &[],
            &f.one(),
            &f.one(),
            4,
            &f,
        );

        assert_eq!(parallel.hc, serial.hc);
        assert_eq!(parallel.vc, serial.vc);
        assert_eq!(parallel.hc.len(), 1);
    }

    #[test]
    fn combined_binding_matches_hquad_for_irregular_dimensions() {
        let f = P256Field::new();
        let layer = Layer::new(
            7,
            3,
            vec![
                TermDelta {
                    g: 0,
                    h: [0, 0],
                    k_index: 0,
                },
                TermDelta {
                    g: 1,
                    h: [1, 2],
                    k_index: 1,
                },
                TermDelta {
                    g: 1,
                    h: [2, 1],
                    k_index: 0,
                },
                TermDelta {
                    g: 1,
                    h: [1, 2],
                    k_index: 1,
                },
                TermDelta {
                    g: 1,
                    h: [2, 1],
                    k_index: 0,
                },
            ],
            vec![vec![0, 1, 2, 3, 4]],
            vec![0],
        );
        let constants = vec![f.zero(), f.u64_to_element(19)];
        let g0 = vec![
            f.u64_to_element(3),
            f.u64_to_element(5),
            f.u64_to_element(7),
        ];
        let g1 = vec![
            f.u64_to_element(11),
            f.u64_to_element(13),
            f.u64_to_element(17),
        ];
        let h0 = vec![
            f.u64_to_element(23),
            f.u64_to_element(29),
            f.u64_to_element(31),
        ];
        let h1 = vec![
            f.u64_to_element(37),
            f.u64_to_element(41),
            f.u64_to_element(43),
        ];
        let alpha = f.u64_to_element(47);
        let beta = f.u64_to_element(53);

        let mut legacy =
            HQuad::<4, _>::bind_g(&layer, &constants, 3, 5, &g0, &g1, &alpha, &beta, &f);
        for round in 0..3 {
            legacy.bind_h(&h0[round], 0, &f);
            legacy.bind_h(&h1[round], 1, &f);
        }

        let combined = bind_gh_all(
            &layer, &constants, 3, 5, &g0, &g1, &alpha, 3, 7, &h0, &h1, &beta, &f,
        );
        assert_eq!(combined, legacy.scalar());
    }

    #[test]
    fn parallel_combined_binding_matches_hquad_across_checkpoints() {
        let f = P256Field::new();
        let layer = Layer::new(
            10,
            4,
            vec![
                TermDelta {
                    g: 0,
                    h: [9, 3],
                    k_index: 0,
                },
                TermDelta {
                    g: 0,
                    h: [0, 0],
                    k_index: 0,
                },
            ],
            vec![vec![0], vec![1]],
            [vec![0], vec![1; 2 * CHECKPOINT_INTERVAL]].concat(),
        );
        let constants = vec![f.zero()];
        let h0: Vec<_> = (1..=4).map(|x| f.u64_to_element(x)).collect();
        let h1: Vec<_> = (101..105).map(|x| f.u64_to_element(x)).collect();
        let beta = f.u64_to_element(59);

        let mut legacy =
            HQuad::<4, _>::bind_g(&layer, &constants, 0, 1, &[], &[], &f.zero(), &beta, &f);
        for round in 0..4 {
            legacy.bind_h(&h0[round], 0, &f);
            legacy.bind_h(&h1[round], 1, &f);
        }

        let combined = bind_gh_all_parallel_with_available(
            &layer,
            &constants,
            0,
            1,
            &[],
            &[],
            &f.zero(),
            4,
            10,
            &h0,
            &h1,
            &beta,
            4,
            &f,
        );
        assert_eq!(combined, legacy.scalar());
    }
}
