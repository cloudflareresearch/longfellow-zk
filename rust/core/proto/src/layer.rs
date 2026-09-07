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

use std::{fmt, sync::OnceLock};

use core_algebra::SerializableField;

pub struct Term<F: SerializableField> {
    pub k: F::E,
    pub g: u32,
    pub h0: u32,
    pub h1: u32,
}

impl<F: SerializableField> Clone for Term<F> {
    fn clone(&self) -> Self {
        Term {
            k: self.k.clone(),
            g: self.g,
            h0: self.h0,
            h1: self.h1,
        }
    }
}

impl<F: SerializableField> PartialEq for Term<F>
where F::E: PartialEq
{
    fn eq(&self, other: &Self) -> bool {
        self.g == other.g && self.h0 == other.h0 && self.h1 == other.h1 && self.k == other.k
    }
}

impl<F: SerializableField> Eq for Term<F> where F::E: Eq {}

impl<F: SerializableField> fmt::Debug for Term<F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Term")
            .field("k", &self.k)
            .field("g", &self.g)
            .field("h0", &self.h0)
            .field("h1", &self.h1)
            .finish()
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Default, Debug)]
pub struct TermDelta {
    pub g: u32,
    pub h: [u32; 2],
    pub k_index: u32,
}

/// Number of flattened terms between consecutive [`TermCheckpoint`]s.
pub const CHECKPOINT_INTERVAL: usize = 4096;

/// A checkpoint position in a layer's decoded term stream. Runtime-only: computed on demand,
/// never serialized, and excluded from circuit IDs and `Layer`/`Circuit` debug output.
///
/// `token_index`/`segment_offset` locate the next delta to decode; `g`/`h0`/`h1` is the
/// wrapping accumulator state just before that position.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct TermCheckpoint {
    pub token_index: usize,
    pub segment_offset: usize,
    pub g: u32,
    pub h0: u32,
    pub h1: u32,
    pub term_index: usize,
}

impl TermCheckpoint {
    /// The checkpoint at the very start of the term stream.
    pub const START: Self = Self {
        token_index: 0,
        segment_offset: 0,
        g: 0,
        h0: 0,
        h1: 0,
        term_index: 0,
    };
}

pub struct Layer<F: SerializableField> {
    pub(crate) nw: usize,
    pub(crate) logw: usize,
    pub(crate) deltas: Vec<TermDelta>,
    pub(crate) delta_segments: Vec<Vec<u32>>,
    pub(crate) delta_tokens: Vec<u32>,
    pub(crate) _marker: std::marker::PhantomData<F>,
    /// Lazily computed and cached; see [`Self::checkpoints`].
    checkpoints: OnceLock<Vec<TermCheckpoint>>,
}

impl<F: SerializableField> Layer<F> {
    pub fn new(
        nw: usize,
        logw: usize,
        deltas: Vec<TermDelta>,
        delta_segments: Vec<Vec<u32>>,
        delta_tokens: Vec<u32>,
    ) -> Self {
        Self {
            nw,
            logw,
            deltas,
            delta_segments,
            delta_tokens,
            _marker: std::marker::PhantomData,
            checkpoints: OnceLock::new(),
        }
    }

    #[inline(always)]
    #[must_use]
    pub fn deltas(&self) -> &[TermDelta] {
        &self.deltas
    }

    #[inline(always)]
    pub fn deltas_mut(&mut self) -> &mut [TermDelta] {
        &mut self.deltas
    }

    #[inline(always)]
    #[must_use]
    pub fn delta_segments(&self) -> &[Vec<u32>] {
        &self.delta_segments
    }

    #[inline(always)]
    #[must_use]
    pub fn delta_tokens(&self) -> &[u32] {
        &self.delta_tokens
    }

    pub(crate) fn new_uncompressed(
        nw: usize,
        logw: usize,
        deltas: Vec<TermDelta>,
        delta_sequence: Vec<u32>,
    ) -> Self {
        Self::new(nw, logw, deltas, vec![delta_sequence], vec![0])
    }

    /// Constructs a compressed layer from a dictionary of relative `TermDelta` runs and tokens.
    /// Deduplicates `TermDeltas` in-memory on-the-fly exactly (with zero collision risk).
    #[must_use]
    pub fn new_compressed(
        nw: usize,
        logw: usize,
        runs: Vec<Vec<TermDelta>>,
        tokens: Vec<u32>,
    ) -> Self {
        let mut db = crate::cache::ExactDeltaTableBuilder::new();
        let mut delta_segments = Vec::with_capacity(runs.len());
        for run in runs {
            let mut seg = Vec::with_capacity(run.len());
            for d in run {
                let idx = db.dedup(d.g, d.h[0], d.h[1], d.k_index);
                seg.push(idx);
            }
            delta_segments.push(seg);
        }

        Self::new(nw, logw, db.deltas, delta_segments, tokens)
    }

    #[inline(always)]
    pub fn for_each_delta<MutCb: FnMut(&TermDelta)>(&self, mut cb: MutCb) {
        for &tok in &self.delta_tokens {
            for &d_idx in &self.delta_segments[tok as usize] {
                cb(&self.deltas[d_idx as usize]);
            }
        }
    }

    #[inline(always)]
    #[must_use]
    pub fn nw(&self) -> usize {
        self.nw
    }

    #[inline(always)]
    #[must_use]
    pub fn logw(&self) -> usize {
        self.logw
    }

    #[inline(always)]
    #[must_use]
    pub fn num_segments(&self) -> usize {
        self.delta_segments.len()
    }

    #[inline(always)]
    pub fn for_each_delta_index<MutCb: FnMut(u32)>(&self, mut cb: MutCb) {
        for &tok in &self.delta_tokens {
            for &d_idx in &self.delta_segments[tok as usize] {
                cb(d_idx);
            }
        }
    }

    #[allow(dead_code)]
    #[inline(always)]
    pub(crate) fn try_for_each_delta_index<E, MutCb: FnMut(u32) -> Result<(), E>>(
        &self,
        mut cb: MutCb,
    ) -> Result<(), E> {
        for &tok in &self.delta_tokens {
            for &d_idx in &self.delta_segments[tok as usize] {
                cb(d_idx)?;
            }
        }
        Ok(())
    }

    #[inline(always)]
    pub fn for_each_term<MutCb: FnMut(Term<F>)>(&self, constants: &[F::E], mut cb: MutCb) {
        let mut prev_g = 0u32;
        let mut prev_h0 = 0u32;
        let mut prev_h1 = 0u32;

        for &tok in &self.delta_tokens {
            for &d_idx in &self.delta_segments[tok as usize] {
                let d = &self.deltas[d_idx as usize];
                let g = prev_g.wrapping_add(d.g);
                let h0 = prev_h0.wrapping_add(d.h[0]);
                let h1 = prev_h1.wrapping_add(d.h[1]);

                prev_g = g;
                prev_h0 = h0;
                prev_h1 = h1;

                cb(Term {
                    k: constants[d.k_index as usize].clone(),
                    g,
                    h0,
                    h1,
                });
            }
        }
    }

    #[inline(always)]
    pub fn try_for_each_term<E, MutCb: FnMut(Term<F>) -> Result<(), E>>(
        &self,
        constants: &[F::E],
        mut cb: MutCb,
    ) -> Result<(), E> {
        let mut prev_g = 0u32;
        let mut prev_h0 = 0u32;
        let mut prev_h1 = 0u32;

        for &tok in &self.delta_tokens {
            for &d_idx in &self.delta_segments[tok as usize] {
                let d = &self.deltas[d_idx as usize];
                let g = prev_g.wrapping_add(d.g);
                let h0 = prev_h0.wrapping_add(d.h[0]);
                let h1 = prev_h1.wrapping_add(d.h[1]);

                prev_g = g;
                prev_h0 = h0;
                prev_h1 = h1;

                cb(Term {
                    k: constants[d.k_index as usize].clone(),
                    g,
                    h0,
                    h1,
                })?;
            }
        }
        Ok(())
    }

    /// One [`TermCheckpoint`] every [`CHECKPOINT_INTERVAL`] terms, computed on first use and
    /// cached for this `Layer`'s lifetime. Empty iff the layer has zero terms, otherwise
    /// `checkpoints()[0]` is [`TermCheckpoint::START`].
    #[inline]
    #[must_use]
    pub fn checkpoints(&self) -> &[TermCheckpoint] {
        self.checkpoints.get_or_init(|| self.compute_checkpoints())
    }

    /// Single decoding pass recording a [`TermCheckpoint`] every [`CHECKPOINT_INTERVAL`] terms,
    /// mirroring [`Self::for_each_term`]'s traversal (same token/segment loop, same wrapping
    /// g/h0/h1 accumulation) but recording state instead of emitting terms.
    fn compute_checkpoints(&self) -> Vec<TermCheckpoint> {
        let mut checkpoints = Vec::with_capacity(self.num_terms() / CHECKPOINT_INTERVAL + 1);
        let mut g = 0u32;
        let mut h0 = 0u32;
        let mut h1 = 0u32;
        let mut term_index = 0usize;

        for (token_index, &tok) in self.delta_tokens.iter().enumerate() {
            for (segment_offset, &d_idx) in self.delta_segments[tok as usize].iter().enumerate() {
                if term_index.is_multiple_of(CHECKPOINT_INTERVAL) {
                    checkpoints.push(TermCheckpoint {
                        token_index,
                        segment_offset,
                        g,
                        h0,
                        h1,
                        term_index,
                    });
                }
                let d = &self.deltas[d_idx as usize];
                g = g.wrapping_add(d.g);
                h0 = h0.wrapping_add(d.h[0]);
                h1 = h1.wrapping_add(d.h[1]);
                term_index += 1;
            }
        }
        checkpoints
    }

    /// Iterates exactly `count` terms starting at `checkpoint`, in the same order
    /// [`Self::for_each_term`] would visit them.
    ///
    /// Precondition: `checkpoint` must be one this layer produced (from [`Self::checkpoints`] or
    /// [`TermCheckpoint::START`]). Given any other checkpoint, this degrades to a truncated or
    /// incorrect traversal rather than panicking.
    ///
    /// Reused dictionary segments decode identically at every token position that references
    /// them, and g/h0/h1 continue wrapping exactly as [`Self::for_each_term`] would, because
    /// this resumes from the same per-term accumulator state rather than replaying from term 0.
    #[inline(always)]
    pub fn for_each_term_range<MutCb: FnMut(Term<F>)>(
        &self,
        constants: &[F::E],
        checkpoint: &TermCheckpoint,
        count: usize,
        mut cb: MutCb,
    ) {
        let mut g = checkpoint.g;
        let mut h0 = checkpoint.h0;
        let mut h1 = checkpoint.h1;
        let mut remaining = count;

        // An out-of-range token_index degrades to an empty traversal instead of a panic.
        let Some(tokens) = self.delta_tokens.get(checkpoint.token_index..) else {
            return;
        };

        'outer: for &tok in tokens {
            let seg = &self.delta_segments[tok as usize];
            let start = if remaining == count {
                // An out-of-range segment_offset clamps to "skip the rest of this segment"
                // instead of a panic.
                checkpoint.segment_offset.min(seg.len())
            } else {
                0
            };
            for &d_idx in &seg[start..] {
                if remaining == 0 {
                    break 'outer;
                }
                let d = &self.deltas[d_idx as usize];
                g = g.wrapping_add(d.g);
                h0 = h0.wrapping_add(d.h[0]);
                h1 = h1.wrapping_add(d.h[1]);
                remaining -= 1;

                cb(Term {
                    k: constants[d.k_index as usize].clone(),
                    g,
                    h0,
                    h1,
                });
            }
        }
    }

    #[inline(always)]
    pub fn terms(&self, constants: &[F::E]) -> Vec<Term<F>> {
        let mut terms = Vec::with_capacity(self.num_terms());
        self.for_each_term(
            constants,
            #[inline(always)]
            |t| terms.push(t),
        );
        terms
    }

    /// Returns the total number of terms across all macro segments referenced in this layer.
    #[must_use]
    pub fn num_terms(&self) -> usize {
        self.delta_tokens
            .iter()
            .map(|&tok| self.delta_segments[tok as usize].len())
            .sum()
    }

    /// Computes the exact capacity needed for `hc` and `vc` vectors when constructing an `HQuad`
    /// via `bind_g`.
    ///
    /// When `bind_g` iterates through layer terms, consecutive terms sharing `(h0, h1)` corners
    /// are accumulated in-place rather than allocating new corners. Specifically, after binding
    /// `g`, any term with `(h0, h1) == (0, 0)` following the initial `(0, 0)` state is folded
    /// into the current corner. Thus, each term with `d.h[0] != 0 || d.h[1] != 0` contributes a
    /// new corner (`+1`).
    ///
    /// To avoid scanning the same macro segment repeatedly across long `delta_tokens` sequences,
    /// we precompute the number of such non-zero `h` terms for each unique segment in advance.
    #[must_use]
    pub fn nterms_after_bind_g(&self) -> usize {
        // Precompute the count of terms contributing `d.h[0] != 0 || d.h[1] != 0` for each unique
        // segment.
        let seg_counts: Vec<usize> = self
            .delta_segments
            .iter()
            .map(|seg| {
                seg.iter()
                    .filter(|&&d_idx| {
                        let d = &self.deltas[d_idx as usize];
                        d.h[0] != 0 || d.h[1] != 0
                    })
                    .count()
            })
            .collect();

        let mut total = 0;
        let mut is_first = true;

        for &tok in &self.delta_tokens {
            let seg_idx = tok as usize;
            let seg = &self.delta_segments[seg_idx];
            if seg.is_empty() {
                continue;
            }
            if is_first {
                // `HQuad::bind_g` always initializes and emits at least one corner when binding
                // begins. If the very first term of the layer has `(h0, h1) == (0,
                // 0)`, it is pushed as the initial corner before subsequent
                // non-zero `h` terms are processed, contributing `+1` to capacity.
                let first_d = &self.deltas[seg[0] as usize];
                if first_d.h[0] == 0 && first_d.h[1] == 0 {
                    total += 1;
                }
                is_first = false;
            }
            total += seg_counts[seg_idx];
        }
        total
    }
}

impl<F: SerializableField> fmt::Debug for Layer<F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Layer")
            .field("nw", &self.nw)
            .field("logw", &self.logw)
            .field("deltas_len", &self.deltas.len())
            .field("delta_segments_len", &self.delta_segments.len())
            .field("delta_tokens_len", &self.delta_tokens.len())
            .finish()
    }
}

pub fn canonical_term<F: SerializableField>(t: Term<F>) -> Term<F> {
    if t.h1 < t.h0 {
        Term {
            k: t.k,
            g: t.g,
            h0: t.h1,
            h1: t.h0,
        }
    } else {
        t
    }
}

pub fn compare_term<F: SerializableField>(f: &F, t: &Term<F>, s: &Term<F>) -> std::cmp::Ordering {
    ::util::morton::cmp(t.h0 as usize, t.h1 as usize, s.h0 as usize, s.h1 as usize)
        .then_with(|| t.g.cmp(&s.g))
        .then_with(|| f.to_bytes(&t.k).cmp(&f.to_bytes(&s.k)))
}

#[cfg(test)]
mod tests {
    use compile_algebra::p256::P256Field;
    use core_algebra::AlgebraicField;

    use super::{Layer, TermDelta, CHECKPOINT_INTERVAL};

    #[test]
    fn checkpoint_ranges_match_flattened_term_stream() {
        let f = P256Field::new();
        let deltas = vec![
            TermDelta {
                g: u32::MAX,
                h: [u32::MAX, 0],
                k_index: 0,
            },
            TermDelta {
                g: 2,
                h: [2, 1],
                k_index: 0,
            },
            TermDelta {
                g: 1,
                h: [0, u32::MAX],
                k_index: 0,
            },
        ];
        let repeats = CHECKPOINT_INTERVAL * 2 / deltas.len() + 1;
        let layer: Layer<P256Field> =
            Layer::new(1, 0, deltas, vec![vec![0, 1, 2]], vec![0; repeats]);
        let constants = vec![f.one()];
        let expected = layer.terms(&constants);

        let checkpoints = layer.checkpoints();
        assert_eq!(
            checkpoints
                .iter()
                .map(|checkpoint| checkpoint.term_index)
                .collect::<Vec<_>>(),
            vec![0, CHECKPOINT_INTERVAL, 2 * CHECKPOINT_INTERVAL]
        );
        assert!(checkpoints
            .iter()
            .any(|checkpoint| checkpoint.segment_offset != 0));

        let mut actual = Vec::new();
        for checkpoint in checkpoints {
            let count = (expected.len() - checkpoint.term_index).min(CHECKPOINT_INTERVAL);
            layer.for_each_term_range(&constants, checkpoint, count, |term| actual.push(term));
        }
        assert_eq!(actual, expected);
    }
}
