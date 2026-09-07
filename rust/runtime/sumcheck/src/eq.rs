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

const PARALLEL_EQ_MIN_ENTRIES: usize = 4096;

/// EQ[i,j] is 2D sparse array EQ[i, j] = (i == j).
/// This function contains a state-free version of EQ, which
/// evaluates EQ[i, j] on the fly.
///
/// Bind EQ{logn,n} at `input_i`, `input_j`.
///
/// We consider the diagonal matrix EQ[i,j] to be composed of
/// n-1 diagonal elements a and one last diagonal element b, i.e.,
/// EQ=diag([a a a a ... b]). We bind one `input_i` variable and one
/// `input_j` variable in one step, yielding a matrix of the same form
/// with ceil(n/2) diagonal entries.
///
/// Let `i1j1=input_i`[0]*`input_j`[0] and i0j0=(1-input_i[0])*(1-input_j[0]).
///
/// Binding a is equivalent to binding the 2x2 block [a 0; 0 a],
/// yielding a <- a*(i0j0+i1j1).
///
/// If n is even, then the last 2x2 block is [a 0; 0 b], whose binding
/// yields b <- a*i0j0 + b*i1j1.
///
/// If n is odd, then the last 2x2 block is [b 0; 0 0], whose binding
/// yields b <- b*i0j0.
pub fn eval<const W: usize, F: RuntimeField<W>>(
    logn: usize,
    mut n: usize,
    input_i: &[F::E],
    input_j: &[F::E],
    f: &F,
) -> F::E {
    assert!(input_i.len() >= logn && input_j.len() >= logn);
    let mut a = f.one();
    let mut b = f.one();
    for (i1, j1) in input_i[..logn].iter().zip(input_j[..logn].iter()) {
        let i0 = f.subf(&f.one(), i1);
        let j0 = f.subf(&f.one(), j1);
        let i0j0 = f.mulf(&i0, &j0);
        let i1j1 = f.mulf(i1, j1);
        if (n & 1) == 0 {
            f.mul(&mut b, &i1j1);
            f.fma(&mut b, &a, &i0j0);
        } else {
            f.mul(&mut b, &i0j0);
        }
        f.mul(&mut a, &f.addf(&i0j0, &i1j1));
        n = n.div_ceil(2);
    }
    b
}

/// Optimization for a special case: return a raw vector
///   eq[i] = EQ(G0, i) + alpha * EQ(G1, i)
/// for all 0 <= i < n.
pub fn eq2<const W: usize, F: RuntimeField<W>>(
    logn: usize,
    n: usize,
    g0: &[F::E],
    g1: &[F::E],
    alpha: &F::E,
    f: &F,
) -> Vec<F::E> {
    let mut eq = vec![f.zero(); n];
    fill_recursive(&mut eq, logn, n, g0, g1, &f.one(), alpha, f);
    eq
}

/// Returns `eq[i] = EQ(q, i)` for all `0 <= i < n`.
///
/// Single-point counterpart to [`eq2`], used for the H challenges where only one EQ table is
/// needed. Equivalent to `eq2(q, q, 0)`, but skips computing the second, always-zero branch
/// that call would still incur.
pub fn eq<const W: usize, F: RuntimeField<W>>(
    logn: usize,
    n: usize,
    q: &[F::E],
    f: &F,
) -> Vec<F::E> {
    assert!(n > 0 && q.len() >= logn);
    let mut values = vec![f.zero(); n];
    values[0] = f.one();

    for level in (0..logn).rev() {
        let width = n.div_ceil(1usize << level);
        let mut parents = width.div_ceil(2);

        if 2 * parents - 1 >= width {
            parents -= 1;
            let value = values[parents].clone();
            let high = f.mulf(&q[level], &value);
            values[2 * parents] = f.subf(&value, &high);
        }

        while parents > 0 {
            parents -= 1;
            let value = values[parents].clone();
            let high = f.mulf(&q[level], &value);
            values[2 * parents] = f.subf(&value, &high);
            values[2 * parents + 1] = high;
        }
    }
    values
}

pub fn eq2_parallel<const W: usize, F: RuntimeField<W> + Sync>(
    logn: usize,
    n: usize,
    g0: &[F::E],
    g1: &[F::E],
    alpha: &F::E,
    f: &F,
) -> Vec<F::E>
where
    F::E: Send + Sync,
{
    let available = thread::available_parallelism()
        .map(NonZeroUsize::get)
        .unwrap_or(1);
    eq2_parallel_with_available(logn, n, g0, g1, alpha, available, f)
}

fn eq2_parallel_with_available<const W: usize, F: RuntimeField<W> + Sync>(
    logn: usize,
    n: usize,
    g0: &[F::E],
    g1: &[F::E],
    alpha: &F::E,
    available: usize,
    f: &F,
) -> Vec<F::E>
where
    F::E: Send + Sync,
{
    let mut eq = vec![f.zero(); n];
    if available < 2 || n < PARALLEL_EQ_MIN_ENTRIES || logn == 0 {
        fill_recursive(&mut eq, logn, n, g0, g1, &f.one(), alpha, f);
        return eq;
    }

    let next_log = logn - 1;
    let split = 1 << next_log;
    if split >= n {
        fill_recursive(&mut eq, logn, n, g0, g1, &f.one(), alpha, f);
        return eq;
    }

    let one = f.one();
    let w0hi = f.mulf(&one, &g0[next_log]);
    let w1hi = f.mulf(alpha, &g1[next_log]);
    let w0lo = f.subf(&one, &w0hi);
    let w1lo = f.subf(alpha, &w1hi);
    let (eq_lo, eq_hi) = eq.split_at_mut(split);
    thread::scope(|scope| {
        let high =
            scope.spawn(|| fill_recursive(eq_hi, next_log, n - split, g0, g1, &w0hi, &w1hi, f));
        fill_recursive(eq_lo, next_log, split, g0, g1, &w0lo, &w1lo, f);
        high.join().expect("EQ worker thread panicked");
    });
    eq
}

/// `fill_recursive(eq`, l, n, G0, G1, w0, w1, f) populates eq[0..n) with
///   eq[i] = w0 * EQ[G0, i] + w1 * EQ[G1, i]
#[allow(clippy::too_many_arguments)]
fn fill_recursive<const W: usize, F: RuntimeField<W>>(
    eq: &mut [F::E],
    l: usize,
    n: usize,
    g0: &[F::E],
    g1: &[F::E],
    w0: &F::E,
    w1: &F::E,
    f: &F,
) {
    assert!(eq.len() >= n && g0.len() >= l && g1.len() >= l && (l == 0 || !eq.is_empty()));
    if l > 0 {
        let nl = l - 1;
        let s = 1 << nl;

        let w0hi = f.mulf(w0, &g0[nl]);
        let w1hi = f.mulf(w1, &g1[nl]);
        let w0lo = f.subf(w0, &w0hi);
        let w1lo = f.subf(w1, &w1hi);
        if s < n {
            let (eq_lo, eq_hi) = eq[0..n].split_at_mut(s);
            fill_recursive(eq_lo, nl, s, g0, g1, &w0lo, &w1lo, f);
            fill_recursive(eq_hi, nl, n - s, g0, g1, &w0hi, &w1hi, f);
        } else {
            fill_recursive(&mut eq[0..n], nl, n, g0, g1, &w0lo, &w1lo, f);
        }
    } else {
        eq[0] = f.addf(w0, w1);
    }
}

#[cfg(test)]
mod tests {
    use core_algebra::{AlgebraicField, SupportsU64Conversions};
    use runtime_algebra::p256::P256Field;

    use super::{eq2, eq2_parallel_with_available};

    #[test]
    fn parallel_eq_matches_serial_for_actual_sizes() {
        let f = P256Field::new();
        let g0 = (1..=14).map(|x| f.u64_to_element(x)).collect::<Vec<_>>();
        let g1 = (15..=28).map(|x| f.u64_to_element(x)).collect::<Vec<_>>();
        let alpha = f.u64_to_element(29);

        for n in [4096usize, 5000, 8191, 8192, 10000] {
            let logn = usize::BITS as usize - (n - 1).leading_zeros() as usize;
            assert_eq!(
                eq2(logn, n, &g0, &g1, &alpha, &f),
                eq2_parallel_with_available(logn, n, &g0, &g1, &alpha, 2, &f)
            );
        }
    }

    #[test]
    fn single_point_eq_matches_zero_weight_second_point() {
        let f = P256Field::new();
        let q = (1..=14).map(|x| f.u64_to_element(x)).collect::<Vec<_>>();
        let zero = f.zero();

        for n in [1usize, 2, 3, 4096, 5000, 8191, 8192, 10000] {
            let logn = usize::BITS as usize - (n - 1).leading_zeros() as usize;
            assert_eq!(super::eq(logn, n, &q, &f), eq2(logn, n, &q, &q, &zero, &f));
        }
    }
}
