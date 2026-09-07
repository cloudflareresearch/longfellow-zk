# Verifier Optimizations

This document describes verifier optimizations in the Longfellow Rust implementation.
They improve field arithmetic, temporary memory use, and multithreading without
changing the actual verification protocol.

Longfellow generally prioritizes efficient proving on constrained devices.
For the MOLE application, documented in [applications/mole_zk/README.md](applications/mole_zk/README.md),
verifier performance is additionally highly relevant because the verification latency
determines how immediate an endorsement redemption feels, so these optimizations
target that use case.

## Benchmark Setup

The benchmark uses an ISO mDL credential verifying the issuer signature and 
proving over the MSO hash including a validity check, and proves correctness of 
the MAC connecting the two circuits.
The benchmark source is
`rust/applications/mdoc_zk/runtime/benches/statement_cost.rs`.
It uses an `org.iso.18013.5.1.mDL` credential containing the `age_over_18`
element from `rust/applications/mdoc_zk/testcases/src/vectors.rs`.

All measurements below were made on an Apple M3 Pro with 36 GB RAM. The benchmark
uses `rate_inv = 7`, `n_req = 132`, and the mDL credential test vector.

## Overall Result

The comparison uses the same full mdoc statement benchmark before and after the
verifier optimizations:

 Before | After | Change |
---:|---:|---:|
85.5 ms | 33.8 ms | 60.5% reduction |


Both runs use the release benchmark with two verifier warmups and ten measured verifier runs:

```bash
cargo bench --manifest-path rust/Cargo.toml -p mdoc-zk-runtime \
    --bench statement_cost --features "statement-bench phase-timing"
```

`phase-timing` records time spent in internal verifier phases such as GKR and
Ligero checks. The before revision requires it to build this benchmark, so it
is enabled in both runs. The benchmark compiles the circuits outside the timed
region, generates the linked proof, and then measures verification of that proof.

## Prepared Reed-Solomon Interpolators

Ligero interpolation extends a short row into a Reed-Solomon codeword. 
The Ligero verification needs four interpolators, but only two dimensions:

| Check | Interpolator |
|---|---|
| Low-degree check and dot openings | `block -> block_enc` |
| Dot openings and quadratic check | `dblock -> block_enc` |

Before, the verifier created an interpolator every time it needed one. The
prepared verifier now creates the two interpolators once and reuses them for
all checks. This avoids rebuilding the same interpolation setup during one
verification.

## Parallel Ligero Row Processing

The Ligero dot-opening check processes every coefficient row. One row does not
depend on another, so the rows can be divided into ranges for several threads.

Each thread gets its own temporary interpolation buffer and its own accumulator.
It returns that accumulator after processing its rows. The verifier then adds
the partial accumulators together, position by position.
The main verifier thread processes the first row range itself and starts
extra threads for the remaining ranges.

## Parallel GKR Wiring Term Processing

GKR verification checks that the encrypted transcript matches the fixed wiring
of every circuit layer. A wiring term says which output gate and two input wires
take part in one multiplication, together with its coefficient.

The hash circuit has about 5.47 million of these terms. Each term needs index
decoding, three challenge-weight lookups, and field arithmetic.

The terms are stored as differences/deltas from the preceding indices, so a thread
cannot normally start in the middle of the list. Instead, the verifier now records a
checkpoint at every 4096 terms. A checkpoint contains enough decoded state for a
thread to start at that point.

This lets the verifier divide a layer's terms into ranges. Each thread evaluates
one range and returns a partial result. The main thread evaluates the first
range and sums all partial results in range order.

At this point the verifier already knows every G (output), H0 (left input), and
H1 (right input) challenge. It can therefore multiply each term by its G, H0, and H1 weights and
add it directly to the final sum. 
Before, the verifier stored each term in a temporary `HQuad` table, grouped by its input indices.
It then went through that table again to apply the H0 and H1 challenges. 
Now, since all challenges are already known, this extra table and second pass are unnecessary.

## Optimize EQ Table Construction

An EQ table stores one challenge weight for every output-gate or input-wire index.
The G table has one weight per output gate; the H0 and H1 tables have one weight
per left and right input wire. The verifier looks up these weights while it
evaluates a wiring term.

The G table combines two challenge points:

```text
EQ(g0, index) + alpha * EQ(g1, index)
```

The H0 and H1 tables each need only one challenge point:

```text
EQ(h0, index)
EQ(h1, index)
```

`eq2` builds the combined two-point G table. Before, the H tables also used
`eq2`, by asking it to compute:

```text
EQ(h0, index) + 0 * EQ(h0, index)
```

and the same for H1. The second part is always zero. The verifier now uses
`eq` for H0 and H1, which builds just the one table needed.

Large EQ tables are also built in parallel. The G table is split between two
workers, while another worker builds the H0 and H1 tables. Small tables stay
serial because starting threads would cost more than it saves.

## Field Product Accumulator

Each GKR wiring term contributes a product of a coefficient and three EQ-table
weights to a running field sum.

Before, the verifier reduced the running sum to a normal field value after
each term. It now uses a wider temporary accumulator for the complete term
range and reduces it once at the end.

Reducing it in the end instead of after each summation is cheaper because field 
reduction is relatively expensive. The wider accumulator is bounded for this use 
and is converted back to a normal field value before the range result is returned.

## Ligero Temporary Work

The dot-opening check previously copied the selected interpolated values into a
temporary vector, then multiplied that vector by the matching row weights and
added the products to its accumulator.

It now reads each selected value directly from `a_ext`, the reusable buffer
filled by interpolation for the current row:

```text
acc[position] += a_ext[param.dblock + idx[position]] * row[position]
```

This produces the same product sum without allocating and filling a temporary
vector for every row.

The reusable `a_ext` buffer also has three regions:

```text
[ zero padding | current row | interpolation output ]
```

Only the zero-padding region needs clearing. The current-row copy and the
interpolation overwrite the other two regions anyway, so clearing the full
buffer was unnecessary work.

## Correctness

The optimizations do not change the proof format or transcript. The benchmark
produces the same 308,388-byte proof before and after the changes. Focused
sumcheck, Ligero, ZK, and mdoc protocol tests cover serial and parallel checks,
EQ table construction, checkpointed term ranges, and honest and corrupted
proof verification.
