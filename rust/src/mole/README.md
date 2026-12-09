# MOLE presentations

MOLE endorsement proofs over mdoc credentials signed with ECDSA (P-256) or
ML-DSA.

A Client, which is the mdoc credential holder and MOLE participant, proves in
zero knowledge that its mdoc credential has the `org.example.mole.cred`
document type, is unexpired, contains a `secret_com` commitment to its secret,
and derives a rate-limited nullifier for a public redemption context. The proof
hides the credential, the secret and the issuer public key; it reveals only
that an issuer in the Moderator's Anchor set signed the credential.

The Moderator verifies the proof against the redemption context, challenge,
nullifier, verification time, Anchor set and rate limit. For a single
redemption per context, the rate limit is 1.

## Layout

- `proto.rs`: constants, commitment and nullifier formulas, and the public
  statement.
- `predicate.rs`: the MOLE checks over GF(2^128), shared by both
  instantiations.
- `runtime.rs`: credential types and shared witness helpers.
- `ecdsa/`, `mldsa/`: per scheme, `proto` (formats), `compile` (circuits) and
  `runtime` (prove and verify).

## What is proved

Both schemes prove the same statement and share the MOLE checks over
GF(2^128). They differ in how the signature is verified:

- ECDSA: a P-256 circuit verifies the signature on the SHA-256 digest of the
  signed message, and a GF(2^128) circuit computes that digest. Both circuits
  are proved under one joint commitment. The digest bits are committed once
  and both circuits read them.
- ML-DSA: the issuer-hiding ML-DSA circuit verifies the signature on `mu`,
  and its GF(2^128) part computes `mu` from the signed message. One
  commitment.

The MOLE checks:

- The signed message is the COSE `Sig_structure` of the MSO, at most 2,560
  bytes. The MSO has `docType` `org.example.mole.cred`, and the verification
  time lies within its `validFrom`/`validUntil` interval.
- The MSO contains the digest of the `secret_com` item, whose value is the
  commitment `SHA256(domain("LF-COMMIT-v1", secret, opening))`.
- The nullifier is
  `SHA256(domain("LF-NULLIFIER-v1", secret, context_hash, u32_be(nf_idx)))`,
  with a private `nf_idx < rate_limit` (`1 <= rate_limit <= 31`). A Client
  therefore has at most `rate_limit` nullifiers per redemption context, and
  the Moderator rejects reused ones.
- A private 6-bit index selects the issuer public key from the Anchor set, and
  the signature verifies under that key.

The Anchor set holds 1 to 64 distinct public keys and is padded to 64 with the
last key. The challenge and all public inputs enter the transcript before the
commitment, so a proof verifies only against the challenge it was made with.

The current implementation has no device binding support, i.e., via the
`deviceKey` claim of the mdoc credential.

A [design note](https://github.com/cloudflareresearch/mole-longfellow-demo/blob/main/docs/device-key-secret-derivation.md)
describes how to bind the secret through the `deviceKey` claim instead of a
`secret_com` item, making the MOLE proofs compatible with the existing mdoc
credential format as they don't require a new `secret_com` claim.

## Tests

`tests/mole.rs` proves and verifies both schemes and checks that proofs for
changed statements or with changed bytes are rejected.

```sh
cargo test --release --features mole,testonly --test mole
```

## Benchmarks

Measured with Rust 1.99.1 on an Apple M3 Max, with 64 Anchors and a 342-byte
MSO. The reported timings are the medians of ten proofs after one warmup. The
ML-DSA benchmark uses the `permutations` Keccak backend. The v1 row is the
earlier ECDSA implementation (`applications/mole_zk` at commit 3b95b137),
with two separate Ligero proofs tied together by a MAC.

| Scheme | Prover | Verifier | Proof bytes |
|---|---:|---:|---:|
| ECDSA P-256 | 64.0 ms | 41.3 ms | 129,568 |
| ML-DSA-44 | 102.2 ms | 47.9 ms | 273,748 |
| ML-DSA-65 | 174.8 ms | 78.7 ms | 483,036 |
| ECDSA P-256, v1 | 223.1 ms | 36.5 ms | 314,956 |

```sh
# ECDSA, ML-DSA-44 and ML-DSA-65, with the permutations backend for ML-DSA
MOLE_BENCH_REPEATS=11 cargo bench --features mole,testonly --bench mole -- all permutations

# Only ECDSA
MOLE_BENCH_REPEATS=11 cargo bench --features mole,testonly --bench mole -- ecdsa

# Only ML-DSA-44, with the permutations backend
MOLE_BENCH_REPEATS=11 cargo bench --features mole,testonly --bench mole -- ml-dsa-44 permutations
```

The first argument selects `ecdsa`, `ml-dsa-44`, `ml-dsa-65` or `all`. The
second selects how ML-DSA proves its Keccak hashing (`scalar`,
`permutations`, `simd` or `all`).
