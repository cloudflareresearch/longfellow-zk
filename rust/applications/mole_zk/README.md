# Longfellow MOLE Circuits

This repository contains the circuits and runtime for MOLE endorsement proofs over mdoc credentials.

A Client, which is the mdoc credential holder and MOLE participant, proves in
zero knowledge that its mdoc credential has the custom `org.example.mole.cred` document type, is unexpired, contains a `secret_com` commitment to its secret, and derives a rate-limited nullifier for a public redemption context. The proof
hides the credential, secret, and attribute/commitment value; it reveals only
that a credential issuer in the Moderator's accepted Anchor set signed the credential.

The Moderator verifies the proof against the redemption context, challenge digest, nullifier, verification time, accepted Anchor set, and a rate limit.
For a single redemption per context, the rate limit can be set to 1.

## Crates

- circuits: the signature and predicate circuit definitions, including hashing, plus their witness construction helpers.
- compile: compiles both circuits and packages them into one archive.
- runtime: MdocCredential parsing, artifact validation and versioning, and the prover and verifier APIs.

## What is proved

The proof uses two circuits. One operates over the P-256 base field for ECDSA
signature verification, and the other operates over GF(2^128) for SHA-256 and
predicate checks. The two proofs are linked by a two-word GF(2^128) MAC over a
digest that is a private input to both circuits.

### Predicate circuit over GF(2^128)

- The signed MSO hashes to the private digest `e`. From that same MSO, the
  circuit checks `docType` equals `org.example.mole.cred`, extracts `validFrom` and
  `validUntil`, and checks the verification time lies within that interval.
- A signed `secret_com` attribute contains a 32-byte commitment to the Client
  secret.
- The commitment hashes the `LF-COMMIT-v1` domain tag, the Client secret,
  and opening randomness. The nullifier is derived from the Client secret. The
  circuit checks the signed attribute commitment against its own intermediate
  SHA-256 computation, so there is no need for a separate witness for that
  commitment.
- A private nullifier index (`nf_idx`) is below the public rate limit
  (`rate_limit`, `1 <= rate_limit <= 31`).
- The private digest is bound to the signature circuit with a shared MAC tag.

### Signature circuit over the P-256 base field

- A P-256 ECDSA signature over the same private digest `e` verifies under
  the issuer's ECDSA public key, which is kept as a private witness.
- This public key belongs to the accepted Anchor set of up to 64 issuer public keys,
  without revealing which entry.
- The same MAC tag binds its digest to the predicate circuit.

This application has no device binding. Neither circuit accepts a device key
or verifies a fresh device signature.

**Alternative Secret Binding:** An alternative approach to bind a Client secret
without requiring a custom `secret_com` claim in the credential profile is described in the
[design note](https://github.com/cloudflareresearch/mole-longfellow-demo/blob/main/docs/device-key-secret-derivation.md).
Instead, the secret is embedded in the key derivation of the `deviceKey` claim.
A prototype implementation is available on the
[`secret-KDF-prototype` branch](https://github.com/cloudflareresearch/longfellow-zk/tree/secret-KDF-prototype).

### Redemption-context nullifier

The circuit computes the nullifier as
`nullifier = SHA256(domain("LF-NULLIFIER-v1", secret, redemption_context_hash, u32_be(nf_idx)))`.
For a fixed redemption context and Client secret, each private `nf_idx` produces one
deterministic nullifier. The public `rate_limit` constrains
`nf_idx < rate_limit`, so a Client can produce at most `rate_limit` distinct
nullifiers for a redemption context. The Moderator can thus enforce a
rate limit by storing each accepted nullifier and rejecting it on reuse.

Setting the `rate_limit` to 1 corresponds to the default MOLE redemption setting 
of a single use per redemption context.

### Challenge binding

`challenge_digest` binds a proof to a Moderator challenge. The Client and
Moderator must provide the same value. It enters the Fiat-Shamir transcript
before either circuit commits, so a proof verifies only against the challenge
digest it was created with, without making `challenge_digest` a dedicated circuit input.

## Implementation details

### Accepted Anchor Set

The signature circuit uses a fixed 64-entry P-256 Anchor set. The runtime
validates 1 to 64 well-formed P-256 public keys, pads unused entries by
duplicating the last key, and rejects Y-negation collisions. These checks make the
circuit's independent X- and Y-coordinate membership tests sound.

### Ligero proof size

The predicate circuit packs SHA-256 intermediate state four bits per wire.
The SHA state uses the compact side of the subfield boundary, but the shared MAC pad (`mac_ap`) uses the full-field side. Geometry selection now accounts for this boundary and full-field quadratic-constraint rows.

### Parser and artifacts

The parser limits credentials to 8 KiB and CBOR nesting to 32 levels. The
circuit verifies signatures and hashes; the prover validates input lengths and offsets.

Compiled circuits use a versioned, zstd-compressed archive validated by hash,
version, and structural circuit IDs.

## Tests

Circuit tests cover valid and invalid signatures, commitments, validity, Anchor
sets, and MAC tags. Compile-time tests check the SHA witness and `mac_ap`
subfield boundary. Runtime tests cover parsing, artifacts, malformed proofs,
witness lengths, and end-to-end proving and verification.

## Benchmarks

Run the benchmarks in order; each one reads a file the previous one wrote:

```sh
cargo bench -p mole-zk-runtime --bench mole_generate_artifact
cargo bench -p mole-zk-runtime --bench mole_prove
cargo bench -p mole-zk-runtime --bench mole_verify
```

They report compressed and uncompressed artifact size, per-circuit metrics,
median proving/verification time, proof size, and peak RSS.
`MOLE_BENCH_ARTIFACT` and `MOLE_BENCH_VERIFIER_INPUT` override the two
intermediate file paths.
