# Longfellow MOLE Presentation CLI

`prove` creates and `verify` checks a Longfellow redemption proof from an
[`mdoc-issuance-cli`](../mdoc-issuance-cli)-issued mdoc credential and its
Client commitment opening. The Client is the mdoc credential holder and MOLE
participant. The proof has a rate-limited, redemption-context-bound nullifier.

## What This Proves

Given a signed mdoc credential, `prove` shows:

- Its `docType` is `org.example.mole.cred`, it is valid at the stated time, and
  a credential issuer in the Moderator's accepted Anchor set signed it.
- The Client knows the `secret` and `opening_randomness` for the signed
  `secret_com` commitment.
- The nullifier is derived from that `secret`, the public redemption context,
  and a private index `i`, where `0 <= i < n`.

The proof does not reveal the credential, commitment opening, private index, or
which Anchor-set entry signed the credential. The current profile has no device
binding.
See the [device-key secret-derivation design](../docs/device-key-secret-derivation.md)
for an alternative approach that does not require a custom signed claim.

## Prerequisites

- Rust and Cargo.

## Usage

Run these commands from `demo/` after following the
[`mdoc-issuance-cli`](../mdoc-issuance-cli) guide.

```sh
# The Anchor set contains credential issuer public keys the Moderator accepts.
cp issuer-pubkey.pem anchor-set.pem

cargo run --release -p longfellow-demo --bin prove -- \
  --credential credential.cbor \
  --client-opening client-opening.json \
  --credential-issuer-pubkey issuer-pubkey.pem \
  --anchor-set anchor-set.pem \
  --redemption-context https://example.com \
  --challenge "moderator nonce: 7f9c2a14"

cargo run --release -p longfellow-demo --bin verify -- \
  --proof proof.bin \
  --context public-context.json \
  --anchor-set anchor-set.pem \
  --redemption-context https://example.com \
  --challenge "moderator nonce: 7f9c2a14"
```

`prove` writes the zero-knowledge proof as `proof.bin` and the nullifier along
with the verification time and rate limit in `public-context.json`. The first
`prove` or `verify` run builds the circuit as `mole_circuit.bin`, while later
runs reuse it. The `--challenge` flag should contain a Moderator nonce that
binds the proof to that challenge.

## Rate Limit

The rate limit is specified by `--n`, which defaults to `1`.
A larger value allows multiple presentations for the
same redemption context, each with a distinct private `--index`.

Concretely, each nullifier is derived as
`SHA-256(LF-NULLIFIER-v1 || secret || redemption_context_hash || index)`.

## Repository Layout

```text
src/bin/prove.rs       proof creation command
src/bin/verify.rs      proof verification command
src/client.rs          Client opening reader
src/anchor_set.rs      Anchor set reader
tests/                 CLI, artifact, and end-to-end tests
```

## Testing

From `demo/`, run:

```sh
cargo test --workspace
```
