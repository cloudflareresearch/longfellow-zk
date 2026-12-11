# Longfellow MOLE Demo

A local MOLE (Moderation-of-unLinkable-Endorsements) demo using Longfellow.

It issues ISO mdoc credentials containing a Client-provided commitment to a
secret. The Client, which is the mdoc credential holder, creates a redemption
presentation for a redemption context and Moderator challenge. The presentation
contains a zero-knowledge proof generated with Longfellow and a nullifier. It
proves that the Client holds a valid credential signed by a credential issuer
in the Moderator's accepted Anchor set, without revealing that issuer, and that
the nullifier was derived from the committed secret and redemption context.

The current flow adds a custom `secret_com` claim containing the Client's
commitment during credential issuance. An
[alternative approach](docs/device-key-secret-derivation.md) uses the ISO mdoc
`deviceKey` field instead. This avoids adding a custom claim when the issuance
profile supports holder-generated device keys.

See the [benchmarks](#benchmarks) for measurements of the Longfellow MOLE
implementation.


## 🧩 Components

- `lf-utils`: Shared credential, CBOR, COSE, key, and hashing utils.
- `mdoc-issuance-cli`: The `credential-tool` for issuing mdoc credentials.
- `lf-presentation`: The `prove` and `verify` CLIs for creating and verifying Longfellow proofs.

## 🛠️ Prerequisites

Use Rust and Cargo for credential issuance, tests, and benchmarks. You can also run
the presentation commands with Docker. On AArch64, enable the cryptographic
instructions required by the Rust verifier before running Cargo locally:

```sh
export RUSTFLAGS="${RUSTFLAGS:+$RUSTFLAGS }-C target-feature=+aes,+sha2"
```

## 🚀 Usage

Run the usage, test, and CLI benchmark commands from `demo/`.

```sh
# Create a Client commitment on a random secret.
cargo run --release -p credential-tool -- client-init

# Create claims for a 24-hour mdoc credential.
cargo run --release -p credential-tool -- claims -client-request client-request.json -valid-for 24h

# Issue the mdoc credential and write the credential, metadata, and issuer key pair.
cargo run --release -p credential-tool -- issue -claims claims.json -key issuer-key.pem -generate-key

# The Anchor set lists the credential issuer public keys the Moderator accepts.
cp issuer-pubkey.pem anchor-set.pem

# Create and verify a Longfellow redemption proof.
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

The first `prove` or `verify` run takes longer because it builds the circuit
artifact. Later runs reuse the stored `mole_circuit.bin` file.
`prove` writes the zero-knowledge proof as `proof.bin` and the nullifier along
with additional context in `public-context.json`.

See the [`credential-tool/README`](mdoc-issuance-cli/README.md) for the issuance
command options and [`lf-presentation/README.md`](lf-presentation/README.md) for
the `prove` and `verify` options. For details about the Longfellow circuit implementation,
see the [MOLE circuit README](../rust/applications/mole_zk/README.md).

## ✅ Testing

```sh
cargo test --workspace
```

## 🐳 Docker

Build the image for `prove` and `verify` from the repository root:

```sh
docker build -f demo/Dockerfile -t longfellow-demo .
```

From `demo/`, mount the files created during issuance at `/input` and write proof files to `/output`:

```sh
mkdir -p out
docker run --rm \
  --user "$(id -u):$(id -g)" \
  -v "$PWD":/input:ro \
  -v "$PWD/out":/output \
  longfellow-demo prove \
    --credential /input/credential.cbor \
    --client-opening /input/client-opening.json \
    --credential-issuer-pubkey /input/issuer-pubkey.pem \
    --anchor-set /input/anchor-set.pem \
    --redemption-context https://example.com \
    --challenge "moderator nonce: 7f9c2a14"

docker run --rm \
  --user "$(id -u):$(id -g)" \
  -v "$PWD":/input:ro \
  -v "$PWD/out":/output \
  longfellow-demo verify \
    --proof /output/proof.bin \
    --context /output/public-context.json \
    --anchor-set /input/anchor-set.pem \
    --redemption-context https://example.com \
    --challenge "moderator nonce: 7f9c2a14"
```

`--user` preserves host ownership for files written to `/output`.

<a id="benchmarks"></a>

## 📊 Benchmarks

The CLI benchmark measures `prove` and `verify` executions, including process
startup, file I/O, and circuit artifact creation or loading. Run it with:

```sh
scripts/bench_cli.sh
```
The benchmark outputs are written to `.bench-cli/`.

Native Rust benchmarks run the MOLE circuits directly and report circuit artifact size,
proving time, verification time, proof size, and memory use. See the
[MOLE benchmarks](../rust/applications/mole_zk/README.md#benchmarks)
for the commands.

The following release results were collected on a MacBook Pro with an Apple M3
Pro and 36 GB RAM:

**Circuit generation** took 10.193 s. The artifact containing both circuits is
775.3 KB raw and 217.3 KB compressed.

| Benchmark | Prove | Verify | Proof size | Peak RSS (prove / verify) |
|---|---:|---:|---:|---:|
| Demo CLI | 0.37 s | 0.21 s | 316.1 KB proof | n/a |
| Rust MOLE circuit | 223.329 ms | 41.209 ms | 315.8 KB proof | 119 / 73 MiB |

Artifact and proof sizes use decimal KB.
The circuit uses a fixed 64-entry Anchor set, while unused entries are padded.
The CLI timings include process startup, file I/O, and artifact loading. Cold CLI runs,
which also generate the artifact, took 11.71 s to prove and 10.71 s to verify.

Proof verification is performed for every redemption at the Moderator, so it
directly affects redemption latency and how many Clients a Moderator can serve.
The Longfellow Rust verifier was optimized to reuse prepared data and to support
multithreading.
The [optimization notes](../rust/verifier_optimizations.md) describe
these adaptations. The proof is non-interactive, so redemption needs one Client
presentation after the Moderator provides the challenge.
