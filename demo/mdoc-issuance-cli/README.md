# mdoc Credential Issuance CLI

`credential-tool` creates mdoc credentials used by the MOLE demo.
The Client creates a secret commitment, and the credential issuer (i.e., the Anchor) places it in the
`secret_com` claim and signs the credential. The credential uses docType and
namespace `org.example.mole.cred`.

This profile does not provide device or hardware binding.

## Prerequisites

- Rust and Cargo.

## Usage

Run these commands from `demo/`. They use the default file names
shown below and refuse to overwrite existing files unless `-force` is given.
An existing issuer private key requires `-force-key` instead.

```sh
# Create the Client's public request and private opening.
cargo run --release -p credential-tool -- client-init

# Prepare a credential valid for 24 hours.
cargo run --release -p credential-tool -- claims \
  -client-request client-request.json -valid-for 24h

# Create an issuer key and issue a signed credential.
cargo run --release -p credential-tool -- issue \
  -claims claims.json -key issuer-key.pem -generate-key

# Inspect and verify the issued credential.
cargo run --release -p credential-tool -- inspect -credential credential.cbor -json
cargo run --release -p credential-tool -- verify \
  -credential credential.cbor -issuer-pubkey issuer-pubkey.pem
```

## Files

- `client-request.json`: public commitment sent to the credential issuer.
- `client-opening.json`: private `secret_hex` and `opening_randomness_hex`.
- `claims.json`: commitment and requested validity period.
- `credential.cbor`: signed mdoc credential.
- `issuer-key.pem` and `issuer-pubkey.pem`: credential issuer key pair.
- `credential-metadata.json`: public issuance summary.

## Repository Layout

```text
crates/credential-tool/
  src/       credential-tool commands
  tests/     command and credential tests
../lf-utils/ shared credential, CBOR, COSE, key, and hashing code
```

## Testing

From `demo/`, run:

```sh
cargo test --workspace
```
