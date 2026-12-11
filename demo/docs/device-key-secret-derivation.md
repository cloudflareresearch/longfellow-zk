# Embedding a Nullifier Secret Without Changing Issuance

The current demo adds a custom `secret_com` claim to the mdoc credential, which
contains the Client's commitment to the secret used to derive nullifiers.
This note describes an alternative approach that uses the existing
device-binding key and therefore does not require the issuer to sign a new
claim. It applies when the issuance profile supports holder-generated device
keys and is not implemented end to end. The prototype circuit branch is
referenced in the
[`longfellow-zk` MOLE README](../../rust/applications/mole_zk/README.md).

## Motivation

We want to bind a Client-provided secret to an mdoc credential and later use that
secret to derive a nullifier without changing what the issuer already signs.
The holder cannot simply add a new opaque value to an existing credential
profile, so the design needs a value that the issuer already signs and that the
holder can choose.

For ISO mdoc profiles in which the holder supplies the device-binding key,
`deviceKeyInfo.deviceKey` is the only standard issuer-authenticated field
controlled by the holder. It therefore provides a natural candidate for
binding a holder secret without adding a custom claim.
The holder generates a key pair, provides the public key during issuance, and
proves possession of the corresponding private key. The issuer includes the
public key as `deviceKeyInfo.deviceKey` in the signed Mobile Security Object
(MSO). During presentation, the holder presents a presentation-bound proof of
possession, assuring the verifier that the credential is being presented by the
holder device.

## Construction

Deriving the nullifier directly from the device private key would not provide
post-quantum unlinkability. Device authentication commonly uses ECDSA, so a
quantum adversary could recover the private key from the public key and
recompute the corresponding nullifiers.

Instead, the holder samples a random 256-bit secret and derives the device
private key using an appropriate KDF, such as one based on SHA-256:

```text
sk = KDF(secret || auxiliary_information)
pk = sk * G
```

The auxiliary information may include a fresh per-credential salt.
The holder then registers `pk` as the `deviceKey` through the normal issuance
flow.
During a presentation, the nullifier is derived from `secret` as:

```text
nullifier = Hash(secret, redemption_context, index)
```

Note that the `index` is only needed when the design allows multiple presentations for the
same redemption context under a custom rate limit.

During presentation, the circuit proves two linked statements:

- The signed device public key corresponds to the secret key `sk`, which was
  derived from `secret` and auxiliary information.
- The nullifier was derived from the same `secret`.

A quantum adversary that recovers `sk` must still invert the KDF to obtain the
secret. For a uniformly random 256-bit secret and a suitable 256-bit KDF,
generic quantum preimage search requires approximately 2^128 evaluations.

## Limitations

This construction only works when the issuance profile lets the holder control
device-key generation. It is compatible with profiles that allow
software-generated keys and may be compatible with schemes that combine a
hardware-backed key with a derived scalar (e.g., for batch issuance).
It is not directly compatible with issuance that requires an attested
device key generated entirely inside hardware and does not permit such
derivation.
