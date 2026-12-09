// SPDX-License-Identifier: Apache-2.0

//! MOLE endorsement proofs over mdoc credentials signed with ECDSA (P-256)
//! or ML-DSA.
//!
//! A Client proves in zero knowledge that its mdoc credential has the
//! `org.example.mole.cred` document type, is unexpired, contains a
//! `secret_com` commitment to its secret, and derives a rate-limited nullifier
//! for a public redemption context. The proof hides the credential, the
//! secret and the issuer public key; it reveals only that an issuer in the
//! Moderator's Anchor set signed the credential.
//!
//! Both schemes share the statement, the commitment and nullifier formulas
//! and the MOLE checks over GF(2^128) (`predicate`). They differ in how the
//! signature is verified:
//!
//! - `ecdsa`: a P-256 circuit verifies the signature on the SHA-256 digest of
//!   the signed message, which the GF(2^128) circuit computes. Both circuits
//!   are proved under one joint commitment.
//! - `mldsa`: the issuer-hiding ML-DSA circuit verifies the signature on
//!   `mu`, and the GF(2^128) part computes `mu` from the signed message. One
//!   circuit, one commitment.
//!
//! In both, a private 6-bit index selects the issuer public key from the
//! 64-entry Anchor set.

pub mod ecdsa;
pub mod mldsa;
#[cfg(all(feature = "compiler", any(test, feature = "_role")))]
mod predicate;
pub mod proto;
#[cfg(any(test, feature = "prover", feature = "verifier"))]
pub mod runtime;
cfg_testonly! { pub mod testcases; }
