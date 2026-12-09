// SPDX-License-Identifier: Apache-2.0

//! Builds witnesses, proves and verifies. Both circuits are proved under one
//! joint commitment, with mdoc's composition and proof envelope.

use crate::{
    core::{
        algebra::{ec::Curve, AlgebraicField, SerializableField},
        proto::v2::Circuit,
    },
    mdoc::{proto::adapter::QUOTIENT_BITS, v2::domains::with_domains},
    mole::{
        ecdsa::proto::{context, coordinates, hash, signature, PUBLIC_KEY_BYTES},
        proto::Statement,
        runtime::public_bits,
    },
    runtime::{
        algebra::{
            gf2_128::Gf2_128Field,
            p256::{P256Element, P256Field},
            range_interpolation::EvaluationDomain,
            secp256r1::Secp256r1,
        },
        v2::{
            foreign::{adapter::p256::P256Mode, compose},
            proto::{polygero::PolygeroConfig, tags::Tag},
            transcript::{Encoder, Message, SetupMessage},
            zk::{
                split,
                storage::{Group, StorageMap},
            },
        },
    },
};

/// The two circuits and the Polygero profile they are committed under.
pub struct Circuits {
    /// Over GF(2^128): the digest of the signed message and the MOLE checks.
    pub hash: Circuit<Gf2_128Field>,
    /// Over the P-256 base field: the issuer signature and the Anchor set.
    pub signature: Circuit<P256Field>,
    pub config: PolygeroConfig,
}

type Mode = P256Mode<QUOTIENT_BITS>;
type Composition<'a, DH, DS> = compose::Composition<'a, P256Field, DH, DS, Mode>;

/// The digest is stored once, as bits of the hash circuit's witness.
fn composition<'a, DH, DS>(
    c: &'a Circuits,
    domains: (&'a DH, &'a DS),
) -> Result<Composition<'a, DH, DS>, String>
where
    DH: EvaluationDomain<Gf2_128Field>,
    DS: EvaluationDomain<P256Field>,
{
    let npublic = c.hash.raw.npublic_input;
    let foreign = signature::DIGEST
        .zip(hash::DIGEST)
        .map(|(value, bit)| Ok((value, Group::new(npublic + bit, 1)?)))
        .collect::<Result<Vec<_>, String>>()?;
    let storage = StorageMap::new(split::value_count(&c.signature)?, &foreign)?;
    Composition::new(&c.hash, &c.signature, storage, c.config, domains)
}

/// The statement's identity in the transcript.
struct Identity(Vec<u8>);
impl Message for Identity {
    const TAG: Tag = Tag::MdocStatement;
    fn encode(&self, e: &mut Encoder<'_>) {
        e.bytes(b"longfellow/v2/mole/ecdsa/transcript/v1");
        e.bytes(&self.0);
    }
}
impl SetupMessage for Identity {}

/// Checks the statement and returns the padded Anchor points. Each must be a
/// canonical point on P-256.
fn anchor_points(
    statement: &Statement,
    p256: &P256Field,
) -> Result<Vec<(P256Element, P256Element)>, String> {
    statement.validate(PUBLIC_KEY_BYTES)?;
    let curve = Secp256r1::new(p256);
    let element = |be: [u8; 32]| {
        let mut le = be;
        le.reverse();
        p256.bytes_to_element(&le)
    };
    statement
        .padded_anchors()
        .iter()
        .map(|a| {
            let (x, y) = coordinates(a)?;
            let (x, y) = (element(x)?, element(y)?);
            let rhs = p256.addf(
                &p256.mulf(&p256.addf(&p256.mulf(&x, &x), curve.a()), &x),
                curve.b(),
            );
            if p256.mulf(&y, &y) != rhs {
                return Err("Anchor public key is not on P-256".to_string());
            }
            Ok((x, y))
        })
        .collect()
}

/// Public inputs of both circuits, in allocation order.
fn public_inputs(
    points: &[(P256Element, P256Element)],
    statement: &Statement,
) -> (Vec<bool>, Vec<P256Element>) {
    let mut anchors: Vec<_> = points.iter().map(|p| p.0).collect();
    anchors.extend(points.iter().map(|p| p.1));
    (public_bits(statement), anchors)
}

cfg_prover! {
    use sha2::{Digest, Sha256};

    use crate::{
        circuits::ecdsa2::{try_witness, Derived, Given},
        core::algebra::Nat,
        mdoc::{
            proto::hash::constants::{K_HASH_INDEX_BITS, K_MAX_SHA_BLOCKS},
            v2::proto::MdocProof,
        },
        mole::{
            ecdsa::proto::{signed_message, MSO_OFFSET, SIGNATURE_BYTES},
            proto::ANCHOR_INDEX_BITS,
            runtime::{
                check_client, push_bytes, push_sha, push_uint, push_witness, ClientSecret,
                Credential,
            },
        },
        runtime::{
            algebra::{q256::Q256Field, RuntimeNat},
            random::PrivateRandom,
            v2::transcript::Opened,
        },
    };

    /// Whether the signature circuit accepts this witness: the key and `R`
    /// lie on the curve, `r < n`, and the last accumulated point is zero.
    fn signature_accepted(
        f: &P256Field,
        curve: &Secp256r1<P256Field>,
        given: &Given<P256Element>,
        derived: &Derived<P256Element>,
        r: &RuntimeNat<4>,
    ) -> bool {
        let on_curve = |(x, y): &(P256Element, P256Element)| {
            f.mulf(y, y) == f.addf(&f.mulf(&f.addf(&f.mulf(x, x), curve.a()), x), curve.b())
        };
        let (ax, _, az) = &derived.slicing.round[0];
        on_curve(&given.pkxy)
            && on_curve(&given.rxy)
            && *r < curve.order()
            && f.is_zero(ax)
            && f.is_zero(az)
    }

    /// Proves one presentation.
    pub fn prove(
        c: &Circuits,
        statement: &Statement,
        credential: &Credential,
        client: &ClientSecret,
        rng: &mut impl PrivateRandom,
    ) -> Result<Vec<u8>, String> {
        let p256 = P256Field::new();
        let gf2 = Gf2_128Field::new();
        let points = anchor_points(statement, &p256)?;
        check_client(statement, client)?;
        let index = statement
            .anchors
            .iter()
            .position(|a| *a == credential.public_key)
            .ok_or("the credential's issuer is not in the Anchor set")?;
        if credential.signature.len() != SIGNATURE_BYTES {
            return Err("ECDSA signature is not r || s".into());
        }
        let signed = signed_message(&credential.mso)?;
        let digest: [u8; 32] = Sha256::digest(&signed).into();

        // Signature witness: the digest and index bits, R and its lookup
        // indices, then the prover's inverses and points.
        let q256 = Q256Field::new();
        let curve = Secp256r1::new(&p256);
        let e = RuntimeNat::<4>::from_bytes_be(&digest);
        let r = RuntimeNat::<4>::from_bytes_be(&credential.signature[..32]);
        let s = RuntimeNat::<4>::from_bytes_be(&credential.signature[32..]);
        let (given, derived) = try_witness(&curve, &points[index], &e, &r, &s, &p256, &q256)
            .map_err(|e| format!("ECDSA witness: {e}"))?;
        if !signature_accepted(&p256, &curve, &given, &derived, &r) {
            return Err("the issuer signature does not verify".into());
        }
        let mut digest_bits = Vec::new();
        push_bytes(&mut digest_bits, &digest.iter().rev().copied().collect::<Vec<_>>());
        let bit = |b: bool| if b { p256.one() } else { p256.zero() };
        let mut witness_signature: Vec<P256Element> = digest_bits.iter().map(|&b| bit(b)).collect();
        witness_signature.extend((0..ANCHOR_INDEX_BITS).map(|i| bit(index >> i & 1 == 1)));
        given.for_each_signature(|x| witness_signature.push(*x));
        derived.for_each(|x| witness_signature.push(*x));

        // Hash witness, in the hash circuit's allocation order.
        let mut witness_hash = digest_bits;
        let padded = crate::circuits::sha256msg::given(&signed, K_MAX_SHA_BLOCKS)?;
        push_bytes(&mut witness_hash, &padded.padded_preimage);
        push_uint(&mut witness_hash, signed.len() as u64, K_HASH_INDEX_BITS);
        push_uint(&mut witness_hash, padded.nblocks as u64, 8);
        push_witness(&mut witness_hash, statement, credential, client, MSO_OFFSET)?;
        push_sha(&mut witness_hash, &signed, K_MAX_SHA_BLOCKS)?;

        let (public_hash, public_signature) = public_inputs(&points, statement);
        with_domains(&gf2, &p256, |domains| {
            let composition = composition(c, domains)?;
            let statement = composition.statement(
                Identity(context(statement)),
                &public_hash,
                &public_signature,
            )?;
            let (body, transcript) = compose::ComposedStatement::prove(
                Opened::new(&statement),
                witness_hash,
                witness_signature,
                rng,
            )?;
            Ok(MdocProof { body }
                .write(statement.geometry(), &gf2, &p256, transcript)?
                .into_bytes())
        })
    }
}

cfg_verifier! {
    /// Verifies one presentation. The Moderator must also reject nullifiers
    /// it has already seen.
    pub fn verify(c: &Circuits, statement: &Statement, proof: &[u8]) -> Result<(), String> {
        use crate::{mdoc::v2::proto::MdocProof, runtime::v2::transcript::Opened};
        let p256 = P256Field::new();
        let gf2 = Gf2_128Field::new();
        let points = anchor_points(statement, &p256)?;
        let (public_hash, public_signature) = public_inputs(&points, statement);
        with_domains(&gf2, &p256, |domains| {
            let composition = composition(c, domains)?;
            let statement = composition.statement(
                Identity(context(statement)),
                &public_hash,
                &public_signature,
            )?;
            let mut session = Opened::new(&statement);
            let decoded = MdocProof::read(proof, &session.geometry(), &gf2, &p256)?;
            compose::ComposedStatement::reduce_and_authenticate(session, decoded)?
                .check_seal()
                .map(|_| ())
                .map_err(|e| e.to_string())
        })
    }
}
