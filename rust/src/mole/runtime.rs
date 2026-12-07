// SPDX-License-Identifier: Apache-2.0

//! Builds witnesses, proves and verifies.

use crate::{
    core::algebra::{AlgebraicField, SupportsU128Conversions},
    mdoc::proto::hash::constants::K_TIMESTAMP_DIGITS,
    mldsa::{proto::MlDsaParams, runtime::hidden::Circuits},
    mole::proto::Statement,
    runtime::algebra::gf2_128::{Gf2_128, Gf2_128Field},
};

/// The Client's credential.
#[derive(Clone, Debug)]
pub struct Credential {
    /// Issuer public key, kept as a private witness.
    pub public_key: Vec<u8>,
    /// Issuer signature on the MSO's COSE `Sig_structure`.
    pub signature: Vec<u8>,
    /// CBOR bytes of the MSO map.
    pub mso: Vec<u8>,
    /// Raw bytes of the secret_com `IssuerSignedItem`.
    pub item: Vec<u8>,
    pub offsets: MsoOffsets,
    pub item_locator: crate::mdoc::cbor::mdoc::FieldLocator,
}

/// Byte offsets, relative to the MSO.
#[derive(Clone, Copy, Debug)]
pub struct MsoOffsets {
    /// Location of the `docType` key.
    pub doc_type: usize,
    /// Location of the `validFrom` key.
    pub valid_from: usize,
    /// Location of the `validUntil` key.
    pub valid_until: usize,
    /// Location of the `valueDigests` key.
    pub value_digests: usize,
    /// Location of the namespace key in `valueDigests`.
    pub namespace: usize,
    /// Location of the item's digest entry.
    pub digest: usize,
}

/// Client secrets.
#[derive(Clone)]
pub struct ClientSecret {
    pub secret: [u8; 32],
    pub opening: [u8; 32],
    pub nf_idx: u32,
}

/// Public inputs after the two permutation points, in allocation order.
pub(crate) fn public_inputs(statement: &Statement) -> Vec<Gf2_128> {
    use crate::mole::proto::CHUNK_BYTES;
    use crate::mole::proto::RATE_BITS;
    let f = Gf2_128Field::new();
    let mut out = Vec::new();
    for a in statement.anchor_entries() {
        for chunk in a.chunks_exact(CHUNK_BYTES) {
            out.push(f.u128_to_element(u128::from_le_bytes(chunk.try_into().unwrap())));
        }
    }
    let mut bits = Vec::new();
    push_bytes(&mut bits, &statement.context_hash);
    push_uint(&mut bits, u64::from(statement.rate_limit), RATE_BITS);
    let mut nullifier = statement.nullifier;
    nullifier.reverse();
    push_bytes(&mut bits, &nullifier);
    for &i in &K_TIMESTAMP_DIGITS {
        push_bytes(&mut bits, &[statement.now[i]]);
    }
    out.extend(bits.into_iter().map(|b| if b { f.one() } else { f.zero() }));
    out
}

fn push_bytes(out: &mut Vec<bool>, bytes: &[u8]) {
    out.extend(
        bytes
            .iter()
            .flat_map(|&b| (0..8).map(move |i| b >> i & 1 == 1)),
    );
}

fn push_uint(out: &mut Vec<bool>, value: u64, width: usize) {
    out.extend((0..width).map(|i| value >> i & 1 == 1));
}

cfg_prover! {
    use crate::{
        circuits::sha256msg,
        mdoc::proto::{hash::constants::K_HASH_INDEX_BITS, mso_attribute::constants::K_ATTR_INDEX_BITS},
        mldsa::{
            proto::BinaryKeccak,
            runtime::{
                hidden,
                reference::{
                    absorb_witness, verify as verify_signature, ConcreteInstance,
                },
            },
        },
        mole::proto::{
            public_key_hash, commitment_preimage, nullifier, nullifier_preimage,
            signed_message, ANCHOR_INDEX_BITS, ITEM_BYTES, MSO_OFFSET, MU_BLOCKS, MU_PREFIX,
            MU_WITNESS_BYTES, RATE_BITS, SHAKE256_RATE, SHA_BLOCKS,
        },
        runtime::random::PrivateRandom,
    };

    fn push_sha(out: &mut Vec<bool>, preimage: &[u8], blocks: usize) -> Result<(), String> {
        let given = sha256msg::given(preimage, blocks)?;
        sha256msg::derived(&given, blocks).for_each(|&w| push_uint(out, u64::from(w), 32));
        Ok(())
    }

    /// Private witness bits, in allocation order.
    fn witness<P: MlDsaParams>(
        statement: &Statement,
        credential: &Credential,
        client: &ClientSecret,
        keccak: BinaryKeccak,
    ) -> Result<Vec<bool>, String> {
        let tr = public_key_hash(&credential.public_key);
        let index = statement
            .anchors
            .iter()
            .position(|a| *a == credential.public_key)
            .ok_or("the credential's issuer is not in the Anchor set")?;
        let signed = signed_message::<P>(&credential.mso)?;

        let mut out = Vec::new();
        push_uint(&mut out, index as u64, ANCHOR_INDEX_BITS);
        push_bytes(&mut out, &tr);
        // tr || 0x00 || 0x00 || M || padding, then zeros.
        let total = MU_PREFIX + signed.len();
        let mut buffer = tr.to_vec();
        buffer.extend([0, 0]);
        buffer.extend(&signed);
        buffer.resize(MU_BLOCKS * SHAKE256_RATE, 0);
        buffer[total] ^= 0x1f;
        buffer[(total / SHAKE256_RATE + 1) * SHAKE256_RATE - 1] ^= 0x80;
        push_bytes(&mut out, &buffer[MU_PREFIX..]);
        push_uint(&mut out, signed.len() as u64, K_HASH_INDEX_BITS);
        out.extend((0..MU_WITNESS_BYTES).map(|i| MU_PREFIX + i >= total));
        out.extend(absorb_witness(&buffer, SHAKE256_RATE).bits_with_keccak(keccak));

        let o = &credential.offsets;
        for offset in [
            o.doc_type,
            o.valid_from,
            o.valid_until,
            o.value_digests,
            o.namespace,
            o.digest,
        ] {
            push_uint(&mut out, (MSO_OFFSET + offset) as u64, K_HASH_INDEX_BITS);
        }
        let (_, _, item) = sha256msg::pad_sha256_message(&credential.item, SHA_BLOCKS)?;
        if item.len() != ITEM_BYTES {
            return Err("secret_com item padding".into());
        }
        push_bytes(&mut out, &item);
        push_uint(&mut out, credential.item.len() as u64, K_ATTR_INDEX_BITS);
        let locator = &credential.item_locator;
        for &v in locator.slot_position.iter().chain(&locator.length) {
            push_uint(&mut out, v as u64, K_ATTR_INDEX_BITS);
        }
        for j in 0..4 {
            push_uint(&mut out, (locator.permutation >> (2 * j) & 3) as u64, 2);
        }
        push_sha(&mut out, &credential.item, SHA_BLOCKS)?;
        push_bytes(&mut out, &client.secret);
        push_bytes(&mut out, &client.opening);
        push_uint(&mut out, u64::from(client.nf_idx), RATE_BITS);
        push_sha(
            &mut out,
            &commitment_preimage(&client.secret, &client.opening),
            SHA_BLOCKS,
        )?;
        push_sha(
            &mut out,
            &nullifier_preimage(&client.secret, &statement.context_hash, client.nf_idx),
            SHA_BLOCKS,
        )?;
        Ok(out)
    }

    /// Proves one presentation.
    pub fn prove<P: MlDsaParams>(
        c: &Circuits,
        statement: &Statement,
        credential: &Credential,
        client: &ClientSecret,
        rng: &mut impl PrivateRandom,
    ) -> Result<Vec<u8>, String> {
        statement.validate::<P>()?;
        if client.nf_idx >= statement.rate_limit {
            return Err("nf_idx must be below the rate limit".into());
        }
        if nullifier(&client.secret, &statement.context_hash, client.nf_idx) != statement.nullifier {
            return Err("nullifier does not match the Client secret".into());
        }
        let signed = signed_message::<P>(&credential.mso)?;
        if !verify_signature::<P>(&credential.public_key, &credential.signature, &signed, &[]) {
            return Err("the issuer signature does not verify".into());
        }
        let instance =
            ConcreteInstance::<P>::new(&credential.public_key, &credential.signature, &signed, &[])
                .ok_or("ML-DSA key or signature does not decode")?;
        let bits = witness::<P>(statement, credential, client, c.keccak)?;
        hidden::prove_with(
            c,
            &credential.public_key,
            &instance,
            &statement.context::<P>(),
            &public_inputs(statement),
            bits,
            rng,
        )
    }
}

cfg_verifier! {
    /// Verifies one presentation. The Moderator must also reject nullifiers
    /// it has already seen.
    pub fn verify<P: MlDsaParams>(
        c: &Circuits,
        statement: &Statement,
        proof: &[u8],
    ) -> Result<(), String> {
        statement.validate::<P>()?;
        crate::mldsa::runtime::hidden::verify_with::<P>(
            c,
            &statement.context::<P>(),
            &public_inputs(statement),
            proof,
        )
    }
}
