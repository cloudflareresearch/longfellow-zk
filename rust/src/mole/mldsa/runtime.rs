// SPDX-License-Identifier: Apache-2.0

//! Builds witnesses, proves and verifies.

use crate::{
    core::algebra::{AlgebraicField, SupportsU128Conversions},
    mldsa::{proto::MlDsaParams, runtime::hidden::Circuits},
    mole::{
        mldsa::proto::{anchor_entries, context, validate, CHUNK_BYTES},
        proto::Statement,
        runtime::public_bits,
    },
    runtime::algebra::gf2_128::{Gf2_128, Gf2_128Field},
};

/// Public inputs after the two permutation points, in allocation order.
pub(crate) fn public_inputs(statement: &Statement) -> Vec<Gf2_128> {
    let f = Gf2_128Field::new();
    let mut out = Vec::new();
    for a in anchor_entries(statement) {
        for chunk in a.chunks_exact(CHUNK_BYTES) {
            out.push(f.u128_to_element(u128::from_le_bytes(chunk.try_into().unwrap())));
        }
    }
    out.extend(
        public_bits(statement)
            .into_iter()
            .map(|b| if b { f.one() } else { f.zero() }),
    );
    out
}

cfg_prover! {
    use crate::{
        mdoc::proto::hash::constants::K_HASH_INDEX_BITS,
        mldsa::{
            proto::BinaryKeccak,
            runtime::{
                hidden,
                reference::{absorb_witness, verify as verify_signature, ConcreteInstance},
            },
        },
        mole::{
            mldsa::proto::{
                public_key_hash, signed_message, MSO_OFFSET, MU_BLOCKS, MU_PREFIX,
                MU_WITNESS_BYTES, SHAKE256_RATE,
            },
            proto::ANCHOR_INDEX_BITS,
            runtime::{check_client, push_bytes, push_uint, push_witness, ClientSecret, Credential},
        },
        runtime::random::PrivateRandom,
    };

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
        push_witness(&mut out, statement, credential, client, MSO_OFFSET)?;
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
        validate::<P>(statement)?;
        check_client(statement, client)?;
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
            &context::<P>(statement),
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
        validate::<P>(statement)?;
        crate::mldsa::runtime::hidden::verify_with::<P>(
            c,
            &context::<P>(statement),
            &public_inputs(statement),
            proof,
        )
    }
}
