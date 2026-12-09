// SPDX-License-Identifier: Apache-2.0

//! Credential, Client secrets and the witness parts shared by both
//! instantiations.

use crate::{
    mdoc::proto::hash::constants::K_TIMESTAMP_DIGITS,
    mole::proto::{Statement, RATE_BITS},
};

/// The Client's credential.
#[derive(Clone, Debug)]
pub struct Credential {
    /// Issuer public key, kept as a private witness: an ML-DSA public key, or
    /// an uncompressed SEC1 P-256 point.
    pub public_key: Vec<u8>,
    /// Issuer signature on the MSO's COSE `Sig_structure`: an ML-DSA
    /// signature, or `r || s` for ECDSA.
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

/// Public input bits after any scheme-specific ones, in allocation order.
pub(crate) fn public_bits(statement: &Statement) -> Vec<bool> {
    let mut bits = Vec::new();
    push_bytes(&mut bits, &statement.context_hash);
    push_uint(&mut bits, u64::from(statement.rate_limit), RATE_BITS);
    let mut nullifier = statement.nullifier;
    nullifier.reverse();
    push_bytes(&mut bits, &nullifier);
    for &i in &K_TIMESTAMP_DIGITS {
        push_bytes(&mut bits, &[statement.now[i]]);
    }
    bits
}

pub(crate) fn push_bytes(out: &mut Vec<bool>, bytes: &[u8]) {
    out.extend(
        bytes
            .iter()
            .flat_map(|&b| (0..8).map(move |i| b >> i & 1 == 1)),
    );
}

pub(crate) fn push_uint(out: &mut Vec<bool>, value: u64, width: usize) {
    out.extend((0..width).map(|i| value >> i & 1 == 1));
}

cfg_prover! {
    use crate::{
        circuits::sha256msg,
        mdoc::proto::{hash::constants::K_HASH_INDEX_BITS, mso_attribute::constants::K_ATTR_INDEX_BITS},
        mole::proto::{commitment_preimage, nullifier, nullifier_preimage, ITEM_BYTES, SHA_BLOCKS},
    };

    pub(crate) fn push_sha(out: &mut Vec<bool>, preimage: &[u8], blocks: usize) -> Result<(), String> {
        let given = sha256msg::given(preimage, blocks)?;
        sha256msg::derived(&given, blocks).for_each(|&w| push_uint(out, u64::from(w), 32));
        Ok(())
    }

    /// Checks the Client secrets against the statement.
    pub(crate) fn check_client(statement: &Statement, client: &ClientSecret) -> Result<(), String> {
        if client.nf_idx >= statement.rate_limit {
            return Err("nf_idx must be below the rate limit".into());
        }
        if nullifier(&client.secret, &statement.context_hash, client.nf_idx) != statement.nullifier {
            return Err("nullifier does not match the Client secret".into());
        }
        Ok(())
    }

    /// Private witness bits after any scheme-specific ones, in allocation
    /// order. `mso_offset` is the MSO's offset in the signed message.
    pub(crate) fn push_witness(
        out: &mut Vec<bool>,
        statement: &Statement,
        credential: &Credential,
        client: &ClientSecret,
        mso_offset: usize,
    ) -> Result<(), String> {
        let o = &credential.offsets;
        for offset in [
            o.doc_type,
            o.valid_from,
            o.valid_until,
            o.value_digests,
            o.namespace,
            o.digest,
        ] {
            push_uint(out, (mso_offset + offset) as u64, K_HASH_INDEX_BITS);
        }
        let (_, _, item) = sha256msg::pad_sha256_message(&credential.item, SHA_BLOCKS)?;
        if item.len() != ITEM_BYTES {
            return Err("secret_com item padding".into());
        }
        push_bytes(out, &item);
        push_uint(out, credential.item.len() as u64, K_ATTR_INDEX_BITS);
        let locator = &credential.item_locator;
        for &v in locator.slot_position.iter().chain(&locator.length) {
            push_uint(out, v as u64, K_ATTR_INDEX_BITS);
        }
        for j in 0..4 {
            push_uint(out, (locator.permutation >> (2 * j) & 3) as u64, 2);
        }
        push_sha(out, &credential.item, SHA_BLOCKS)?;
        push_bytes(out, &client.secret);
        push_bytes(out, &client.opening);
        push_uint(out, u64::from(client.nf_idx), RATE_BITS);
        push_sha(
            out,
            &commitment_preimage(&client.secret, &client.opening),
            SHA_BLOCKS,
        )?;
        push_sha(
            out,
            &nullifier_preimage(&client.secret, &statement.context_hash, client.nf_idx),
            SHA_BLOCKS,
        )
    }
}
