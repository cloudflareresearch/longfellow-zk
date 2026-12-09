// SPDX-License-Identifier: Apache-2.0

//! Test fixtures: a credential issuer and deterministic issuer keys for both
//! schemes. Not for production use.

pub mod ecdsa;
pub mod mldsa;

use crate::{
    mdoc::cbor::mdoc::FieldLocator,
    mole::{
        proto::{
            commitment, nullifier, signed_message, Statement, DOC_TYPE, NAMESPACE,
            SECRET_COM_ID, TIMESTAMP_LEN,
        },
        runtime::{ClientSecret, Credential, MsoOffsets},
    },
};

fn cbor_head(major: u8, value: usize) -> Vec<u8> {
    let m = major << 5;
    match value {
        0..=23 => vec![m | value as u8],
        24..=255 => vec![m | 24, value as u8],
        _ => {
            let mut out = vec![m | 25];
            out.extend((value as u16).to_be_bytes());
            out
        }
    }
}

fn text(s: &[u8]) -> Vec<u8> {
    let mut out = cbor_head(3, s.len());
    out.extend_from_slice(s);
    out
}

fn bytes(b: &[u8]) -> Vec<u8> {
    let mut out = cbor_head(2, b.len());
    out.extend_from_slice(b);
    out
}

fn map(entries: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    let mut out = cbor_head(5, entries.len());
    for (k, v) in entries {
        out.extend(k);
        out.extend(v);
    }
    out
}

fn tdate(s: &str) -> Vec<u8> {
    let mut out = vec![0xc0];
    out.extend(text(s.as_bytes()));
    out
}

fn find(haystack: &[u8], needle: &[u8]) -> usize {
    haystack
        .windows(needle.len())
        .position(|w| w == needle)
        .expect("fixture field present")
}

/// A credential and its Client secrets.
pub struct Fixture {
    pub credential: Credential,
    pub client: ClientSecret,
}

/// Issues a credential, valid from 2020 to 2030. `sign` signs the COSE
/// `Sig_structure` that starts with `prefix`.
pub fn issue(
    public_key: Vec<u8>,
    prefix: &[u8],
    sign: impl FnOnce(&[u8]) -> Vec<u8>,
    client: ClientSecret,
) -> Fixture {
    let commitment = commitment(&client.secret, &client.opening);
    let item_map = map(&[
        (text(b"digestID"), vec![0x00]),
        (text(b"random"), bytes(&[0xa5; 16])),
        (text(b"elementIdentifier"), text(SECRET_COM_ID)),
        (text(b"elementValue"), bytes(&commitment)),
    ]);
    let mut item = vec![0xd8, 0x18, 0x58, item_map.len() as u8];
    item.extend(&item_map);
    let digest: [u8; 32] = <sha2::Sha256 as sha2::Digest>::digest(&item).into();
    let mso = map(&[
        (text(b"version"), text(b"1.0")),
        (text(b"digestAlgorithm"), text(b"SHA-256")),
        (text(b"docType"), text(DOC_TYPE)),
        (
            text(b"valueDigests"),
            map(&[(text(NAMESPACE), map(&[(vec![0x00], bytes(&digest))]))]),
        ),
        (
            text(b"deviceKeyInfo"),
            map(&[(
                text(b"deviceKey"),
                map(&[
                    (vec![0x01], vec![0x02]),
                    (vec![0x21], bytes(&[0x11; 32])),
                    (vec![0x22], bytes(&[0x22; 32])),
                ]),
            )]),
        ),
        (
            text(b"validityInfo"),
            map(&[
                (text(b"signed"), tdate("2020-01-01T00:00:00Z")),
                (text(b"validFrom"), tdate("2020-01-01T00:00:00Z")),
                (text(b"validUntil"), tdate("2030-01-01T00:00:00Z")),
            ]),
        ),
    ]);
    let signature = sign(&signed_message(prefix, &mso).expect("fixture MSO fits"));
    // The item's map header 0xa4 is at byte 4, then four fields.
    let fields = [
        text(b"digestID").len() + 1,
        text(b"random").len() + bytes(&[0xa5; 16]).len(),
        text(b"elementIdentifier").len() + text(SECRET_COM_ID).len(),
        text(b"elementValue").len() + bytes(&commitment).len(),
    ];
    let mut slot_position = [5usize; 4];
    for i in 1..4 {
        slot_position[i] = slot_position[i - 1] + fields[i - 1];
    }
    let mut ns = text(NAMESPACE);
    ns.truncate(1);
    let value_digests = find(&mso, &text(b"valueDigests"));
    let credential = Credential {
        public_key,
        signature,
        offsets: MsoOffsets {
            doc_type: find(&mso, &text(b"docType")),
            valid_from: find(&mso, &text(b"validFrom")),
            valid_until: find(&mso, &text(b"validUntil")),
            value_digests,
            namespace: value_digests + find(&mso[value_digests..], &text(NAMESPACE)),
            digest: find(&mso, &bytes(&digest)),
        },
        item,
        item_locator: FieldLocator {
            slot_position,
            length: fields,
            permutation: 0b11_10_01_00,
        },
        mso,
    };
    Fixture { credential, client }
}


/// The test Client.
pub fn client() -> ClientSecret {
    ClientSecret {
        secret: std::array::from_fn(|i| 0x10 + i as u8),
        opening: std::array::from_fn(|i| 0x20 + i as u8),
        nf_idx: 0,
    }
}

/// A statement for `fixture` with the given Anchors.
pub fn statement(anchors: Vec<Vec<u8>>, fixture: &Fixture) -> Statement {
    let context_hash = std::array::from_fn(|i| 0x30 + i as u8);
    let now: [u8; TIMESTAMP_LEN] = *b"2026-12-07T12:00:00Z";
    Statement {
        anchors,
        context_hash,
        rate_limit: 1,
        nullifier: nullifier(&fixture.client.secret, &context_hash, 0),
        now,
        challenge: [0xab; 32],
    }
}

/// Anchor keys, a credential and a statement. The last Anchor issues the
/// credential.
pub struct Presentation<K> {
    pub keys: Vec<K>,
    pub fixture: Fixture,
    pub statement: Statement,
}
