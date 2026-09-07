// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Covers optional COSE_Sign1 tag handling through `parse_mdoc`.

use compile_algebra::CompileNat;
use mdoc_zk_circuits::cbor::{
    append_text_len,
    mdoc::{parse_mdoc, MdocParseError},
};

fn text_field(buf: &mut Vec<u8>, key: &str) {
    append_text_len(buf, key.len());
    buf.extend_from_slice(key.as_bytes());
}

/// Builds `{"documents": [{"issuerSigned": {"issuerAuth": issuer_auth}}]}`,
/// which is enough structure to reach `required_cose_sign1_array` on
/// `issuerAuth` without needing a well-formed MSO, signatures, or device/name
/// space data: `parse_mdoc` fails on that check via `?` before touching any
/// of it.
fn mdoc_with_issuer_auth(issuer_auth: &[u8]) -> Vec<u8> {
    let mut issuer_signed = vec![0xa1]; // map(1)
    text_field(&mut issuer_signed, "issuerAuth");
    issuer_signed.extend_from_slice(issuer_auth);

    let mut doc0 = vec![0xa1]; // map(1)
    text_field(&mut doc0, "issuerSigned");
    doc0.extend_from_slice(&issuer_signed);

    let mut root = vec![0xa1]; // map(1)
    text_field(&mut root, "documents");
    root.push(0x81); // array(1)
    root.extend_from_slice(&doc0);
    root
}

#[test]
fn issuer_auth_tag_18_cose_sign1_is_accepted() {
    // COSE_Sign1 may optionally be wrapped in tag 18 (RFC 8949 / RFC 9052).
    // A tag-18-wrapped 2-element array should unwrap and then fail on the
    // missing payload slot (index 2), proving the tag/array shape itself
    // was accepted rather than rejected as the wrong container type.
    let mut issuer_auth = vec![0xd2]; // tag(18)
    issuer_auth.push(0x82); // array(2)
    issuer_auth.push(0x40); // bytes(0): protected headers
    issuer_auth.push(0x40); // bytes(0): unprotected headers (wrong shape, but map(0) isn't needed here)

    let mdoc = mdoc_with_issuer_auth(&issuer_auth);
    assert!(matches!(
        parse_mdoc::<CompileNat<4>>(&mdoc, &[], ""),
        Err(MdocParseError::MissingField("issuerAuth payload"))
    ));
}

#[test]
fn issuer_auth_wrong_tag_is_rejected() {
    // Tag 6 is neither a bare array nor tag 18, so the COSE_Sign1 shape
    // check must reject it outright instead of, say, reading through any
    // tag's inner value unconditionally.
    let mut issuer_auth = vec![0xc6]; // tag(6)
    issuer_auth.push(0x84); // array(4)
    issuer_auth.extend_from_slice(&[0x40, 0x40, 0x40, 0x40]);

    let mdoc = mdoc_with_issuer_auth(&issuer_auth);
    assert!(matches!(
        parse_mdoc::<CompileNat<4>>(&mdoc, &[], ""),
        Err(MdocParseError::UnexpectedType(
            "documents[0].issuerSigned.issuerAuth"
        ))
    ));
}

#[test]
fn issuer_auth_non_array_non_tag_is_rejected() {
    // A map in place of the COSE_Sign1 array/tag must also be rejected, not
    // just tag mismatches.
    let issuer_auth = vec![0xa0]; // map(0)

    let mdoc = mdoc_with_issuer_auth(&issuer_auth);
    assert!(matches!(
        parse_mdoc::<CompileNat<4>>(&mdoc, &[], ""),
        Err(MdocParseError::UnexpectedType(
            "documents[0].issuerSigned.issuerAuth"
        ))
    ));
}
