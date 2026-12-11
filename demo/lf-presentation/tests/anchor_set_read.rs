// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

//! Anchor-set file parsing tests.

use lf_credential::keys::{generate_issuer_key, marshal_public_key_pem};
use p256::ecdsa::VerifyingKey;
use std::path::PathBuf;

fn temp_file(name: &str, contents: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "longfellow_demo_anchor_set_read_test_{}_{}_{name}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::write(&path, contents).expect("write temp anchor_set file");
    path
}

fn fresh_public_key_pem() -> String {
    let signing_key = generate_issuer_key().expect("generate test key");
    marshal_public_key_pem(&VerifyingKey::from(&signing_key)).expect("marshal public key pem")
}

#[test]
fn read_rejects_a_file_with_no_pem_blocks() {
    let path = temp_file("no_blocks", "just some text\nno keys here\n");
    let result = longfellow_demo::anchor_set::read(&path);
    let _ = std::fs::remove_file(&path);
    assert!(matches!(result, Err(longfellow_demo::Error::Message(_))));
}

#[test]
fn read_rejects_the_whole_file_when_one_of_several_blocks_is_malformed() {
    let key_a = fresh_public_key_pem();
    let key_b = fresh_public_key_pem();
    let malformed_block = "-----BEGIN PUBLIC KEY-----\nnot a valid key\n-----END PUBLIC KEY-----\n";
    let combined = format!("{key_a}\n{malformed_block}\n{key_b}\n");
    let path = temp_file("mixed_valid_and_malformed", &combined);
    let result = longfellow_demo::anchor_set::read(&path);
    let _ = std::fs::remove_file(&path);
    assert!(result.is_err());
}
