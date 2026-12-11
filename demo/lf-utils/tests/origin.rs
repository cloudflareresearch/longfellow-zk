// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

use lf_credential::origin::canonicalize;
#[test]
fn valid_origins_canonicalize_as_expected() {
    let cases = [
        ("https://Example.COM", "https://example.com"),
        ("https://sub.example.com", "https://sub.example.com"),
        ("https://example.com:443", "https://example.com"),
        ("https://example.com:8443", "https://example.com:8443"),
        ("http://example.com", "http://example.com"),
        ("http://localhost:8080", "http://localhost:8080"),
        ("http://localhost:80", "http://localhost"),
        ("http://127.0.0.1:9000", "http://127.0.0.1:9000"),
        ("http://[::1]:9000", "http://[::1]:9000"),
    ];
    for (input, want) in cases {
        match canonicalize(input) {
            Ok(got) => assert_eq!(got, want, "canonicalize({input:?})"),
            Err(e) => {
                panic!("canonicalize({input:?}) unexpectedly failed: {e}")
            }
        }
    }
}

#[test]
fn invalid_origins_are_rejected() {
    let cases = [
        ("path", "https://example.com/path"),
        ("query", "https://example.com/?x=1"),
        ("fragment", "https://example.com/#frag"),
        ("userinfo", "https://user:pass@example.com"),
        ("ftp scheme", "ftp://example.com"),
        ("non-ASCII host", "https://ex\u{e4}mple.com"),
        ("malformed", "not a url"),
        ("empty host", "https:///path"),
    ];
    for (name, input) in cases {
        assert!(
            canonicalize(input).is_err(),
            "{name}: canonicalize({input:?}) unexpectedly succeeded"
        );
    }
}

#[test]
fn canonicalization_is_idempotent() {
    let first = canonicalize("https://Example.COM:443").unwrap();
    let second = canonicalize(&first).unwrap();
    assert_eq!(first, second);
}

#[test]
fn rejects_unbracketed_ipv6_host() {
    assert!(canonicalize("https://::1").is_err());
}
