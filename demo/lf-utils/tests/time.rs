// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

use lf_credential::time::{format_rfc3339_utc, parse_rfc3339_utc};

#[test]
fn epoch_round_trips() {
    assert_eq!(format_rfc3339_utc(0), "1970-01-01T00:00:00Z");
    assert_eq!(parse_rfc3339_utc("1970-01-01T00:00:00Z").unwrap(), 0);
}

#[test]
fn example_dates_round_trip() {
    for value in [
        "2026-01-01T00:00:00Z",
        "2027-01-01T00:00:00Z",
        "2026-07-24T12:34:56Z",
    ] {
        assert_eq!(format_rfc3339_utc(parse_rfc3339_utc(value).unwrap()), value);
    }
}

#[test]
fn leap_day_round_trips() {
    assert_eq!(
        parse_rfc3339_utc("2000-02-29T00:00:00Z").unwrap() + 86_400,
        parse_rfc3339_utc("2000-03-01T00:00:00Z").unwrap()
    );
    assert!(parse_rfc3339_utc("1900-02-29T00:00:00Z").is_err());
    assert!(parse_rfc3339_utc("2100-02-29T00:00:00Z").is_err());
    assert!(parse_rfc3339_utc("2024-02-29T00:00:00Z").is_ok());
}

#[test]
fn rejects_malformed_input() {
    for value in [
        "",
        "not a timestamp",
        "2026-01-01T00:00:00",
        "2026-01-01T00:00:00+02:00",
        "2026-01-01T00:00:00.5Z",
        "2026-13-01T00:00:00Z",
        "2026-01-32T00:00:00Z",
        "2026-01-01T24:00:00Z",
        "2026-01-01T00:60:00Z",
        "2026-01-01T00:00:60Z",
        "20a6-01-01T00:00:00Z",
    ] {
        assert!(parse_rfc3339_utc(value).is_err(), "accepted {value:?}");
    }
}
