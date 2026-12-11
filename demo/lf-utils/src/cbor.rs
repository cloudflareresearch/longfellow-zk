// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

//! CBOR encoding and decoding helpers.

use crate::error::{Error, Result};
use ciborium::Value;

/// Serializes a CBOR value.
pub fn encode(value: &Value) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    ciborium::into_writer(value, &mut buf).map_err(|e| Error::msg(format!("encode CBOR: {e}")))?;
    Ok(buf)
}

/// Decodes one definite-length CBOR item with no duplicate keys or trailing bytes.
pub fn decode_exact(data: &[u8]) -> Result<Value> {
    reject_indefinite_length(data)?;

    let mut cursor = std::io::Cursor::new(data);
    let value: Value = ciborium::from_reader(&mut cursor)
        .map_err(|e| Error::msg(format!("malformed CBOR: {e}")))?;
    let consumed = cursor.position() as usize;
    if consumed != data.len() {
        return Err(Error::msg(format!(
            "{} trailing byte(s) after a well-formed CBOR item",
            data.len() - consumed
        )));
    }
    reject_duplicate_keys(&value)?;
    Ok(value)
}

/// Reject nesting deeper than this before decoding.
const MAX_SCAN_DEPTH: u32 = 32;

enum ScanOutcome {
    FoundIndefinite,
    Inconclusive,
}

/// Rejects indefinite-length items before decoding erases their encoding form.
fn reject_indefinite_length(data: &[u8]) -> Result<()> {
    match scan_item(data, 0, 0) {
        Err(ScanOutcome::FoundIndefinite) => Err(Error::msg(
            "indefinite-length CBOR item is not permitted in this profile",
        )),
        Ok(_) | Err(ScanOutcome::Inconclusive) => Ok(()),
    }
}

/// Scans one CBOR item without allocating from encoded lengths.
fn scan_item(data: &[u8], pos: usize, depth: u32) -> std::result::Result<usize, ScanOutcome> {
    if depth > MAX_SCAN_DEPTH {
        return Err(ScanOutcome::FoundIndefinite);
    }
    let initial = *data.get(pos).ok_or(ScanOutcome::Inconclusive)?;
    let major = initial >> 5;
    let info = initial & 0x1F;

    if (2..=5).contains(&major) && info == 31 {
        return Err(ScanOutcome::FoundIndefinite);
    }

    let get = |range: std::ops::Range<usize>| data.get(range).ok_or(ScanOutcome::Inconclusive);
    let (argument, header_len): (u64, usize) = match info {
        0..=23 => (info as u64, 1),
        24 => (get(pos + 1..pos + 2)?[0] as u64, 2),
        25 => (
            u16::from_be_bytes(get(pos + 1..pos + 3)?.try_into().unwrap()) as u64,
            3,
        ),
        26 => (
            u32::from_be_bytes(get(pos + 1..pos + 5)?.try_into().unwrap()) as u64,
            5,
        ),
        27 => (
            u64::from_be_bytes(get(pos + 1..pos + 9)?.try_into().unwrap()),
            9,
        ),
        _ => return Err(ScanOutcome::Inconclusive),
    };

    let mut next = pos
        .checked_add(header_len)
        .ok_or(ScanOutcome::Inconclusive)?;
    match major {
        0 | 1 | 7 => {}
        2 | 3 => {
            let len = usize::try_from(argument).map_err(|_| ScanOutcome::Inconclusive)?;
            next = next.checked_add(len).ok_or(ScanOutcome::Inconclusive)?;
            if next > data.len() {
                return Err(ScanOutcome::Inconclusive);
            }
        }
        4 => {
            for _ in 0..argument {
                next = scan_item(data, next, depth + 1)?;
            }
        }
        5 => {
            for _ in 0..argument {
                next = scan_item(data, next, depth + 1)?;
                next = scan_item(data, next, depth + 1)?;
            }
        }
        6 => next = scan_item(data, next, depth + 1)?,
        _ => unreachable!("major is initial >> 5, a 3-bit field"),
    }
    Ok(next)
}

fn reject_duplicate_keys(value: &Value) -> Result<()> {
    match value {
        Value::Map(pairs) => {
            for i in 0..pairs.len() {
                for j in (i + 1)..pairs.len() {
                    if pairs[i].0 == pairs[j].0 {
                        return Err(Error::msg(format!("duplicate map key {:?}", pairs[i].0)));
                    }
                }
            }
            for (k, v) in pairs {
                reject_duplicate_keys(k)?;
                reject_duplicate_keys(v)?;
            }
            Ok(())
        }
        Value::Array(items) => items.iter().try_for_each(reject_duplicate_keys),
        Value::Tag(_, inner) => reject_duplicate_keys(inner),
        _ => Ok(()),
    }
}

/// Builds a map ordered by encoded key length, then encoded key bytes.
pub fn canonical_map(pairs: Vec<(Value, Value)>) -> Result<Value> {
    let mut keyed = pairs
        .into_iter()
        .map(|(k, v)| Ok((encode(&k)?, k, v)))
        .collect::<Result<Vec<_>>>()?;
    keyed.sort_by(|(ea, ..), (eb, ..)| ea.len().cmp(&eb.len()).then_with(|| ea.cmp(eb)));
    Ok(Value::Map(
        keyed.into_iter().map(|(_, k, v)| (k, v)).collect(),
    ))
}

/// Wraps encoded CBOR in tag 24.
pub fn tag24(content: Vec<u8>) -> Value {
    Value::Tag(24, Box::new(Value::Bytes(content)))
}

/// Looks up a key in a CBOR map.
pub fn map_get<'a>(value: &'a Value, key: &Value) -> Result<&'a Value> {
    match value {
        Value::Map(pairs) => pairs
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v)
            .ok_or_else(|| Error::msg(format!("map has no entry for key {key:?}"))),
        other => Err(Error::msg(format!("expected a CBOR map, got {other:?}"))),
    }
}

/// Looks up a text key in a CBOR map.
pub fn map_get_text<'a>(value: &'a Value, key: &str) -> Result<&'a Value> {
    map_get(value, &Value::from(key))
}

/// Extracts bytes from a tag-24 CBOR value.
pub fn untag24(value: &Value) -> Result<Vec<u8>> {
    match value {
        Value::Tag(24, inner) => match inner.as_ref() {
            Value::Bytes(content) => Ok(content.clone()),
            other => Err(Error::msg(format!(
                "tag(24) content is not a byte string: {other:?}"
            ))),
        },
        Value::Tag(n, _) => Err(Error::msg(format!(
            "tag number {n}, want 24 (encoded CBOR data item)"
        ))),
        other => Err(Error::msg(format!("not a CBOR tagged value: {other:?}"))),
    }
}
