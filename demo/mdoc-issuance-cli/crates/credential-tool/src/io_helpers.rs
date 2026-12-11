// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

//! Shared file and JSON helpers.

use serde::de::DeserializeOwned;
use serde::Serialize;
use std::path::Path;

/// Writes a file without overwriting it unless `force` is set.
pub fn write_file(path: &str, data: &[u8], mode: u32, force: bool) -> Result<(), String> {
    if !force && Path::new(path).exists() {
        return Err(format!("{path} already exists (use -force to overwrite)"));
    }
    std::fs::write(path, data).map_err(|e| format!("write {path}: {e}"))?;
    set_mode(path, mode)?;
    Ok(())
}

#[cfg(unix)]
fn set_mode(path: &str, mode: u32) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .map_err(|e| format!("chmod {path}: {e}"))
}

#[cfg(not(unix))]
fn set_mode(_path: &str, _mode: u32) -> Result<(), String> {
    Ok(())
}

pub fn write_json<T: Serialize>(
    path: &str,
    value: &T,
    mode: u32,
    force: bool,
) -> Result<(), String> {
    let mut data =
        serde_json::to_vec_pretty(value).map_err(|e| format!("encode JSON for {path}: {e}"))?;
    data.push(b'\n');
    write_file(path, &data, mode, force)
}

/// Reads JSON from a file.
pub fn read_json<T: DeserializeOwned>(path: &str) -> Result<T, String> {
    let data = std::fs::read_to_string(path).map_err(|e| format!("read {path}: {e}"))?;
    serde_json::from_str(&data).map_err(|e| format!("parse {path} as JSON: {e}"))
}

/// Parses a required timestamp field.
pub fn parse_rfc3339_field(
    s: &str,
    field: &str,
) -> Result<lf_credential::time::UnixSeconds, String> {
    if s.is_empty() {
        return Err(format!("{field} is required"));
    }
    lf_credential::time::parse_rfc3339_utc(s).map_err(|e| format!("{field} {s:?}: {e}"))
}

/// Reports whether two paths resolve to the same location.
pub fn same_path(a: &str, b: &str) -> Result<bool, String> {
    let abs_a = std::path::absolute(a).map_err(|e| format!("resolve path {a}: {e}"))?;
    let abs_b = std::path::absolute(b).map_err(|e| format!("resolve path {b}: {e}"))?;
    Ok(abs_a == abs_b)
}
