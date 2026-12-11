// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

//! Normalizes website origins before hashing them for nullifier derivation.

use crate::error::{Error, Result};

/// Normalizes an HTTP or HTTPS origin.
pub fn canonicalize(raw_origin: &str) -> Result<String> {
    let (scheme, rest) = raw_origin.split_once("://").ok_or_else(|| {
        Error::msg(format!(
            "malformed origin {raw_origin:?}: expected scheme://host"
        ))
    })?;
    if scheme.is_empty() {
        return Err(Error::msg("origin must have a non-empty scheme"));
    }

    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let remainder = &rest[authority_end..];

    if authority.contains('@') {
        return Err(Error::msg("origin must not contain userinfo"));
    }
    if authority.is_empty() {
        return Err(Error::msg("origin must contain a host"));
    }
    if !remainder.is_empty() && remainder != "/" {
        return Err(match remainder.as_bytes()[0] {
            b'/' => Error::msg("origin must not contain a path"),
            b'?' => Error::msg("origin must not contain a query"),
            _ => Error::msg("origin must not contain a fragment"),
        });
    }

    let scheme = scheme.to_ascii_lowercase();
    let (host, port) = split_host_port(authority)?;
    let host = host.to_ascii_lowercase();
    validate_ascii_host(&host)?;

    match scheme.as_str() {
        "https" | "http" => {}
        other => {
            return Err(Error::msg(format!(
                "unsupported scheme {other:?}, want http or https"
            )))
        }
    }

    let default_port = if scheme == "http" { "80" } else { "443" };
    let mut out = format!("{scheme}://{host}");
    if let Some(port) = port {
        let port = port
            .parse::<u16>()
            .expect("validated by split_host_port")
            .to_string();
        if port != default_port {
            out.push(':');
            out.push_str(&port);
        }
    }
    Ok(out)
}

/// Splits a host and optional port.
fn split_host_port(hostport: &str) -> Result<(String, Option<String>)> {
    if !hostport.contains(':') {
        return Ok((hostport.to_string(), None));
    }
    if let Some(rest) = hostport.strip_prefix('[') {
        let close = rest
            .find(']')
            .ok_or_else(|| Error::msg(format!("malformed IPv6 host {hostport:?}")))?;
        let host = &rest[..close];
        let after = &rest[close + 1..];
        if after.is_empty() {
            return Ok((format!("[{host}]"), None));
        }
        let port = after
            .strip_prefix(':')
            .ok_or_else(|| Error::msg(format!("malformed host:port {hostport:?}")))?;
        validate_port(port)?;
        return Ok((format!("[{host}]"), Some(port.to_string())));
    }
    if hostport.matches(':').count() > 1 {
        return Err(Error::msg(format!(
            "ambiguous host:port {hostport:?} (bracket IPv6 literals, e.g. \"[::1]\")"
        )));
    }
    let (host, port) = hostport.split_once(':').expect("checked above");
    validate_port(port)?;
    Ok((host.to_string(), Some(port.to_string())))
}

fn validate_port(port: &str) -> Result<()> {
    let valid = !port.is_empty()
        && port.bytes().all(|b| b.is_ascii_digit())
        && port.parse::<u32>().is_ok_and(|p| p <= 65535);
    if valid {
        Ok(())
    } else {
        Err(Error::msg(format!("malformed port {port:?}")))
    }
}

fn validate_ascii_host(host: &str) -> Result<()> {
    if let Some(inner) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return inner
            .parse::<std::net::Ipv6Addr>()
            .map(|_| ())
            .map_err(|_| Error::msg(format!("malformed IPv6 host {host:?}")));
    }
    if host.is_empty() {
        return Err(Error::msg("empty host"));
    }
    if !host.is_ascii() {
        return Err(Error::msg(format!(
            "non-ASCII host {host:?} not supported (punycode conversion deferred)"
        )));
    }
    Ok(())
}
