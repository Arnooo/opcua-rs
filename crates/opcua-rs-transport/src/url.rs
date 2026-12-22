//! `opc.tcp://` endpoint URL parsing.

use opcua_rs_types::StatusCode;

use crate::limits::MAX_ENDPOINT_URL_LENGTH;
use crate::{TransportError, TransportResult};

/// Default OPC UA TCP port.
pub const DEFAULT_PORT: u16 = 4840;

/// Host and port of an `opc.tcp://host[:port][/path]` URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndpointAddress {
    /// Host name or IP address (IPv6 addresses without the brackets).
    pub host: String,
    /// TCP port (4840 when absent).
    pub port: u16,
}

fn invalid(msg: &str) -> TransportError {
    TransportError::status(StatusCode::BAD_TCP_ENDPOINT_URL_INVALID, msg)
}

/// Parses an `opc.tcp://` URL into host and port. The scheme is case-insensitive; other
/// schemes, empty hosts, invalid ports and URLs longer than 4096 bytes fail with
/// `BadTcpEndpointUrlInvalid`.
pub fn parse_endpoint_url(url: &str) -> TransportResult<EndpointAddress> {
    const SCHEME: &str = "opc.tcp://";
    if url.len() > MAX_ENDPOINT_URL_LENGTH {
        return Err(invalid("endpoint URL too long"));
    }
    let scheme = url
        .get(..SCHEME.len())
        .ok_or_else(|| invalid("not an opc.tcp URL"))?;
    if !scheme.eq_ignore_ascii_case(SCHEME) {
        return Err(invalid("not an opc.tcp URL"));
    }
    let rest = url.get(SCHEME.len()..).unwrap_or_default();
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    // strip user info, if any
    let authority = authority.rsplit('@').next().unwrap_or_default();
    let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
        let (host, after) = v6
            .split_once(']')
            .ok_or_else(|| invalid("unterminated IPv6 address"))?;
        let port = match after {
            "" => None,
            p => Some(p.strip_prefix(':').ok_or_else(|| invalid("invalid port"))?),
        };
        (host, port)
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        }
    };
    if host.is_empty() {
        return Err(invalid("empty host"));
    }
    let port = match port {
        None | Some("") => DEFAULT_PORT,
        Some(p) => p.parse::<u16>().map_err(|_| invalid("invalid port"))?,
    };
    Ok(EndpointAddress {
        host: host.to_owned(),
        port,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn parses() {
        let a = parse_endpoint_url("opc.tcp://localhost:4841/UA/Server").unwrap();
        assert_eq!((a.host.as_str(), a.port), ("localhost", 4841));
        let a = parse_endpoint_url("OPC.TCP://myhost").unwrap();
        assert_eq!((a.host.as_str(), a.port), ("myhost", 4840));
        let a = parse_endpoint_url("opc.tcp://[::1]:48010/x").unwrap();
        assert_eq!((a.host.as_str(), a.port), ("::1", 48010));
        let a = parse_endpoint_url("opc.tcp://10.0.0.1:/").unwrap();
        assert_eq!((a.host.as_str(), a.port), ("10.0.0.1", 4840));
    }

    #[test]
    fn rejects() {
        for u in [
            "http://x:1",
            "opc.tcp://",
            "opc.tcp://:4840",
            "opc.tcp://h:99999",
            "opc.tcp://h:abc",
            "opc.tcp://[::1",
            "opc",
        ] {
            assert_eq!(
                parse_endpoint_url(u).unwrap_err().status_code(),
                StatusCode::BAD_TCP_ENDPOINT_URL_INVALID,
                "{u}"
            );
        }
        let long = format!("opc.tcp://h/{}", "a".repeat(5000));
        assert!(parse_endpoint_url(&long).is_err());
    }
}
