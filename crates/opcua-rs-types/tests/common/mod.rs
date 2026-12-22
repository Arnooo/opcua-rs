//! Shared test helpers.

#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

pub mod packets;

use std::fmt::Debug;

use opcua_rs_types::{BinaryDecode, BinaryEncode, DecodingOptions, decode_from_slice, encode_to_vec};

/// Parse a hex string, ignoring whitespace.
pub fn hex(s: &str) -> Vec<u8> {
    let digits: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    assert_eq!(digits.len() & 1, 0, "odd hex length");
    digits
        .chunks(2)
        .map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap())
        .collect()
}

/// Parse a node-opcua `makeBufferFromTrace` dump: `00000000: 4f 50 ...    ascii` (32 bytes
/// per line) or `0000   4d 53 ...  ascii` (16 bytes per line).
pub fn from_trace(s: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for line in s.lines() {
        let mut tokens = line.split_whitespace();
        let Some(offset) = tokens.next() else { continue };
        let per_line = if offset.ends_with(':') { 32 } else { 16 };
        let bytes: Vec<u8> = tokens
            .take(per_line)
            .take_while(|t| t.len() == 2 && t.bytes().all(|b| b.is_ascii_hexdigit()))
            .map(|t| u8::from_str_radix(t, 16).unwrap())
            .collect();
        out.extend(bytes);
    }
    out
}

/// Encode, check `byte_len`, decode and compare; returns the bytes.
pub fn round_trip<T: BinaryEncode + BinaryDecode + PartialEq + Debug>(v: &T) -> Vec<u8> {
    let bytes = encode_to_vec(v).unwrap();
    assert_eq!(bytes.len(), v.byte_len(), "byte_len mismatch for {v:?}");
    let back: T = decode_from_slice(&bytes, &DecodingOptions::default()).unwrap();
    assert_eq!(&back, v);
    bytes
}

/// Round trip and compare with expected bytes.
pub fn check<T: BinaryEncode + BinaryDecode + PartialEq + Debug>(v: &T, expected: &[u8]) {
    assert_eq!(round_trip(v), expected, "encoding of {v:?}");
}

/// Decode with default options.
pub fn decode<T: BinaryDecode>(bytes: &[u8]) -> Result<T, opcua_rs_types::EncodingError> {
    decode_from_slice(bytes, &DecodingOptions::default())
}
