//! Minimal, bounded PEM / base64 / DER helpers.
//!
//! PEM is implemented here (rather than with an external crate) so that decoded private key
//! material always lives in zeroizing buffers.

use zeroize::Zeroizing;

use crate::CryptoError;

/// Maximum size of a PEM / DER input accepted by this crate (1 MiB).
pub(crate) const MAX_INPUT_LEN: usize = 1024 * 1024;

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn b64_value(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Standard base64 encoding with padding.
pub(crate) fn base64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk.first().copied().unwrap_or(0);
        let b1 = chunk.get(1).copied();
        let b2 = chunk.get(2).copied();
        let n = (u32::from(b0) << 16) | (u32::from(b1.unwrap_or(0)) << 8) | u32::from(b2.unwrap_or(0));
        let idx = |shift: u32| -> char {
            let i = ((n >> shift) & 0x3f) as usize;
            B64.get(i).map_or('A', |&c| char::from(c))
        };
        out.push(idx(18));
        out.push(idx(12));
        out.push(if b1.is_some() { idx(6) } else { '=' });
        out.push(if b2.is_some() { idx(0) } else { '=' });
    }
    out
}

/// Strict base64 decoding; whitespace is ignored. The output is zeroized on drop.
pub(crate) fn base64_decode(input: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(Vec::with_capacity(input.len() / 4 * 3));
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let mut padding = 0usize;
    for &c in input {
        if c.is_ascii_whitespace() {
            continue;
        }
        if c == b'=' {
            padding += 1;
            if padding > 2 {
                return None;
            }
            continue;
        }
        if padding > 0 {
            // data after padding
            return None;
        }
        let v = b64_value(c)?;
        acc = ((acc << 6) | u32::from(v)) & 0xffff;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
    }
    // remaining bits must be zero padding bits
    if bits >= 6 || (acc & ((1 << bits) - 1)) != 0 {
        return None;
    }
    Some(out)
}

/// One PEM block.
pub(crate) struct PemBlock {
    pub(crate) label: String,
    pub(crate) contents: Zeroizing<Vec<u8>>,
}

/// Parses all PEM blocks of `input`. Text outside the blocks is ignored.
pub(crate) fn pem_decode_all(input: &[u8]) -> Result<Vec<PemBlock>, &'static str> {
    if input.len() > MAX_INPUT_LEN {
        return Err("PEM input too large");
    }
    let text = std::str::from_utf8(input).map_err(|_| "PEM input is not UTF-8")?;
    let mut blocks = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find("-----BEGIN ") {
        let after_begin = rest.get(start + 11..).ok_or("truncated PEM")?;
        let label_end = after_begin.find("-----").ok_or("malformed PEM header")?;
        let label = after_begin.get(..label_end).ok_or("malformed PEM header")?;
        let body_and_rest = after_begin.get(label_end + 5..).ok_or("truncated PEM")?;
        let end_marker = format!("-----END {label}-----");
        let end = body_and_rest.find(&end_marker).ok_or("missing PEM footer")?;
        let body = body_and_rest.get(..end).ok_or("truncated PEM")?;
        if body.contains(':') {
            // RFC 1421 headers (e.g. Proc-Type: 4,ENCRYPTED) are not supported
            return Err("encrypted or legacy PEM with headers is not supported");
        }
        let contents = base64_decode(body.as_bytes()).ok_or("invalid base64 in PEM")?;
        blocks.push(PemBlock {
            label: label.to_owned(),
            contents,
        });
        rest = body_and_rest
            .get(end + end_marker.len()..)
            .ok_or("truncated PEM")?;
    }
    Ok(blocks)
}

/// Encodes `data` as a PEM block with 64 character lines.
pub(crate) fn pem_encode(label: &str, data: &[u8]) -> Zeroizing<String> {
    let b64 = Zeroizing::new(base64_encode(data));
    let mut out = Zeroizing::new(String::with_capacity(b64.len() + b64.len() / 64 + 64));
    out.push_str("-----BEGIN ");
    out.push_str(label);
    out.push_str("-----\n");
    let bytes = b64.as_bytes();
    for line in bytes.chunks(64) {
        // base64 output is ASCII
        out.push_str(std::str::from_utf8(line).unwrap_or(""));
        out.push('\n');
    }
    out.push_str("-----END ");
    out.push_str(label);
    out.push_str("-----\n");
    out
}

/// A DER TLV: (tag, content, remaining input).
pub(crate) fn der_read_tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8]), CryptoError> {
    let err = CryptoError::InvalidKey("malformed DER");
    let (&tag, rest) = input
        .split_first()
        .ok_or(CryptoError::InvalidKey("malformed DER"))?;
    let (&first, rest) = rest
        .split_first()
        .ok_or(CryptoError::InvalidKey("malformed DER"))?;
    let (len, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 4 {
            return Err(err);
        }
        let (len_bytes, rest) = rest
            .split_at_checked(n)
            .ok_or(CryptoError::InvalidKey("malformed DER"))?;
        let mut len = 0usize;
        for &b in len_bytes {
            len = (len << 8) | usize::from(b);
        }
        (len, rest)
    };
    let (content, rest) = rest.split_at_checked(len).ok_or(err)?;
    Ok((tag, content, rest))
}

/// Extracts the PKCS#1 `RSAPrivateKey` from a PKCS#8 `PrivateKeyInfo` (RFC 5208).
pub(crate) fn pkcs8_to_pkcs1(pkcs8: &[u8]) -> Result<&[u8], CryptoError> {
    const RSA_ENCRYPTION_OID: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
    let (tag, seq, _) = der_read_tlv(pkcs8)?;
    if tag != 0x30 {
        return Err(CryptoError::InvalidKey("PKCS#8 is not a SEQUENCE"));
    }
    let (tag, _version, rest) = der_read_tlv(seq)?;
    if tag != 0x02 {
        return Err(CryptoError::InvalidKey("PKCS#8 version missing"));
    }
    let (tag, alg, rest) = der_read_tlv(rest)?;
    if tag != 0x30 {
        return Err(CryptoError::InvalidKey("PKCS#8 algorithm missing"));
    }
    let (tag, oid, _) = der_read_tlv(alg)?;
    if tag != 0x06 || oid != RSA_ENCRYPTION_OID {
        return Err(CryptoError::InvalidKey("not an RSA key"));
    }
    let (tag, key, _) = der_read_tlv(rest)?;
    if tag != 0x04 {
        return Err(CryptoError::InvalidKey("PKCS#8 private key missing"));
    }
    Ok(key)
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation
)]
mod tests {
    use super::*;

    #[test]
    fn base64_round_trip() {
        for len in 0..40 {
            let data: Vec<u8> = (0..len).map(|i| (i * 37 + 11) as u8).collect();
            let enc = base64_encode(&data);
            assert_eq!(&*base64_decode(enc.as_bytes()).unwrap(), &data);
        }
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert!(base64_decode(b"Zm9=v").is_none());
        assert!(base64_decode(b"Zm9v!").is_none());
        assert!(base64_decode(b"Zm9===").is_none());
    }

    #[test]
    fn pem_round_trip() {
        let data: Vec<u8> = (0..200u8).collect();
        let pem = pem_encode("CERTIFICATE", &data);
        let blocks = pem_decode_all(pem.as_bytes()).unwrap();
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0].label, "CERTIFICATE");
        assert_eq!(&*blocks[0].contents, &data);
        assert!(pem_decode_all(b"-----BEGIN X-----\nAAAA\n").is_err());
    }

    #[test]
    fn der_rejects_truncated() {
        assert!(der_read_tlv(&[0x30]).is_err());
        assert!(der_read_tlv(&[0x30, 0x05, 0x00]).is_err());
        assert!(der_read_tlv(&[0x30, 0x85, 1, 1, 1, 1, 1]).is_err());
        let (t, c, r) = der_read_tlv(&[0x04, 0x01, 0xaa, 0xbb]).unwrap();
        assert_eq!((t, c, r), (0x04, &[0xaa][..], &[0xbb][..]));
    }
}
