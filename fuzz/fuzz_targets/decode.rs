//! Packet analyser of the command line (`opcua-rs decode`): input formats, then every message.
//!
//! Oracles: the packets cover the input without overlap, the text of the bodies stays within its
//! limit, and nothing printed holds a control character.
#![no_main]

use libfuzzer_sys::fuzz_target;
use opcua_rs_cli::args::Format;
use opcua_rs_cli::decode::{DecodeOptions, decode, parse_input};
use opcua_rs_cli::output::sanitize;

fuzz_target!(|data: &[u8]| {
    let Some((first, rest)) = data.split_first() else {
        return;
    };
    let format = [Format::Raw, Format::Auto, Format::Hex][usize::from(first % 3)];
    let Ok(bytes) = parse_input(rest, format) else {
        return;
    };
    let options = DecodeOptions {
        signature: usize::from(first >> 4) * 4,
        max_body: 5_000,
        headers_only: first & 8 != 0,
    };
    let packets = decode(&bytes, &options);
    let mut end = 0;
    for p in &packets {
        assert_eq!(p.offset, end);
        assert!(p.size > 0);
        end += p.size;
        if let Some(b) = &p.body {
            assert!(b.len() <= 5_000);
        }
        for (_, v) in &p.headers {
            assert!(!sanitize(v).chars().any(char::is_control));
        }
    }
    assert!(end <= bytes.len());
    assert_eq!(packets.is_empty(), bytes.is_empty());
});
