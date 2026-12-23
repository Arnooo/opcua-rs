//! (b) Variant / DataValue / ExtensionObject / DiagnosticInfo (and the other recursive or
//! length-prefixed built-ins) with a round-trip oracle. The first byte selects the type and
//! the limits (default or deliberately small).
#![no_main]

use libfuzzer_sys::fuzz_target;
use opcua_rs_fuzz::check_round_trip;
use opcua_rs_types::{
    BinaryDecode, BinaryEncode, DataValue, DecodingOptions, DiagnosticInfo, ExpandedNodeId, ExtensionObject,
    LocalizedText, NodeId, QualifiedName, Variant, decode_from_slice,
};

fn run<T: BinaryEncode + BinaryDecode>(data: &[u8], opts: &DecodingOptions) {
    if let Ok(v) = decode_from_slice::<T>(data, opts) {
        check_round_trip(&v, opts);
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&selector, rest)) = data.split_first() else {
        return;
    };
    let default = DecodingOptions::default();
    // small limits exercise the limit checks themselves
    let small = DecodingOptions {
        max_string_length: 64,
        max_byte_string_length: 256,
        max_array_length: 32,
        max_message_size: 4096,
        max_recursion_depth: 4,
        max_decoded_memory: 64 * 1024,
        ..Default::default()
    };
    let opts = if selector & 0x80 != 0 { &small } else { &default };
    match selector & 0x7F {
        0 => run::<Variant>(rest, opts),
        1 => run::<DataValue>(rest, opts),
        2 => run::<ExtensionObject>(rest, opts),
        3 => run::<DiagnosticInfo>(rest, opts),
        4 => run::<NodeId>(rest, opts),
        5 => run::<ExpandedNodeId>(rest, opts),
        6 => run::<LocalizedText>(rest, opts),
        7 => run::<QualifiedName>(rest, opts),
        8 => run::<Option<Vec<Variant>>>(rest, opts),
        _ => {
            // Display and accessors must not panic either
            if let Ok(v) = decode_from_slice::<Variant>(rest, opts) {
                let _ = v.to_string();
                let _ = v.type_id();
                let _ = v.value_rank();
                if let Some(a) = v.as_array() {
                    for i in 0..a.values.len().min(8) {
                        let _ = a.values.get(i);
                    }
                }
            }
        }
    }
});
