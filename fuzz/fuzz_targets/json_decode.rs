//! OPC UA JSON decoding (Part 6, §5.4): the bounded JSON reader and the decoders of
//! `Variant`, `DataValue`, `ExtensionObject` and `ReadRequest`.
//!
//! The first byte selects the type (low bits) and the limits (bit 7: deliberately small
//! ones). Oracle: a decoded value re-encodes in Compact, Verbose and Reversible, and after
//! one JSON cycle the value is a fixed point (same binary encoding after another cycle).
#![no_main]

use libfuzzer_sys::fuzz_target;
use opcua_rs_types::json::{
    JsonContext, JsonDecode, JsonEncode, JsonEncoding, from_json_slice, from_json_str, to_json_string,
};
use opcua_rs_types::{
    BinaryEncode, DataValue, DecodingOptions, ExtensionObject, ReadRequest, StatusCode, Variant,
    encode_to_vec,
};

fn cycle<T: JsonEncode + JsonDecode>(
    v: &T,
    e: JsonEncoding,
    opts: &DecodingOptions,
    ctx: &JsonContext,
) -> Option<T> {
    // encoding may legitimately fail (e.g. inconsistent dimensions); decoding our own output must not
    let json = to_json_string(v, e, ctx).ok()?;
    match from_json_str::<T>(&json, opts, ctx) {
        Ok(back) => Some(back),
        // our output may be larger than the (deliberately small) limits allow
        Err(err) if err.status_code() == StatusCode::BAD_ENCODING_LIMITS_EXCEEDED => None,
        Err(err) => panic!("our {e:?} output does not decode: {err}: {json}"),
    }
}

fn run<T: JsonEncode + JsonDecode + BinaryEncode>(data: &[u8], opts: &DecodingOptions, ctx: &JsonContext) {
    let Ok(v) = from_json_slice::<T>(data, opts, ctx) else {
        return;
    };
    let _ = to_json_string(&v, JsonEncoding::NonReversible, ctx);
    for e in [
        JsonEncoding::Compact,
        JsonEncoding::Verbose,
        JsonEncoding::Reversible,
    ] {
        let Some(once) = cycle(&v, e, opts, ctx) else {
            continue;
        };
        let Some(twice) = cycle(&once, e, opts, ctx) else {
            continue;
        };
        if let (Ok(a), Ok(b)) = (encode_to_vec(&once), encode_to_vec(&twice)) {
            assert_eq!(a, b, "{e:?} JSON cycle is not stable");
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&selector, rest)) = data.split_first() else {
        return;
    };
    let ctx = JsonContext::with_namespaces(["http://opcfoundation.org/UA/", "urn:fuzz:1", "urn:fuzz:2"]);
    let default = DecodingOptions::default();
    let small = DecodingOptions {
        max_string_length: 64,
        max_byte_string_length: 256,
        max_array_length: 32,
        max_message_size: 4096,
        max_recursion_depth: 4,
        max_decoded_memory: 64 * 1024,
        memory_budget: None,
    };
    let opts = if selector & 0x80 != 0 { &small } else { &default };
    match selector & 0x03 {
        0 => run::<Variant>(rest, opts, &ctx),
        1 => run::<DataValue>(rest, opts, &ctx),
        2 => run::<ExtensionObject>(rest, opts, &ctx),
        _ => run::<ReadRequest>(rest, opts, &ctx),
    }
});
