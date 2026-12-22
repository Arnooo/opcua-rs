//! (a) `ServiceRequest` / `ServiceResponse` decoding with the default (server) limits, plus a
//! round-trip oracle on everything that decodes.
#![no_main]

use libfuzzer_sys::fuzz_target;
use opcua_rs_fuzz::check_round_trip;
use opcua_rs_types::{Decoder, DecodingOptions, ServiceRequest, ServiceResponse};

fuzz_target!(|data: &[u8]| {
    let opts = DecodingOptions::default();
    let mut dec = Decoder::new(data, &opts);
    if let Ok(request) = ServiceRequest::decode_with_type_id(&mut dec) {
        let _ = request.type_name();
        let _ = request.request_header();
        check_round_trip(&request, &opts);
    }
    let mut dec = Decoder::new(data, &opts);
    if let Ok(response) = ServiceResponse::decode_with_type_id(&mut dec) {
        let _ = response.service_result();
        check_round_trip(&response, &opts);
    }
});
