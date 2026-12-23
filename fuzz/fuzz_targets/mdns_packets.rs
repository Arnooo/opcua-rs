//! mDNS packets (DNS messages from the local network) received by the engine of
//! `opcua-rs-discovery`. Input: successive packets, each after its length on two bytes. Oracle:
//! bounded cache, and the packets sent in return are well formed.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    opcua_rs_discovery::mdns::fuzz_packets(data);
});
