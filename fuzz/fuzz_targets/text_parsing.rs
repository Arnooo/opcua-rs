//! (f) Text parsing: NodeId, ExpandedNodeId, QualifiedName, Guid, `NodeId::resolve` and
//! relative browse paths (`parse_relative_path` against the standard address space).
#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use opcua_rs_address_space::{AddressSpace, parse_relative_path};
use opcua_rs_types::{ExpandedNodeId, Guid, NodeId, QualifiedName};

fn space() -> &'static AddressSpace {
    static SPACE: OnceLock<AddressSpace> = OnceLock::new();
    SPACE.get_or_init(|| AddressSpace::new_standard().expect("standard address space"))
}

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(id) = s.parse::<NodeId>() {
        let text = id.to_string();
        let again: NodeId = text.parse().expect("NodeId Display output must parse");
        assert_eq!(again, id, "NodeId text round trip: {text}");
    }
    if let Ok(id) = s.parse::<ExpandedNodeId>() {
        let text = id.to_string();
        let again: ExpandedNodeId = text.parse().expect("ExpandedNodeId Display output must parse");
        assert_eq!(again, id, "ExpandedNodeId text round trip: {text}");
    }
    if let Ok(q) = s.parse::<QualifiedName>() {
        let _ = q.to_string();
    }
    if let Ok(g) = s.parse::<Guid>() {
        let again: Guid = g.to_string().parse().expect("Guid round trip");
        assert_eq!(again, g);
    }
    let _ = NodeId::resolve(s);
    let _ = parse_relative_path(space(), s);
});
