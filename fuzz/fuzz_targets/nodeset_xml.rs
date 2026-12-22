//! (g) Runtime NodeSet2 XML loader with bounded options, into the standard address space.
#![no_main]

use std::cell::RefCell;

use libfuzzer_sys::fuzz_target;
use opcua_rs_address_space::{AddressSpace, XmlLoadOptions, load_nodeset_xml_with_options};

thread_local! {
    // The loader validates before modifying: a failed load leaves the space untouched, so
    // the (comparatively expensive) standard space is only rebuilt after a successful load.
    static SPACE: RefCell<Option<AddressSpace>> = const { RefCell::new(None) };
}

fuzz_target!(|data: &[u8]| {
    let Ok(xml) = std::str::from_utf8(data) else {
        return;
    };
    let options = XmlLoadOptions {
        max_file_size: 1 << 20,
        max_nodes: 1_000,
        max_elements: 50_000,
        max_depth: 32,
        max_attributes: 32,
        max_namespaces: 32,
        ..Default::default()
    };
    SPACE.with(|cell| {
        let mut slot = cell.borrow_mut();
        let space = slot.get_or_insert_with(|| AddressSpace::new_standard().expect("standard address space"));
        if load_nodeset_xml_with_options(space, xml, &options).is_ok() {
            *slot = None;
        }
    });
});
