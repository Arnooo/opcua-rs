//! Event filters: decoding of an `EventFilter`, validation against the standard event types
//! (`CompiledEventFilter::compile`) and evaluation on events of different shapes.
//!
//! The first byte selects the limits (bit 0: deliberately small ones). Oracles: one status per
//! select clause and per element, refused exactly when an element is bad or no clause is valid,
//! deterministic evaluation, one value per select clause.
#![no_main]

use std::sync::{Arc, OnceLock};

use libfuzzer_sys::fuzz_target;
use opcua_rs_address_space::{AddressSpace, CompiledEventFilter, Event, EventFields, EventFilterLimits};
use opcua_rs_types::{
    DateTime, DecodingOptions, EventFilter, LocalizedText, NodeId, ObjectId, ObjectTypeId, Variant,
    decode_from_slice,
};

fn world() -> &'static (AddressSpace, Vec<Arc<Event>>) {
    static W: OnceLock<(AddressSpace, Vec<Arc<Event>>)> = OnceLock::new();
    W.get_or_init(|| {
        let space = AddressSpace::new_standard().expect("standard address space");
        let raise = |t: ObjectTypeId, f: EventFields| {
            space
                .raise_event(&ObjectId::Server.into(), &t.into(), f)
                .expect("event")
        };
        let plain = EventFields::new()
            .message("Tank 7: level is 95 % [high]")
            .severity(500);
        let events = vec![
            raise(ObjectTypeId::BaseEventType, plain.clone()),
            raise(
                ObjectTypeId::AuditWriteUpdateEventType,
                plain
                    .clone()
                    .set("OldValue", vec![1.0, f64::NAN, f64::INFINITY])
                    .set("NewValue", "x".repeat(300))
                    .set("AttributeId", 13u32)
                    .set("Status", true),
            ),
            raise(
                ObjectTypeId::ExclusiveLevelAlarmType,
                plain
                    .set("ActiveState", LocalizedText::text("Active"))
                    .set("ActiveState.Id", true)
                    .set("AckedState.Id", "false")
                    .set("BranchId", NodeId::NULL)
                    .set("LimitState.CurrentState.Id", NodeId::from(9331u32))
                    .set("HighLimit", -0.0f64)
                    .set("ActiveState.TransitionTime", DateTime::from_ticks(i64::MAX))
                    .set("Comment", Variant::Empty),
            ),
        ];
        (space, events)
    })
}

fuzz_target!(|data: &[u8]| {
    let Some((selector, data)) = data.split_first() else {
        return;
    };
    let options = DecodingOptions::default();
    let Ok(filter) = decode_from_slice::<EventFilter>(data, &options) else {
        return;
    };
    let limits = if selector & 1 == 0 {
        EventFilterLimits::default()
    } else {
        EventFilterLimits {
            max_select_clauses: 8,
            max_where_elements: 8,
            max_operands: 16,
            max_browse_path: 3,
            max_literal_bytes: 64,
            max_evaluation_cost: 30,
        }
    };
    let (space, events) = world();
    let c = CompiledEventFilter::compile(space, &filter, &limits, &options);
    let clauses = filter.select_clauses.as_ref().map_or(0, Vec::len);
    let elements = filter.where_clause.elements.as_ref().map_or(0, Vec::len);
    let statuses = c.result.select_clause_results.unwrap_or_default();
    let results = c.result.where_clause_result.element_results.unwrap_or_default();
    if !statuses.is_empty() || !results.is_empty() {
        assert_eq!((statuses.len(), results.len()), (clauses, elements));
        let valid = statuses.iter().any(|s| s.is_good()) && results.iter().all(|r| r.status_code.is_good());
        assert_eq!(c.filter.is_ok(), valid);
    }
    if let Ok(f) = c.filter {
        assert_eq!(f.select_count(), clauses);
        for e in events {
            assert_eq!(f.matches(&**e), f.matches(&**e));
            assert_eq!(f.select(&**e).len(), clauses);
        }
    }
});
