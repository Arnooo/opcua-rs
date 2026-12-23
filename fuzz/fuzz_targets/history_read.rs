//! HistoryRead / HistoryUpdate: decoding, then dispatch against the in-memory back end with
//! small limits. The first byte selects the read again of the continuation points obtained.
//!
//! Oracles: results match the request, continuation points stay bounded, responses stay within
//! the configured number of values.
#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use opcua_rs_address_space::{AccessContext, AddressSpace, VariableOptions};
use opcua_rs_server::history::{HistoryContinuationPoints, HistoryLimits, HistoryManager, HistoryOptions};
use opcua_rs_types::{
    AccessLevelType, DataTypeId, DataValue, DateTime, Decoder, DecodingOptions, HistoryData, NodeId,
    ObjectId, ServiceRequest, StatusCode, Variant,
};
use parking_lot::RwLock;

const MAX_VALUES: usize = 50;

struct World {
    space: RwLock<AddressSpace>,
    history: HistoryManager,
}

/// Nodes `ns=1;i=1` (Double, with annotations), `ns=1;i=2` (Boolean), `ns=1;i=3` (Double[]).
fn world() -> &'static World {
    static W: OnceLock<World> = OnceLock::new();
    W.get_or_init(|| {
        let mut space = AddressSpace::new_standard().expect("address space");
        let ns = space.register_namespace("urn:fuzz");
        let history = HistoryManager::new(HistoryLimits {
            max_return_values: MAX_VALUES,
            max_continuation_points: 5,
            max_response_bytes: 100_000,
            max_aggregate_values: 500,
            max_times_per_read: 500,
            max_values_per_update: 500,
            ..Default::default()
        });
        for (i, (data_type, value_rank)) in [
            (DataTypeId::Double, -1),
            (DataTypeId::Boolean, -1),
            (DataTypeId::Double, 1),
        ]
        .into_iter()
        .enumerate()
        {
            let id = NodeId::numeric(ns, i as u32 + 1);
            space
                .namespace(ns)
                .add_variable(VariableOptions {
                    node_id: Some(id.clone()),
                    browse_name: format!("V{i}"),
                    organized_by: Some(ObjectId::ObjectsFolder.into()),
                    data_type: data_type.into(),
                    value_rank,
                    access_level: AccessLevelType::CURRENT_READ,
                    ..Default::default()
                })
                .expect("variable");
            let options = HistoryOptions::default().writable(true).annotations(i == 0);
            history.install(&mut space, &id, options).expect("history");
            for t in 0..200i64 {
                let x = t as f64;
                let value = match i {
                    0 => Variant::Double(x),
                    1 => Variant::Boolean(t % 3 == 0),
                    _ => Variant::from(vec![x, x + 1.0]),
                };
                let status = match t % 17 {
                    3 => StatusCode::BAD,
                    7 => StatusCode::UNCERTAIN,
                    _ => StatusCode::GOOD,
                };
                space.set_value(
                    &id,
                    DataValue::new(value)
                        .with_status(status)
                        .with_source_timestamp(DateTime::from_unix_millis(t * 1000)),
                );
            }
        }
        World {
            space: RwLock::new(space),
            history,
        }
    })
}

fuzz_target!(|data: &[u8]| {
    let Some((again, data)) = data.split_first() else {
        return;
    };
    let opts = DecodingOptions::default();
    let mut dec = Decoder::new(data, &opts);
    let w = world();
    let ctx = AccessContext::anonymous();
    match ServiceRequest::decode_with_type_id(&mut dec) {
        Ok(ServiceRequest::HistoryRead(mut r)) => {
            let points = HistoryContinuationPoints::default();
            for _ in 0..=(again % 8) {
                let Ok(results) = w.history.handle_read(&w.space, &ctx, &points, &r) else {
                    return;
                };
                let nodes = r.nodes_to_read.as_mut().expect("nodes");
                assert_eq!(results.len(), nodes.len());
                assert!(points.len() <= 5);
                for (n, result) in nodes.iter_mut().zip(results) {
                    if let Some(d) = result.history_data.inner_as::<HistoryData>() {
                        // the times of ReadAtTime have their own limit
                        assert!(d.data_values.as_ref().map_or(0, Vec::len) <= MAX_VALUES.max(500));
                    }
                    n.continuation_point = result.continuation_point;
                }
            }
        }
        Ok(ServiceRequest::HistoryUpdate(r)) => {
            let details = r.history_update_details.unwrap_or_default();
            if let Ok(results) = w.history.handle_update(&w.space, &ctx, &details) {
                assert_eq!(results.len(), details.len());
            }
        }
        _ => {}
    }
});
