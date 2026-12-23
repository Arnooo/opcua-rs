//! Attribute service set: Read, Write.

use opcua_rs_address_space::{AccessContext, AddressSpace};
use opcua_rs_types::{
    AttributeId, DataValue, ReadRequest, ReadResponse, ReadValueId, ResponseHeader, ServiceResponse,
    StatusCode, TimestampsToReturn, UaString, WriteRequest, WriteResponse,
};

use super::{ResponseMemory, check_count, fault};
use crate::server::ServerInner;
use crate::session::Session;

/// Operations processed per lock acquisition (keeps write locks waiting briefly).
const LOCK_BATCH: usize = 256;

pub(crate) fn index_range(r: &UaString) -> Option<&UaString> {
    (!r.is_null() && !r.as_str().is_empty()).then_some(r)
}

pub(crate) fn read_one(
    space: &AddressSpace,
    r: &ReadValueId,
    ttr: TimestampsToReturn,
    max_age: f64,
    ctx: &AccessContext,
) -> DataValue {
    let Ok(attribute) = AttributeId::try_from(r.attribute_id) else {
        return DataValue::from_status(StatusCode::BAD_ATTRIBUTE_ID_INVALID);
    };
    space.read(
        &r.node_id,
        attribute,
        index_range(&r.index_range),
        &r.data_encoding,
        ttr,
        max_age,
        ctx,
    )
}

/// Read.
pub(crate) fn read(
    inner: &ServerInner,
    session: &Session,
    r: &ReadRequest,
    memory: &mut ResponseMemory,
) -> ServiceResponse {
    let h = &r.request_header;
    let nodes = r.nodes_to_read.as_deref().unwrap_or(&[]);
    if let Err(s) = check_count(nodes.len(), inner.config.limits.max_nodes_per_read) {
        return fault(h, s);
    }
    if r.max_age.is_nan() || r.max_age < 0.0 {
        return fault(h, StatusCode::BAD_MAX_AGE_INVALID);
    }
    if r.timestamps_to_return == TimestampsToReturn::Invalid {
        return fault(h, StatusCode::BAD_TIMESTAMPS_TO_RETURN_INVALID);
    }
    let ctx = session.access();
    let mut results = Vec::with_capacity(nodes.len());
    for chunk in nodes.chunks(LOCK_BATCH) {
        let space = inner.address_space.read();
        for n in chunk {
            let value = read_one(&space, n, r.timestamps_to_return, r.max_age, &ctx);
            if let Err(s) = memory.take_value(&value) {
                return fault(h, s);
            }
            results.push(value);
        }
    }
    ReadResponse {
        response_header: ResponseHeader::new(h, StatusCode::GOOD),
        results: Some(results),
        diagnostic_infos: None,
    }
    .into()
}

/// Write (access checks with the session identity).
pub(crate) fn write(inner: &ServerInner, session: &Session, r: &WriteRequest) -> ServiceResponse {
    let h = &r.request_header;
    let nodes = r.nodes_to_write.as_deref().unwrap_or(&[]);
    if let Err(s) = check_count(nodes.len(), inner.config.limits.max_nodes_per_write) {
        return fault(h, s);
    }
    let ctx = session.access();
    let mut results = Vec::with_capacity(nodes.len());
    for chunk in nodes.chunks(LOCK_BATCH) {
        let mut space = inner.address_space.write();
        results.extend(chunk.iter().map(|w| match AttributeId::try_from(w.attribute_id) {
            Ok(attribute) => space.write(&w.node_id, attribute, index_range(&w.index_range), &w.value, &ctx),
            Err(_) => StatusCode::BAD_ATTRIBUTE_ID_INVALID,
        }));
    }
    crate::diagnostics::sync_enabled(inner);
    WriteResponse {
        response_header: ResponseHeader::new(h, StatusCode::GOOD),
        results: Some(results),
        diagnostic_infos: None,
    }
    .into()
}
