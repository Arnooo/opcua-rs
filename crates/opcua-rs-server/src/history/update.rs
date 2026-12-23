//! HistoryUpdate (Part 11 §6.9).

use opcua_rs_address_space::{AccessContext, AddressSpace};
use opcua_rs_history::{ModificationContext, UpdateMode, value_time};
use opcua_rs_types::{
    DataValue, DateTime, DeleteAtTimeDetails, DeleteEventDetails, DeleteRawModifiedDetails, ExtensionObject,
    HistoryUpdateResult, NodeId, PerformUpdateType, PermissionType, StatusCode, UpdateDataDetails,
    UpdateEventDetails, UpdateStructureDataDetails, Variant,
};
use parking_lot::RwLock;

use super::read::failed;
use super::{HistoryLimits, HistoryManager, shift};

fn status(status_code: StatusCode) -> HistoryUpdateResult {
    HistoryUpdateResult {
        status_code,
        ..Default::default()
    }
}

struct Request<'a> {
    manager: &'a HistoryManager,
    limits: HistoryLimits,
    space: &'a RwLock<AddressSpace>,
    ctx: &'a AccessContext,
    modification: ModificationContext,
}

impl HistoryManager {
    /// Executes the operations of a HistoryUpdate request (blocking: storage accesses), with
    /// the access rights of `ctx`.
    ///
    /// The server calls it for each HistoryUpdate request; public for embedding and tests.
    pub fn handle_update(
        &self,
        space: &RwLock<AddressSpace>,
        ctx: &AccessContext,
        details: &[ExtensionObject],
    ) -> Result<Vec<HistoryUpdateResult>, StatusCode> {
        let limits = self.limits();
        if details.is_empty() {
            return Err(StatusCode::BAD_NOTHING_TO_DO);
        }
        if details.len() > limits.max_nodes_per_update {
            return Err(StatusCode::BAD_TOO_MANY_OPERATIONS);
        }
        let r = Request {
            manager: self,
            limits,
            space,
            ctx,
            modification: ModificationContext::now(ctx.user_name.clone().unwrap_or_default()),
        };
        Ok(details
            .iter()
            .map(|d| r.operation(d).unwrap_or_else(status))
            .collect())
    }
}

impl Request<'_> {
    fn operation(&self, d: &ExtensionObject) -> Result<HistoryUpdateResult, StatusCode> {
        if let Some(d) = d.inner_as::<UpdateDataDetails>() {
            // Remove only exists for structured data
            if d.perform_insert_replace == PerformUpdateType::Remove {
                return Err(StatusCode::BAD_INVALID_ARGUMENT);
            }
            self.update(&d.node_id, d.perform_insert_replace, d.update_values.as_deref())
        } else if let Some(d) = d.inner_as::<UpdateStructureDataDetails>() {
            self.update(&d.node_id, d.perform_insert_replace, d.update_values.as_deref())
        } else if let Some(d) = d.inner_as::<DeleteRawModifiedDetails>() {
            self.delete_range(d)
        } else if let Some(d) = d.inner_as::<DeleteAtTimeDetails>() {
            self.delete_at(&d.node_id, d.req_times.as_deref().unwrap_or(&[]))
        } else if let Some(d) = d.inner_as::<UpdateEventDetails>() {
            let permission = match d.perform_insert_replace {
                PerformUpdateType::Insert => PermissionType::INSERT_HISTORY,
                PerformUpdateType::Replace => PermissionType::MODIFY_HISTORY,
                PerformUpdateType::Update => PermissionType::INSERT_HISTORY | PermissionType::MODIFY_HISTORY,
                PerformUpdateType::Remove => return Err(StatusCode::BAD_INVALID_ARGUMENT),
            };
            self.check_count(d.event_data.as_ref().map_or(0, Vec::len))?;
            let source = self.event_source(&d.node_id, permission)?;
            Ok(source.update(d, self.ctx.user_name.as_deref()))
        } else if let Some(d) = d.inner_as::<DeleteEventDetails>() {
            self.check_count(d.event_ids.as_ref().map_or(0, Vec::len))?;
            let source = self.event_source(&d.node_id, PermissionType::DELETE_HISTORY)?;
            Ok(source.delete(d, self.ctx.user_name.as_deref()))
        } else {
            Err(StatusCode::BAD_HISTORY_OPERATION_INVALID)
        }
    }

    fn check_count(&self, n: usize) -> Result<(), StatusCode> {
        if n == 0 {
            Err(StatusCode::BAD_NOTHING_TO_DO)
        } else if n > self.limits.max_values_per_update {
            Err(StatusCode::BAD_TOO_MANY_OPERATIONS)
        } else {
            Ok(())
        }
    }

    fn event_source(
        &self,
        node: &NodeId,
        permission: PermissionType,
    ) -> Result<std::sync::Arc<dyn super::HistoryEventSource>, StatusCode> {
        {
            let space = self.space.read();
            space.check_channel_access(node, self.ctx, false)?;
            space.check_permission(node, self.ctx, permission)?;
        }
        self.manager
            .event_sources
            .read()
            .get(node)
            .cloned()
            .ok_or(StatusCode::BAD_HISTORY_OPERATION_UNSUPPORTED)
    }

    fn update(
        &self,
        node: &NodeId,
        kind: PerformUpdateType,
        values: Option<&[DataValue]>,
    ) -> Result<HistoryUpdateResult, StatusCode> {
        let values = values.unwrap_or(&[]);
        let (mode, permission) = match kind {
            PerformUpdateType::Insert => (Some(UpdateMode::Insert), PermissionType::INSERT_HISTORY),
            PerformUpdateType::Replace => (Some(UpdateMode::Replace), PermissionType::MODIFY_HISTORY),
            PerformUpdateType::Update => (
                Some(UpdateMode::Update),
                PermissionType::INSERT_HISTORY | PermissionType::MODIFY_HISTORY,
            ),
            PerformUpdateType::Remove => (None, PermissionType::DELETE_HISTORY),
        };
        // a status for the values refused without asking the storage
        let h;
        let checked: Vec<Result<(), StatusCode>> = {
            let space = self.space.read();
            h = self.manager.check(&space, self.ctx, node, Some(permission))?;
            self.check_count(values.len())?;
            let v = space
                .find_node(node)
                .and_then(|n| n.as_variable())
                .ok_or(StatusCode::BAD_NODE_ID_UNKNOWN)?;
            values
                .iter()
                .map(|dv| {
                    if value_time(dv).is_none() {
                        return Err(StatusCode::BAD_INVALID_TIMESTAMP);
                    }
                    match &dv.value {
                        _ if mode.is_none() => Ok(()),
                        // no value with a bad status: a gap in the data
                        None | Some(Variant::Empty) if dv.status().is_bad() => Ok(()),
                        None => Err(StatusCode::BAD_TYPE_MISMATCH),
                        Some(x) => space
                            .check_value(&v.data_type, v.value_rank, v.array_dimensions.as_deref(), x)
                            .ok(),
                    }
                })
                .collect()
        };
        h.recorder.flush();
        let accepted: Vec<DataValue> = values
            .iter()
            .zip(&checked)
            .filter(|(_, c)| c.is_ok())
            .map(|(v, _)| v.clone())
            .collect();
        let stored = match mode {
            Some(mode) => h.storage().update(node, mode, &accepted, &self.modification),
            None => {
                let times: Vec<DateTime> = accepted.iter().filter_map(value_time).collect();
                h.storage().delete_at(node, &times, &self.modification)
            }
        }
        .map_err(|e| failed(node, &e))?;
        let mut stored = stored.into_iter();
        let results = checked
            .into_iter()
            .map(|c| match c {
                Ok(()) => stored.next().unwrap_or(StatusCode::BAD_INTERNAL_ERROR),
                Err(s) => s,
            })
            .collect();
        Ok(HistoryUpdateResult {
            status_code: StatusCode::GOOD,
            operation_results: Some(results),
            diagnostic_infos: None,
        })
    }

    fn delete_range(&self, d: &DeleteRawModifiedDetails) -> Result<HistoryUpdateResult, StatusCode> {
        let node = &d.node_id;
        let delete = Some(PermissionType::DELETE_HISTORY);
        let h = self.manager.check(&self.space.read(), self.ctx, node, delete)?;
        if d.start_time.is_null() || d.end_time.is_null() || d.start_time > d.end_time {
            return Err(StatusCode::BAD_INVALID_ARGUMENT);
        }
        h.recorder.flush();
        // the end is excluded, unless both times are equal
        let end = if d.start_time == d.end_time {
            d.end_time
        } else {
            shift(d.end_time, -1)
        };
        let n = h
            .storage()
            .delete_range(node, d.start_time, end, d.is_delete_modified, &self.modification)
            .map_err(|e| failed(node, &e))?;
        Ok(status(if n == 0 {
            StatusCode::GOOD_NO_DATA
        } else {
            StatusCode::GOOD
        }))
    }

    fn delete_at(&self, node: &NodeId, times: &[DateTime]) -> Result<HistoryUpdateResult, StatusCode> {
        let delete = Some(PermissionType::DELETE_HISTORY);
        let h = self.manager.check(&self.space.read(), self.ctx, node, delete)?;
        self.check_count(times.len())?;
        h.recorder.flush();
        let results = h
            .storage()
            .delete_at(node, times, &self.modification)
            .map_err(|e| failed(node, &e))?;
        Ok(HistoryUpdateResult {
            status_code: StatusCode::GOOD,
            operation_results: Some(results),
            diagnostic_infos: None,
        })
    }
}
