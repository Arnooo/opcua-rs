//! Background tasks feeding the event system: alarm timers and GeneralModelChange events.

use std::sync::Arc;
use std::time::Duration;

use opcua_rs_address_space::{AddressSpace, EventFields};
use opcua_rs_types::{ExtensionObject, ModelChangeStructureDataType, ObjectId, ObjectTypeId};
use tokio::sync::broadcast::{Receiver, error::RecvError};

use crate::server::ServerInner;

/// Period of the alarm timers.
const ALARM_PERIOD: Duration = Duration::from_millis(200);

/// Shelving timers, and sampling of the alarm inputs bound to getters.
pub(crate) async fn alarm_timer(inner: Arc<ServerInner>) {
    let mut tick = tokio::time::interval(ALARM_PERIOD);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = inner.shutdown.cancelled() => return,
            _ = tick.tick() => AddressSpace::poll_alarms(&inner.address_space),
        }
    }
}

/// Raises a GeneralModelChangeEvent for the changes made by the NodeManagement services.
pub(crate) async fn model_change_events(
    inner: Arc<ServerInner>,
    mut changes: Receiver<Arc<Vec<ModelChangeStructureDataType>>>,
) {
    loop {
        let received = tokio::select! {
            _ = inner.shutdown.cancelled() => return,
            r = changes.recv() => r,
        };
        let (ty, fields) = match received {
            Ok(changes) => {
                let list: Vec<ExtensionObject> = changes.iter().map(ExtensionObject::from_message).collect();
                (
                    ObjectTypeId::GeneralModelChangeEventType,
                    EventFields::new().set("Changes", list),
                )
            }
            // too many changes to follow: clients only learn that the model changed
            Err(RecvError::Lagged(_)) => (ObjectTypeId::BaseModelChangeEventType, EventFields::new()),
            Err(RecvError::Closed) => return,
        };
        let fields = fields.message("Address space changed").severity(100);
        let space = inner.address_space.read();
        if let Err(e) = space.raise_event(&ObjectId::Server.into(), &ty.node_id(), fields) {
            tracing::debug!(error = %e, "model change event not raised");
        }
    }
}
