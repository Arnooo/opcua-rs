//! Population of the standard `Server` object (node-opcua `ServerEngine` /
//! `bindServerStatus`, `bindServerCapabilities`).

use std::sync::Arc;

use opcua_rs_types::{
    BuildInfo, DataValue, DateTime, ExtensionObject, LocalizedText, ServerState, ServerStatusDataType,
    VariableId, Variant,
};

use crate::address_space::AddressSpace;
use crate::error::AddressSpaceError;
use crate::node::{NodeKind, VariableValue};

/// Limits published in `Server.ServerCapabilities` (0 = no limit / unknown).
#[derive(Debug, Clone, PartialEq)]
pub struct ServerLimits {
    /// MaxBrowseContinuationPoints.
    pub max_browse_continuation_points: u16,
    /// MaxQueryContinuationPoints.
    pub max_query_continuation_points: u16,
    /// MaxHistoryContinuationPoints.
    pub max_history_continuation_points: u16,
    /// MaxArrayLength.
    pub max_array_length: u32,
    /// MaxStringLength.
    pub max_string_length: u32,
    /// MaxByteStringLength.
    pub max_byte_string_length: u32,
    /// MinSupportedSampleRate (ms).
    pub min_supported_sample_rate: f64,
    /// MaxSessions.
    pub max_sessions: u32,
    /// MaxSubscriptions.
    pub max_subscriptions: u32,
    /// MaxMonitoredItems.
    pub max_monitored_items: u32,
    /// MaxSubscriptionsPerSession.
    pub max_subscriptions_per_session: u32,
    /// MaxMonitoredItemsPerSubscription.
    pub max_monitored_items_per_subscription: u32,
    /// OperationLimits.MaxNodesPerRead.
    pub max_nodes_per_read: u32,
    /// OperationLimits.MaxNodesPerWrite.
    pub max_nodes_per_write: u32,
    /// OperationLimits.MaxNodesPerMethodCall.
    pub max_nodes_per_method_call: u32,
    /// OperationLimits.MaxNodesPerBrowse.
    pub max_nodes_per_browse: u32,
    /// OperationLimits.MaxNodesPerRegisterNodes.
    pub max_nodes_per_register_nodes: u32,
    /// OperationLimits.MaxNodesPerTranslateBrowsePathsToNodeIds.
    pub max_nodes_per_translate_browse_paths_to_node_ids: u32,
    /// OperationLimits.MaxNodesPerNodeManagement.
    pub max_nodes_per_node_management: u32,
    /// OperationLimits.MaxMonitoredItemsPerCall.
    pub max_monitored_items_per_call: u32,
}

impl Default for ServerLimits {
    fn default() -> Self {
        Self {
            max_browse_continuation_points: 10,
            max_query_continuation_points: 0,
            max_history_continuation_points: 0,
            max_array_length: 100_000,
            max_string_length: 65_535,
            max_byte_string_length: 16 * 1024 * 1024,
            min_supported_sample_rate: 0.0,
            max_sessions: 100,
            max_subscriptions: 1_000,
            max_monitored_items: 100_000,
            max_subscriptions_per_session: 100,
            max_monitored_items_per_subscription: 10_000,
            max_nodes_per_read: 10_000,
            max_nodes_per_write: 10_000,
            max_nodes_per_method_call: 1_000,
            max_nodes_per_browse: 1_000,
            max_nodes_per_register_nodes: 1_000,
            max_nodes_per_translate_browse_paths_to_node_ids: 1_000,
            max_nodes_per_node_management: 1_000,
            max_monitored_items_per_call: 1_000,
        }
    }
}

/// Information published by [`AddressSpace::install_server_object`].
#[derive(Debug, Clone, Default)]
pub struct ServerObjectInfo {
    /// BuildInfo.ProductUri.
    pub product_uri: String,
    /// BuildInfo.ManufacturerName.
    pub manufacturer_name: String,
    /// BuildInfo.ProductName.
    pub product_name: String,
    /// BuildInfo.SoftwareVersion.
    pub software_version: String,
    /// BuildInfo.BuildNumber.
    pub build_number: String,
    /// BuildInfo.BuildDate.
    pub build_date: DateTime,
    /// The application URI of the server (first entry of ServerArray).
    pub application_uri: String,
    /// Additional server URIs for ServerArray.
    pub server_uris: Vec<String>,
    /// Namespaces to register (in order) before publishing NamespaceArray.
    pub namespace_array: Option<Vec<String>>,
    /// ServerCapabilities values.
    pub limits: ServerLimits,
    /// ServerCapabilities.LocaleIdArray (default `["en"]`).
    pub locale_ids: Vec<String>,
    /// ServerCapabilities.ServerProfileArray.
    pub server_profiles: Vec<String>,
}

impl AddressSpace {
    fn set_static(&mut self, id: VariableId, v: Variant) {
        let id = id.node_id();
        if self.contains(&id) {
            let _ = self.set_value(&id, DataValue::new_now(v));
        } else {
            tracing::debug!(%id, "optional server node absent from the nodeset");
        }
    }

    /// Bind and fill the standard `Server` object so that a generic OPC UA client sees a
    /// well-formed server: ServerStatus (CurrentTime getter, State = Running, StartTime =
    /// now, BuildInfo), NamespaceArray, ServerArray, ServiceLevel (255), Auditing,
    /// ServerCapabilities and OperationLimits, RedundancySupport = None.
    pub fn install_server_object(&mut self, info: ServerObjectInfo) -> Result<(), AddressSpaceError> {
        if let Some(list) = &info.namespace_array {
            for uri in list {
                self.register_namespace(uri);
            }
        }
        let start_time = DateTime::now();
        let build_info = BuildInfo {
            product_uri: info.product_uri.as_str().into(),
            manufacturer_name: info.manufacturer_name.as_str().into(),
            product_name: info.product_name.as_str().into(),
            software_version: info.software_version.as_str().into(),
            build_number: info.build_number.as_str().into(),
            build_date: info.build_date,
        };

        let status = {
            let build_info = build_info.clone();
            Arc::new(move || {
                DataValue::new_now(Variant::from(ExtensionObject::from_value(ServerStatusDataType {
                    start_time,
                    current_time: DateTime::now(),
                    state: ServerState::Running,
                    build_info: build_info.clone(),
                    seconds_till_shutdown: 0,
                    shutdown_reason: LocalizedText::default(),
                })))
            })
        };
        self.bind_variable(&VariableId::Server_ServerStatus.node_id(), status, None)?;
        self.bind_variable(
            &VariableId::Server_ServerStatus_CurrentTime.node_id(),
            Arc::new(|| DataValue::new_now(DateTime::now())),
            None,
        )?;
        self.set_static(VariableId::Server_ServerStatus_StartTime, start_time.into());
        self.set_static(
            VariableId::Server_ServerStatus_State,
            Variant::Int32(ServerState::Running.as_i32()),
        );
        self.set_static(
            VariableId::Server_ServerStatus_BuildInfo,
            ExtensionObject::from_value(build_info.clone()).into(),
        );
        self.set_static(
            VariableId::Server_ServerStatus_BuildInfo_ProductUri,
            build_info.product_uri.clone().into(),
        );
        self.set_static(
            VariableId::Server_ServerStatus_BuildInfo_ManufacturerName,
            build_info.manufacturer_name.clone().into(),
        );
        self.set_static(
            VariableId::Server_ServerStatus_BuildInfo_ProductName,
            build_info.product_name.clone().into(),
        );
        self.set_static(
            VariableId::Server_ServerStatus_BuildInfo_SoftwareVersion,
            build_info.software_version.clone().into(),
        );
        self.set_static(
            VariableId::Server_ServerStatus_BuildInfo_BuildNumber,
            build_info.build_number.clone().into(),
        );
        self.set_static(
            VariableId::Server_ServerStatus_BuildInfo_BuildDate,
            build_info.build_date.into(),
        );
        self.set_static(
            VariableId::Server_ServerStatus_SecondsTillShutdown,
            Variant::UInt32(0),
        );
        self.set_static(
            VariableId::Server_ServerStatus_ShutdownReason,
            LocalizedText::default().into(),
        );

        let mut servers = vec![info.application_uri.clone()];
        servers.extend(
            info.server_uris
                .iter()
                .filter(|u| **u != info.application_uri)
                .cloned(),
        );
        self.set_static(VariableId::Server_ServerArray, Variant::from(servers));
        self.update_namespace_array();
        self.set_static(VariableId::Server_ServiceLevel, Variant::Byte(255));
        self.set_static(VariableId::Server_Auditing, Variant::Boolean(false));
        self.set_static(
            VariableId::Server_ServerRedundancy_RedundancySupport,
            Variant::Int32(0),
        );
        self.set_static(
            VariableId::Server_ServerDiagnostics_EnabledFlag,
            Variant::Boolean(false),
        );

        let l = &info.limits;
        let locales = if info.locale_ids.is_empty() {
            vec!["en".to_owned()]
        } else {
            info.locale_ids.clone()
        };
        let profiles = if info.server_profiles.is_empty() {
            vec!["http://opcfoundation.org/UA-Profile/Server/StandardUA2017".to_owned()]
        } else {
            info.server_profiles.clone()
        };
        use VariableId as V;
        let entries: Vec<(VariableId, Variant)> = vec![
            (
                V::Server_ServerCapabilities_ServerProfileArray,
                Variant::from(profiles),
            ),
            (V::Server_ServerCapabilities_LocaleIdArray, Variant::from(locales)),
            (
                V::Server_ServerCapabilities_MinSupportedSampleRate,
                Variant::Double(l.min_supported_sample_rate),
            ),
            (
                V::Server_ServerCapabilities_MaxBrowseContinuationPoints,
                Variant::UInt16(l.max_browse_continuation_points),
            ),
            (
                V::Server_ServerCapabilities_MaxQueryContinuationPoints,
                Variant::UInt16(l.max_query_continuation_points),
            ),
            (
                V::Server_ServerCapabilities_MaxHistoryContinuationPoints,
                Variant::UInt16(l.max_history_continuation_points),
            ),
            (
                V::Server_ServerCapabilities_MaxArrayLength,
                Variant::UInt32(l.max_array_length),
            ),
            (
                V::Server_ServerCapabilities_MaxStringLength,
                Variant::UInt32(l.max_string_length),
            ),
            (
                V::Server_ServerCapabilities_MaxByteStringLength,
                Variant::UInt32(l.max_byte_string_length),
            ),
            (
                V::Server_ServerCapabilities_MaxSessions,
                Variant::UInt32(l.max_sessions),
            ),
            (
                V::Server_ServerCapabilities_MaxSubscriptions,
                Variant::UInt32(l.max_subscriptions),
            ),
            (
                V::Server_ServerCapabilities_MaxMonitoredItems,
                Variant::UInt32(l.max_monitored_items),
            ),
            (
                V::Server_ServerCapabilities_MaxSubscriptionsPerSession,
                Variant::UInt32(l.max_subscriptions_per_session),
            ),
            (
                V::Server_ServerCapabilities_MaxMonitoredItemsPerSubscription,
                Variant::UInt32(l.max_monitored_items_per_subscription),
            ),
            (
                V::Server_ServerCapabilities_SoftwareCertificates,
                Variant::Array(Box::new(opcua_rs_types::VariantArray::new(
                    Vec::<ExtensionObject>::new().into(),
                ))),
            ),
            (
                V::Server_ServerCapabilities_OperationLimits_MaxNodesPerRead,
                Variant::UInt32(l.max_nodes_per_read),
            ),
            (
                V::Server_ServerCapabilities_OperationLimits_MaxNodesPerWrite,
                Variant::UInt32(l.max_nodes_per_write),
            ),
            (
                V::Server_ServerCapabilities_OperationLimits_MaxNodesPerMethodCall,
                Variant::UInt32(l.max_nodes_per_method_call),
            ),
            (
                V::Server_ServerCapabilities_OperationLimits_MaxNodesPerBrowse,
                Variant::UInt32(l.max_nodes_per_browse),
            ),
            (
                V::Server_ServerCapabilities_OperationLimits_MaxNodesPerRegisterNodes,
                Variant::UInt32(l.max_nodes_per_register_nodes),
            ),
            (
                V::Server_ServerCapabilities_OperationLimits_MaxNodesPerTranslateBrowsePathsToNodeIds,
                Variant::UInt32(l.max_nodes_per_translate_browse_paths_to_node_ids),
            ),
            (
                V::Server_ServerCapabilities_OperationLimits_MaxNodesPerNodeManagement,
                Variant::UInt32(l.max_nodes_per_node_management),
            ),
            (
                V::Server_ServerCapabilities_OperationLimits_MaxMonitoredItemsPerCall,
                Variant::UInt32(l.max_monitored_items_per_call),
            ),
        ];
        for (id, v) in entries {
            self.set_static(id, v);
        }
        Ok(())
    }

    /// `true` if [`install_server_object`](Self::install_server_object) has bound the
    /// server status.
    pub fn has_server_object(&self) -> bool {
        self.find_node(&VariableId::Server_ServerStatus.node_id())
            .is_some_and(|n| matches!(&n.kind, NodeKind::Variable(v) if matches!(v.value, VariableValue::Bound { .. })))
    }
}
