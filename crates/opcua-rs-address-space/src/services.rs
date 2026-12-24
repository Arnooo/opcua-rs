//! Service-level operations: Read, Write, Browse, TranslateBrowsePathsToNodeIds and method
//! lookup for Call (port of node-opcua `BaseNode.readAttribute` / `writeAttribute`,
//! `browseNode`, `browsePath`, `UAMethod`).

use std::collections::HashSet;

use opcua_rs_types::{
    AccessLevelType, AccessRestrictionType, Argument, AttributeId, BrowseDescription, BrowseDirection,
    BrowsePath, BrowsePathResult, BrowsePathTarget, DataValue, DateTime, ExpandedNodeId, NodeClass, NodeId,
    NumericRange, PermissionType, QualifiedName, ReferenceDescription, RolePermissionType, StatusCode,
    TimestampsToReturn, Variant, VariantTypeId, ViewDescription,
};

use crate::address_space::AddressSpace;
use crate::ids;
use crate::node::{
    AccessContext, MethodHandler, Node, NodeKind, VariableAttributes, VariableValue, arguments_from_variant,
};
use crate::range::IndexRange;

/// Maximum number of nodes visited by one TranslateBrowsePath element (bounds the work done
/// for a hostile path).
const MAX_PATH_FANOUT: usize = 10_000;
/// References examined to follow one path.
const MAX_PATH_WORK: usize = 5_000_000;
/// Maximum number of RelativePath elements.
const MAX_PATH_ELEMENTS: usize = 64;

/// Bits of `AttributeWriteMask` (Part 3 §8.60) indexed by attribute.
fn write_mask_bit(attribute: AttributeId) -> Option<u32> {
    use AttributeId as A;
    Some(match attribute {
        A::AccessLevel => 1 << 0,
        A::ArrayDimensions => 1 << 1,
        A::BrowseName => 1 << 2,
        A::ContainsNoLoops => 1 << 3,
        A::DataType => 1 << 4,
        A::Description => 1 << 5,
        A::DisplayName => 1 << 6,
        A::EventNotifier => 1 << 7,
        A::Executable => 1 << 8,
        A::Historizing => 1 << 9,
        A::InverseName => 1 << 10,
        A::IsAbstract => 1 << 11,
        A::MinimumSamplingInterval => 1 << 12,
        A::NodeClass => 1 << 13,
        A::NodeId => 1 << 14,
        A::Symmetric => 1 << 15,
        A::UserAccessLevel => 1 << 16,
        A::UserExecutable => 1 << 17,
        A::UserWriteMask => 1 << 18,
        A::ValueRank => 1 << 19,
        A::WriteMask => 1 << 20,
        A::DataTypeDefinition => 1 << 22,
        A::RolePermissions => 1 << 23,
        A::AccessRestrictions => 1 << 24,
        A::AccessLevelEx => 1 << 25,
        _ => return None,
    })
}

/// Built-in type family expected for a data type (used to check written values).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Expected {
    Exact(VariantTypeId),
    Structure,
    Any,
    Number,
    Integer,
    UInteger,
}

fn is_numeric(t: VariantTypeId) -> bool {
    use VariantTypeId as T;
    matches!(
        t,
        T::SByte
            | T::Byte
            | T::Int16
            | T::UInt16
            | T::Int32
            | T::UInt32
            | T::Int64
            | T::UInt64
            | T::Float
            | T::Double
    )
}

impl AddressSpace {
    /// The built-in type family of a data type, following its supertypes.
    fn expected_type(&self, data_type: &NodeId) -> Option<Expected> {
        let mut cur = data_type;
        for _ in 0..64 {
            if let Some(n) = cur.as_ns0_numeric() {
                match n {
                    22 => return Some(Expected::Structure),
                    24 => return Some(Expected::Any),
                    26 => return Some(Expected::Number),
                    27 => return Some(Expected::Integer),
                    28 => return Some(Expected::UInteger),
                    29 => return Some(Expected::Exact(VariantTypeId::Int32)),
                    1..=25 => {
                        let b = u8::try_from(n).ok()?;
                        return VariantTypeId::from_u8(b).map(Expected::Exact);
                    }
                    _ => {}
                }
            }
            cur = self.supertype(cur)?;
        }
        None
    }

    /// The built-in type used to encode values of `data_type` (`None` if unknown or
    /// abstract: BaseDataType, Number...).
    pub fn builtin_type_of(&self, data_type: &NodeId) -> Option<VariantTypeId> {
        match self.expected_type(data_type)? {
            Expected::Exact(t) => Some(t),
            Expected::Structure => Some(VariantTypeId::ExtensionObject),
            _ => None,
        }
    }

    fn has_encoding(&self, data_type: &NodeId) -> bool {
        self.nodes
            .get(data_type)
            .is_some_and(|n| n.forward_targets(ids::HAS_ENCODING).next().is_some())
    }

    fn element_type_ok(&self, expected: Expected, data_type: &NodeId, value: &Variant) -> bool {
        let t = value.type_id();
        match expected {
            Expected::Any => true,
            Expected::Number => is_numeric(t),
            Expected::Integer => matches!(
                t,
                VariantTypeId::SByte | VariantTypeId::Int16 | VariantTypeId::Int32 | VariantTypeId::Int64
            ),
            Expected::UInteger => matches!(
                t,
                VariantTypeId::Byte | VariantTypeId::UInt16 | VariantTypeId::UInt32 | VariantTypeId::UInt64
            ),
            Expected::Exact(e) => {
                e == t
                    // a ByteString may be written to a Byte array (Part 4 §7.20 note)
                    || (e == VariantTypeId::Byte && matches!(value, Variant::ByteString(_)))
            }
            Expected::Structure => {
                if t != VariantTypeId::ExtensionObject {
                    return false;
                }
                let check =
                    |eo: &opcua_rs_types::ExtensionObject| match self.data_type_of_encoding(&eo.type_id) {
                        Some(dt) => self.is_subtype_of(dt, data_type),
                        // unknown encoding: accepted only when there is nothing to compare it with, an
                        // abstract Structure or a data type without encoding node
                        None => {
                            *data_type == ids::STRUCTURE
                                || (!eo.type_id.is_null() && !self.has_encoding(data_type))
                        }
                    };
                match value {
                    Variant::ExtensionObject(eo) => check(eo),
                    Variant::Array(a) => match &a.values {
                        opcua_rs_types::ArrayValues::ExtensionObject(v) => v.iter().all(check),
                        _ => false,
                    },
                    _ => false,
                }
            }
        }
    }

    /// Check a value against a variable's DataType, ValueRank and ArrayDimensions.
    /// Returns `BadTypeMismatch` on mismatch.
    pub fn check_value(
        &self,
        data_type: &NodeId,
        value_rank: i32,
        array_dimensions: Option<&[u32]>,
        value: &Variant,
    ) -> StatusCode {
        if matches!(value, Variant::Empty) {
            // null is only acceptable for abstract BaseDataType variables
            return if self.expected_type(data_type) == Some(Expected::Any) {
                StatusCode::GOOD
            } else {
                StatusCode::BAD_TYPE_MISMATCH
            };
        }
        let Some(expected) = self.expected_type(data_type) else {
            return StatusCode::GOOD; // unknown data type: accept
        };
        let rank = value.value_rank();
        let is_bytestring_as_array =
            expected == Expected::Exact(VariantTypeId::Byte) && matches!(value, Variant::ByteString(_));
        let rank_ok = match value_rank {
            -3 => rank == -1 || rank == 1,
            -2 => true,
            -1 => rank == -1 && !is_bytestring_as_array,
            0 => rank >= 1 || is_bytestring_as_array,
            n => rank == n || (n == 1 && is_bytestring_as_array),
        };
        if !rank_ok {
            return StatusCode::BAD_TYPE_MISMATCH;
        }
        if !self.element_type_ok(expected, data_type, value) {
            return StatusCode::BAD_TYPE_MISMATCH;
        }
        let length = |n: usize| vec![u32::try_from(n).unwrap_or(u32::MAX)];
        let actual = match value {
            Variant::Array(a) => Some(a.dimensions.clone().unwrap_or_else(|| length(a.values.len()))),
            Variant::ByteString(b) if is_bytestring_as_array => Some(length(b.as_bytes().len())),
            _ => None,
        };
        if let (Some(dims), Some(actual)) = (array_dimensions.filter(|d| !d.is_empty()), actual)
            && (dims.len() != actual.len()
                || dims.iter().zip(&actual).any(|(max, got)| *max != 0 && got > max))
        {
            return StatusCode::BAD_TYPE_MISMATCH;
        }
        StatusCode::GOOD
    }

    fn effective_access(v: &VariableAttributes, ctx: &AccessContext) -> (AccessLevelType, AccessLevelType) {
        let user = if ctx.user_is_admin {
            v.access_level
        } else {
            AccessLevelType(v.access_level.0 & v.user_access_level.0)
        };
        (v.access_level, user)
    }

    fn effective_write_mask(node: &Node, ctx: &AccessContext) -> u32 {
        if ctx.user_is_admin {
            node.write_mask
        } else {
            node.write_mask & node.user_write_mask
        }
    }

    /// Access level and user access level, the latter also masked by the role permissions
    /// (Read => CurrentRead, Write => CurrentWrite, ReadHistory => HistoryRead,
    /// Insert/Modify/DeleteHistory => HistoryWrite) when RolePermissions apply.
    pub(crate) fn user_access(
        &self,
        node: &Node,
        v: &VariableAttributes,
        ctx: &AccessContext,
    ) -> (AccessLevelType, AccessLevelType) {
        let (access, mut user) = Self::effective_access(v, ctx);
        if let Some(p) = self.enforced_permissions(&node.node_id, ctx) {
            let mut mask = !(AccessLevelType::CURRENT_READ.0
                | AccessLevelType::CURRENT_WRITE.0
                | AccessLevelType::HISTORY_READ.0
                | AccessLevelType::HISTORY_WRITE.0);
            if p.contains(PermissionType::READ) {
                mask |= AccessLevelType::CURRENT_READ.0;
            }
            if p.contains(PermissionType::WRITE) {
                mask |= AccessLevelType::CURRENT_WRITE.0;
            }
            if p.contains(PermissionType::READ_HISTORY) {
                mask |= AccessLevelType::HISTORY_READ.0;
            }
            if p.0
                & (PermissionType::INSERT_HISTORY.0
                    | PermissionType::MODIFY_HISTORY.0
                    | PermissionType::DELETE_HISTORY.0)
                != 0
            {
                mask |= AccessLevelType::HISTORY_WRITE.0;
            }
            user = AccessLevelType(user.0 & mask);
        }
        (access, user)
    }

    /// UserWriteMask, also cleared when the role permissions deny WriteAttribute.
    fn user_write_mask(&self, node: &Node, ctx: &AccessContext) -> u32 {
        let m = Self::effective_write_mask(node, ctx);
        match self.enforced_permissions(&node.node_id, ctx) {
            Some(p) if !p.contains(PermissionType::WRITE_ATTRIBUTE) => 0,
            _ => m,
        }
    }

    // ----------------------------------------------------------------- Read

    /// Read one attribute (Read service, one ReadValueId).
    ///
    /// Errors are returned as a DataValue with a bad status: `BadNodeIdUnknown`,
    /// `BadAttributeIdInvalid` (attribute not supported by the node class, RolePermissions,
    /// UserRolePermissions, AccessRestrictions), `BadNotReadable`, `BadUserAccessDenied`,
    /// `BadIndexRangeInvalid` / `BadIndexRangeNoData`, `BadDataEncodingInvalid` /
    /// `BadDataEncodingUnsupported`, `BadTimestampsToReturnInvalid`.
    ///
    /// Timestamps (Value attribute only): the source timestamp is the stored one (now for
    /// bound variables that do not provide one), the server timestamp is now; they are
    /// filtered according to `timestamps`. `max_age_ms` is ignored: values are always
    /// current. Bound getters are called under the caller's lock.
    #[allow(clippy::too_many_arguments)]
    pub fn read(
        &self,
        id: &NodeId,
        attribute: AttributeId,
        index_range: Option<&NumericRange>,
        data_encoding: &QualifiedName,
        timestamps: TimestampsToReturn,
        max_age_ms: f64,
        ctx: &AccessContext,
    ) -> DataValue {
        let _ = max_age_ms;
        if timestamps == TimestampsToReturn::Invalid {
            return DataValue::from_status(StatusCode::BAD_TIMESTAMPS_TO_RETURN_INVALID);
        }
        let Some(node) = self.nodes.get(id) else {
            return DataValue::from_status(StatusCode::BAD_NODE_ID_UNKNOWN);
        };
        let range = match IndexRange::from_option(index_range) {
            Ok(r) => r,
            Err(s) => return DataValue::from_status(s),
        };
        let browse_like = !matches!(attribute, AttributeId::Value | AttributeId::RolePermissions);
        if let Err(s) = self.check_channel_access(id, ctx, browse_like) {
            return DataValue::from_status(s);
        }
        if attribute != AttributeId::Value {
            if !data_encoding.is_null() {
                return DataValue::from_status(StatusCode::BAD_DATA_ENCODING_INVALID);
            }
            if let Some(p) = self.enforced_permissions(id, ctx) {
                let needed = if attribute == AttributeId::RolePermissions {
                    PermissionType::READ_ROLE_PERMISSIONS
                } else {
                    PermissionType::BROWSE
                };
                if !p.contains(needed) {
                    return DataValue::from_status(StatusCode::BAD_USER_ACCESS_DENIED);
                }
            }
            return match self.read_non_value(node, attribute, ctx) {
                Ok(v) => match range {
                    None => DataValue::new(v),
                    Some(r) => match r.read(&v) {
                        Ok(v) => DataValue::new(v),
                        Err(_) => DataValue::from_status(StatusCode::BAD_INDEX_RANGE_NO_DATA),
                    },
                },
                Err(s) => DataValue::from_status(s),
            };
        }
        let mut dv = match &node.kind {
            NodeKind::Variable(v) => {
                let (access, user) = self.user_access(node, v, ctx);
                if !access.contains(AccessLevelType::CURRENT_READ) {
                    return DataValue::from_status(StatusCode::BAD_NOT_READABLE);
                }
                if !user.contains(AccessLevelType::CURRENT_READ) {
                    return DataValue::from_status(StatusCode::BAD_USER_ACCESS_DENIED);
                }
                if let Some(s) = self.check_data_encoding(&v.data_type, data_encoding) {
                    return DataValue::from_status(s);
                }
                match &v.value {
                    _ if self.user_values.contains_key(id) => {
                        let mut dv = self.user_values.get(id).map(|get| get(ctx)).unwrap_or_default();
                        dv.source_timestamp.get_or_insert_with(DateTime::now);
                        dv
                    }
                    VariableValue::Static(dv) => dv.clone(),
                    VariableValue::Bound { get, .. } => {
                        let mut dv = get();
                        if dv.source_timestamp.is_none() {
                            dv.source_timestamp = Some(DateTime::now());
                        }
                        dv
                    }
                }
            }
            NodeKind::VariableType(t) => {
                if let Some(s) = self.check_data_encoding(&t.data_type, data_encoding) {
                    return DataValue::from_status(s);
                }
                t.value.clone()
            }
            _ => return DataValue::from_status(StatusCode::BAD_ATTRIBUTE_ID_INVALID),
        };
        if dv.value.is_none() && dv.status.is_none() {
            dv.value = Some(Variant::Empty);
        }
        if let Some(r) = range
            && !dv.status().is_bad()
        {
            match dv.value.as_ref().map(|v| r.read(v)) {
                Some(Ok(v)) => dv.value = Some(v),
                Some(Err(s)) => return DataValue::from_status(s),
                None => return DataValue::from_status(StatusCode::BAD_INDEX_RANGE_NO_DATA),
            }
        }
        apply_timestamps(&mut dv, timestamps);
        dv
    }

    /// Whether the caller may read the Value attribute now, without reading it: `Good`,
    /// `BadNodeIdUnknown`, `BadAttributeIdInvalid` (no Value attribute),
    /// `BadSecurityModeInsufficient`, `BadNotReadable` or `BadUserAccessDenied`. Used by
    /// monitored items fed by [`watch_value`](Self::watch_value), whose values do not go
    /// through [`read`](Self::read).
    pub fn check_value_readable(&self, id: &NodeId, ctx: &AccessContext) -> StatusCode {
        let Some(node) = self.nodes.get(id) else {
            return StatusCode::BAD_NODE_ID_UNKNOWN;
        };
        if let Err(s) = self.check_channel_access(id, ctx, false) {
            return s;
        }
        match &node.kind {
            NodeKind::Variable(v) => {
                let (access, user) = self.user_access(node, v, ctx);
                if !access.contains(AccessLevelType::CURRENT_READ) {
                    StatusCode::BAD_NOT_READABLE
                } else if !user.contains(AccessLevelType::CURRENT_READ) {
                    StatusCode::BAD_USER_ACCESS_DENIED
                } else {
                    StatusCode::GOOD
                }
            }
            NodeKind::VariableType(_) => StatusCode::GOOD,
            _ => StatusCode::BAD_ATTRIBUTE_ID_INVALID,
        }
    }

    fn check_data_encoding(&self, data_type: &NodeId, encoding: &QualifiedName) -> Option<StatusCode> {
        if encoding.is_null() {
            return None;
        }
        let structured = self
            .expected_type(data_type)
            .is_some_and(|e| matches!(e, Expected::Structure | Expected::Any));
        if !structured {
            return Some(StatusCode::BAD_DATA_ENCODING_INVALID);
        }
        if encoding.namespace_index == 0 && encoding.name.as_str() == ids::DEFAULT_BINARY {
            None
        } else {
            Some(StatusCode::BAD_DATA_ENCODING_UNSUPPORTED)
        }
    }

    fn read_non_value(
        &self,
        node: &Node,
        attribute: AttributeId,
        ctx: &AccessContext,
    ) -> Result<Variant, StatusCode> {
        use AttributeId as A;
        let invalid = Err(StatusCode::BAD_ATTRIBUTE_ID_INVALID);
        let v = match (attribute, &node.kind) {
            (A::NodeId, _) => Variant::from(node.node_id.clone()),
            (A::NodeClass, _) => Variant::Int32(node.node_class().as_i32()),
            (A::BrowseName, _) => Variant::from(node.browse_name.clone()),
            (A::DisplayName, _) => Variant::from(node.display_name.clone()),
            (A::Description, _) => Variant::from(node.description.clone()),
            (A::WriteMask, _) => Variant::UInt32(node.write_mask),
            (A::UserWriteMask, _) => Variant::UInt32(self.user_write_mask(node, ctx)),
            (A::IsAbstract, NodeKind::ObjectType(t)) => Variant::Boolean(t.is_abstract),
            (A::IsAbstract, NodeKind::VariableType(t)) => Variant::Boolean(t.is_abstract),
            (A::IsAbstract, NodeKind::ReferenceType(t)) => Variant::Boolean(t.is_abstract),
            (A::IsAbstract, NodeKind::DataType(t)) => Variant::Boolean(t.is_abstract),
            (A::Symmetric, NodeKind::ReferenceType(t)) => Variant::Boolean(t.symmetric),
            (A::InverseName, NodeKind::ReferenceType(t)) => {
                Variant::from(t.inverse_name.clone().unwrap_or_default())
            }
            (A::ContainsNoLoops, NodeKind::View(v)) => Variant::Boolean(v.contains_no_loops),
            (A::EventNotifier, NodeKind::View(v)) => Variant::Byte(v.event_notifier),
            (A::EventNotifier, NodeKind::Object(o)) => Variant::Byte(o.event_notifier),
            (A::DataType, NodeKind::Variable(v)) => Variant::from(v.data_type.clone()),
            (A::DataType, NodeKind::VariableType(v)) => Variant::from(v.data_type.clone()),
            (A::ValueRank, NodeKind::Variable(v)) => Variant::Int32(v.value_rank),
            (A::ValueRank, NodeKind::VariableType(v)) => Variant::Int32(v.value_rank),
            (A::ArrayDimensions, NodeKind::Variable(v)) => dims_variant(v.array_dimensions.as_deref()),
            (A::ArrayDimensions, NodeKind::VariableType(v)) => dims_variant(v.array_dimensions.as_deref()),
            (A::AccessLevel, NodeKind::Variable(v)) => Variant::Byte(v.access_level.0),
            (A::UserAccessLevel, NodeKind::Variable(v)) => Variant::Byte(self.user_access(node, v, ctx).1.0),
            (A::AccessLevelEx, NodeKind::Variable(v)) => Variant::UInt32(u32::from(v.access_level.0)),
            (A::MinimumSamplingInterval, NodeKind::Variable(v)) => {
                Variant::Double(v.minimum_sampling_interval)
            }
            (A::Historizing, NodeKind::Variable(v)) => Variant::Boolean(v.historizing),
            (A::Executable, NodeKind::Method(m)) => Variant::Boolean(m.executable),
            (A::UserExecutable, NodeKind::Method(m)) => Variant::Boolean(
                m.executable
                    && (ctx.user_is_admin || m.user_executable)
                    && self
                        .enforced_permissions(&node.node_id, ctx)
                        .is_none_or(|p| p.contains(PermissionType::CALL)),
            ),
            (A::RolePermissions, _) => match self.effective_role_permissions(&node.node_id) {
                Some(list) => role_permissions_variant(list.to_vec()),
                None => return invalid,
            },
            (A::UserRolePermissions, _) => match self.user_role_permissions(&node.node_id, ctx) {
                Some(list) => role_permissions_variant(list),
                None => return invalid,
            },
            (A::AccessRestrictions, _) => match self.access_restrictions(&node.node_id) {
                Some(r) => Variant::UInt16(r.0),
                None => return invalid,
            },
            (A::DataTypeDefinition, NodeKind::DataType(d)) => match &d.definition {
                Some(eo) => Variant::from(eo.clone()),
                None => return invalid,
            },
            _ => return invalid,
        };
        Ok(v)
    }

    // ----------------------------------------------------------------- Write

    /// Write one attribute (Write service, one WriteValue).
    ///
    /// Value attribute: requires CurrentWrite in AccessLevel (`BadNotWritable`) and in the
    /// user access level (`BadUserAccessDenied`); the value must match DataType (subtypes
    /// accepted), ValueRank and ArrayDimensions (`BadTypeMismatch`); a status / source or
    /// server timestamp in the written value needs the StatusWrite / TimestampWrite access
    /// bits (`BadWriteNotSupported`). With an index range only the selected elements are
    /// replaced. Bound variables call their setter (`BadNotWritable` without setter).
    ///
    /// Other attributes are writable when the corresponding WriteMask (and UserWriteMask for
    /// non-administrators) bit is set: BrowseName, DisplayName, Description, AccessLevel,
    /// UserAccessLevel, MinimumSamplingInterval, Historizing, Executable, UserExecutable,
    /// EventNotifier, IsAbstract, Symmetric, InverseName, ContainsNoLoops, ValueRank,
    /// ArrayDimensions, DataType, WriteMask, UserWriteMask.
    pub fn write(
        &mut self,
        id: &NodeId,
        attribute: AttributeId,
        index_range: Option<&NumericRange>,
        value: &DataValue,
        ctx: &AccessContext,
    ) -> StatusCode {
        let Some(node) = self.nodes.get(id) else {
            return StatusCode::BAD_NODE_ID_UNKNOWN;
        };
        if let Err(s) = self.check_channel_access(id, ctx, false) {
            return s;
        }
        let range = match IndexRange::from_option(index_range) {
            Ok(r) => r,
            Err(s) => return s,
        };
        if attribute != AttributeId::Value {
            if range.is_some() {
                return StatusCode::BAD_INDEX_RANGE_NO_DATA;
            }
            return self.write_non_value(id, attribute, value, ctx);
        }
        let NodeKind::Variable(v) = &node.kind else {
            return if matches!(node.kind, NodeKind::VariableType(_)) {
                StatusCode::BAD_NOT_WRITABLE
            } else {
                StatusCode::BAD_ATTRIBUTE_ID_INVALID
            };
        };
        let (access, user) = self.user_access(node, v, ctx);
        if !access.contains(AccessLevelType::CURRENT_WRITE) {
            return StatusCode::BAD_NOT_WRITABLE;
        }
        if !user.contains(AccessLevelType::CURRENT_WRITE) {
            return StatusCode::BAD_USER_ACCESS_DENIED;
        }
        if value.status.is_some_and(|s| s != StatusCode::GOOD)
            && !access.contains(AccessLevelType::STATUS_WRITE)
        {
            return StatusCode::BAD_WRITE_NOT_SUPPORTED;
        }
        if (value.source_timestamp.is_some() || value.server_timestamp.is_some())
            && !access.contains(AccessLevelType::TIMESTAMP_WRITE)
        {
            return StatusCode::BAD_WRITE_NOT_SUPPORTED;
        }
        let Some(new_value) = value.value.as_ref() else {
            return StatusCode::BAD_TYPE_MISMATCH;
        };
        let final_value = match &range {
            None => {
                let s = self.check_value(
                    &v.data_type,
                    v.value_rank,
                    v.array_dimensions.as_deref(),
                    new_value,
                );
                if s.is_bad() {
                    return s;
                }
                new_value.clone()
            }
            Some(r) => {
                // the written slice must have the element type of the variable
                let s = self.check_value(&v.data_type, -2, None, new_value);
                if s.is_bad() {
                    return s;
                }
                let current = match &v.value {
                    VariableValue::Static(dv) => dv.value.clone().unwrap_or_default(),
                    VariableValue::Bound { get, .. } => get().value.unwrap_or_default(),
                };
                match r.write(&current, new_value) {
                    Ok(x) => x,
                    Err(s) => return s,
                }
            }
        };
        let now = DateTime::now();
        let mut dv = DataValue {
            value: Some(final_value),
            status: value.status,
            source_timestamp: value.source_timestamp.or(Some(now)),
            source_picoseconds: value.source_picoseconds,
            server_timestamp: value.server_timestamp.or(Some(now)),
            server_picoseconds: value.server_picoseconds,
        };
        if dv.status == Some(StatusCode::GOOD) {
            dv.status = None;
        }
        let setter = match &v.value {
            VariableValue::Bound { set: Some(set), .. } => Some(set.clone()),
            VariableValue::Bound { set: None, .. } => return StatusCode::BAD_NOT_WRITABLE,
            VariableValue::Static(_) => None,
        };
        if let Some(set) = setter {
            let s = set(&dv);
            if s.is_bad() {
                return s;
            }
        } else if let Some(NodeKind::Variable(v)) = self.nodes.get_mut(id).map(|n| &mut n.kind) {
            v.value = VariableValue::Static(dv.clone());
        }
        self.notify(id, &dv);
        StatusCode::GOOD
    }

    fn write_non_value(
        &mut self,
        id: &NodeId,
        attribute: AttributeId,
        value: &DataValue,
        ctx: &AccessContext,
    ) -> StatusCode {
        use AttributeId as A;
        let Some(node) = self.nodes.get(id) else {
            return StatusCode::BAD_NODE_ID_UNKNOWN;
        };
        if matches!(attribute, A::RolePermissions | A::AccessRestrictions) {
            return self.write_security_attribute(id, attribute, value, ctx);
        }
        if let Some(p) = self.enforced_permissions(id, ctx) {
            let needed = if attribute == A::Historizing {
                PermissionType::WRITE_HISTORIZING
            } else {
                PermissionType::WRITE_ATTRIBUTE
            };
            if !p.contains(needed) {
                return StatusCode::BAD_USER_ACCESS_DENIED;
            }
        }
        // attribute must exist on this node class
        if self.read_non_value(node, attribute, ctx).is_err() {
            return StatusCode::BAD_ATTRIBUTE_ID_INVALID;
        }
        let Some(bit) = write_mask_bit(attribute) else {
            return StatusCode::BAD_NOT_WRITABLE;
        };
        if node.write_mask & bit == 0 {
            return StatusCode::BAD_NOT_WRITABLE;
        }
        if Self::effective_write_mask(node, ctx) & bit == 0 {
            return StatusCode::BAD_USER_ACCESS_DENIED;
        }
        let Some(v) = value.value.as_ref() else {
            return StatusCode::BAD_TYPE_MISMATCH;
        };
        let mismatch = StatusCode::BAD_TYPE_MISMATCH;
        let Some(node) = self.nodes.get_mut(id) else {
            return StatusCode::BAD_NODE_ID_UNKNOWN;
        };
        match (attribute, &mut node.kind, v) {
            (A::BrowseName, _, Variant::QualifiedName(q)) => node.browse_name = (**q).clone(),
            (A::DisplayName, _, Variant::LocalizedText(t)) => node.display_name = (**t).clone(),
            (A::Description, _, Variant::LocalizedText(t)) => node.description = (**t).clone(),
            (A::WriteMask, _, Variant::UInt32(m)) => node.write_mask = *m,
            (A::UserWriteMask, _, Variant::UInt32(m)) => node.user_write_mask = *m,
            (A::IsAbstract, NodeKind::ObjectType(t), Variant::Boolean(b)) => t.is_abstract = *b,
            (A::IsAbstract, NodeKind::VariableType(t), Variant::Boolean(b)) => t.is_abstract = *b,
            (A::IsAbstract, NodeKind::ReferenceType(t), Variant::Boolean(b)) => t.is_abstract = *b,
            (A::IsAbstract, NodeKind::DataType(t), Variant::Boolean(b)) => t.is_abstract = *b,
            (A::Symmetric, NodeKind::ReferenceType(t), Variant::Boolean(b)) => t.symmetric = *b,
            (A::InverseName, NodeKind::ReferenceType(t), Variant::LocalizedText(l)) => {
                t.inverse_name = Some((**l).clone());
            }
            (A::ContainsNoLoops, NodeKind::View(t), Variant::Boolean(b)) => t.contains_no_loops = *b,
            (A::EventNotifier, NodeKind::View(t), Variant::Byte(b)) => t.event_notifier = *b,
            (A::EventNotifier, NodeKind::Object(t), Variant::Byte(b)) => t.event_notifier = *b,
            (A::AccessLevel, NodeKind::Variable(t), Variant::Byte(b)) => t.access_level = AccessLevelType(*b),
            (A::UserAccessLevel, NodeKind::Variable(t), Variant::Byte(b)) => {
                t.user_access_level = AccessLevelType(*b)
            }
            (A::MinimumSamplingInterval, NodeKind::Variable(t), Variant::Double(d)) => {
                t.minimum_sampling_interval = *d
            }
            (A::Historizing, NodeKind::Variable(t), Variant::Boolean(b)) => t.historizing = *b,
            (A::ValueRank, NodeKind::Variable(t), Variant::Int32(r)) => t.value_rank = *r,
            (A::ValueRank, NodeKind::VariableType(t), Variant::Int32(r)) => t.value_rank = *r,
            (A::DataType, NodeKind::Variable(t), Variant::NodeId(n)) => t.data_type = (**n).clone(),
            (A::DataType, NodeKind::VariableType(t), Variant::NodeId(n)) => t.data_type = (**n).clone(),
            (A::ArrayDimensions, NodeKind::Variable(t), Variant::Array(a)) => match &a.values {
                opcua_rs_types::ArrayValues::UInt32(d) => t.array_dimensions = Some(d.clone()),
                _ => return mismatch,
            },
            (A::ArrayDimensions, NodeKind::VariableType(t), Variant::Array(a)) => match &a.values {
                opcua_rs_types::ArrayValues::UInt32(d) => t.array_dimensions = Some(d.clone()),
                _ => return mismatch,
            },
            (A::AccessLevelEx | A::DataTypeDefinition, ..) => return StatusCode::BAD_WRITE_NOT_SUPPORTED,
            (A::Executable, NodeKind::Method(m), Variant::Boolean(b)) => m.executable = *b,
            (A::UserExecutable, NodeKind::Method(m), Variant::Boolean(b)) => m.user_executable = *b,
            (_, _, _) => {
                return if write_mask_bit(attribute).is_some()
                    && attribute != A::NodeId
                    && attribute != A::NodeClass
                {
                    mismatch
                } else {
                    StatusCode::BAD_NOT_WRITABLE
                };
            }
        }
        StatusCode::GOOD
    }

    /// Write RolePermissions / AccessRestrictions: needs the WriteRolePermissions
    /// permission (SecurityAdmin when no RolePermissions apply) and, for callers without the
    /// SecurityAdmin role, the corresponding WriteMask / UserWriteMask bit.
    fn write_security_attribute(
        &mut self,
        id: &NodeId,
        attribute: AttributeId,
        value: &DataValue,
        ctx: &AccessContext,
    ) -> StatusCode {
        let Some(node) = self.nodes.get(id) else {
            return StatusCode::BAD_NODE_ID_UNKNOWN;
        };
        let bit = write_mask_bit(attribute).unwrap_or(0);
        if !self.is_security_admin(ctx) {
            if node.write_mask & bit == 0 {
                return StatusCode::BAD_NOT_WRITABLE;
            }
            if Self::effective_write_mask(node, ctx) & bit == 0 {
                return StatusCode::BAD_USER_ACCESS_DENIED;
            }
        }
        if !self.has_permission(id, ctx, PermissionType::WRITE_ROLE_PERMISSIONS) {
            return StatusCode::BAD_USER_ACCESS_DENIED;
        }
        let result = match (attribute, value.value.as_ref()) {
            (AttributeId::AccessRestrictions, Some(Variant::UInt16(r))) => {
                self.set_access_restrictions(id, Some(AccessRestrictionType(*r)))
            }
            (AttributeId::AccessRestrictions, None | Some(Variant::Empty)) => {
                self.set_access_restrictions(id, None)
            }
            (AttributeId::RolePermissions, None | Some(Variant::Empty)) => {
                self.set_role_permissions(id, None)
            }
            (AttributeId::RolePermissions, Some(v)) => match role_permissions_from_variant(v) {
                Some(list) => self.set_role_permissions(id, Some(list)),
                None => return StatusCode::BAD_TYPE_MISMATCH,
            },
            _ => return StatusCode::BAD_TYPE_MISMATCH,
        };
        match result {
            Ok(()) => StatusCode::GOOD,
            Err(e) => e.status_code(),
        }
    }

    // ----------------------------------------------------------------- Browse

    /// Check the view of a Browse request: the null view is accepted; any other view must
    /// be an existing View node (`BadViewIdUnknown`). View filtering is not implemented:
    /// browsing in a view returns the full address space.
    pub fn check_view(&self, view: &ViewDescription) -> Result<(), StatusCode> {
        if view.view_id.is_null() {
            return Ok(());
        }
        match self.nodes.get(&view.view_id) {
            Some(n) if n.node_class() == NodeClass::View => Ok(()),
            _ => Err(StatusCode::BAD_VIEW_ID_UNKNOWN),
        }
    }

    /// Browse one node (Browse service, one BrowseDescription, without continuation points:
    /// all references are returned, in the node's reference order).
    ///
    /// Errors: `BadNodeIdUnknown`, `BadBrowseDirectionInvalid`, `BadReferenceTypeIdInvalid`.
    pub fn browse(
        &self,
        desc: &BrowseDescription,
        ctx: &AccessContext,
    ) -> Result<Vec<ReferenceDescription>, StatusCode> {
        let node = self
            .nodes
            .get(&desc.node_id)
            .ok_or(StatusCode::BAD_NODE_ID_UNKNOWN)?;
        let check_browse = self.has_any_role_permissions();
        if check_browse && !self.is_browsable(&desc.node_id, ctx) {
            return Err(StatusCode::BAD_NODE_ID_UNKNOWN);
        }
        let (fwd, inv) = match desc.browse_direction {
            BrowseDirection::Forward => (true, false),
            BrowseDirection::Inverse => (false, true),
            BrowseDirection::Both => (true, true),
            BrowseDirection::Invalid => return Err(StatusCode::BAD_BROWSE_DIRECTION_INVALID),
        };
        let ref_filter = if desc.reference_type_id.is_null() {
            None
        } else {
            match self.nodes.get(&desc.reference_type_id) {
                Some(n) if n.node_class() == NodeClass::ReferenceType => Some(&desc.reference_type_id),
                _ => return Err(StatusCode::BAD_REFERENCE_TYPE_ID_INVALID),
            }
        };
        let mask = desc.result_mask;
        let mut out = Vec::new();
        for r in &node.references {
            if (r.is_forward && !fwd) || (!r.is_forward && !inv) {
                continue;
            }
            if let Some(rt) = ref_filter {
                let ok = if desc.include_subtypes {
                    self.is_subtype_of(&r.reference_type, rt)
                } else {
                    &r.reference_type == rt
                };
                if !ok {
                    continue;
                }
            }
            if check_browse && !self.is_browsable(&r.target, ctx) {
                continue;
            }
            let target = self.nodes.get(&r.target);
            let class = target.map_or(NodeClass::Unspecified, Node::node_class);
            if desc.node_class_mask != 0 {
                let bit = u32::try_from(class.as_i32()).unwrap_or(0);
                if desc.node_class_mask & bit == 0 {
                    continue;
                }
            }
            let mut rd = ReferenceDescription {
                node_id: ExpandedNodeId::new(r.target.clone()),
                ..Default::default()
            };
            if mask & 1 != 0 {
                rd.reference_type_id = r.reference_type.clone();
            }
            if mask & 2 != 0 {
                rd.is_forward = r.is_forward;
            }
            if mask & 4 != 0 {
                rd.node_class = class;
            }
            if let Some(t) = target {
                if mask & 8 != 0 {
                    rd.browse_name = t.browse_name.clone();
                }
                if mask & 16 != 0 {
                    rd.display_name = t.display_name.clone();
                }
                if mask & 32 != 0
                    && matches!(class, NodeClass::Object | NodeClass::Variable)
                    && let Some(td) = t.type_definition()
                {
                    rd.type_definition = ExpandedNodeId::new(td.clone());
                }
            }
            out.push(rd);
        }
        Ok(out)
    }

    // ----------------------------------------------------------------- TranslateBrowsePaths

    /// Resolve one browse path (TranslateBrowsePathsToNodeIds service).
    ///
    /// `BadNodeIdUnknown` (starting node), `BadNothingToDo` (empty path),
    /// `BadBrowseNameInvalid` (null target name), `BadNoMatch`. Every target lies in this
    /// address space, so `remaining_path_index` is always `u32::MAX`. A null reference type
    /// in an element matches every reference.
    ///
    /// No permission is checked: services use
    /// [`translate_browse_path_for`](Self::translate_browse_path_for).
    pub fn translate_browse_path(&self, path: &BrowsePath) -> BrowsePathResult {
        self.translate(path, None, &mut { MAX_PATH_WORK })
    }

    /// [`translate_browse_path`](Self::translate_browse_path) with the caller's permissions:
    /// nodes without the Browse permission (or whose AccessRestrictions hide them from the
    /// channel) are treated as if they did not exist — `BadNodeIdUnknown` for the starting
    /// node, `BadNoMatch` when no visible target remains.
    pub fn translate_browse_path_for(&self, path: &BrowsePath, ctx: &AccessContext) -> BrowsePathResult {
        self.translate_browse_path_within(path, ctx, &mut { MAX_PATH_WORK })
    }

    /// [`translate_browse_path_for`](Self::translate_browse_path_for) within a budget of examined
    /// references, shared by the paths of a request: `BadTooManyMatches` once it is exhausted.
    pub fn translate_browse_path_within(
        &self,
        path: &BrowsePath,
        ctx: &AccessContext,
        work: &mut usize,
    ) -> BrowsePathResult {
        self.translate(path, self.has_any_role_permissions().then_some(ctx), work)
    }

    fn translate(
        &self,
        path: &BrowsePath,
        ctx: Option<&AccessContext>,
        work: &mut usize,
    ) -> BrowsePathResult {
        let visible = |id: &NodeId| ctx.is_none_or(|c| self.is_browsable(id, c));
        let fail = |s: StatusCode| BrowsePathResult {
            status_code: s,
            targets: None,
        };
        if !self.nodes.contains_key(&path.starting_node) || !visible(&path.starting_node) {
            return fail(StatusCode::BAD_NODE_ID_UNKNOWN);
        }
        let elements = path.relative_path.elements.as_deref().unwrap_or_default();
        if elements.is_empty() {
            return fail(StatusCode::BAD_NOTHING_TO_DO);
        }
        if elements.len() > MAX_PATH_ELEMENTS {
            return fail(StatusCode::BAD_TOO_MANY_OPERATIONS);
        }
        if elements
            .iter()
            .any(|e| e.target_name.is_null() || e.target_name.name.is_empty())
        {
            return fail(StatusCode::BAD_BROWSE_NAME_INVALID);
        }
        let mut current = vec![path.starting_node.clone()];
        for e in elements {
            let mut next: Vec<NodeId> = Vec::new();
            let mut seen: HashSet<&NodeId> = HashSet::new();
            for id in &current {
                let Some(node) = self.nodes.get(id) else { continue };
                match work.checked_sub(node.references.len()) {
                    Some(left) => *work = left,
                    None => {
                        *work = 0;
                        return fail(StatusCode::BAD_TOO_MANY_MATCHES);
                    }
                }
                for r in &node.references {
                    if r.is_forward == e.is_inverse {
                        continue;
                    }
                    if !e.reference_type_id.is_null() {
                        let ok = if e.include_subtypes {
                            self.is_subtype_of(&r.reference_type, &e.reference_type_id)
                        } else {
                            r.reference_type == e.reference_type_id
                        };
                        if !ok {
                            continue;
                        }
                    }
                    if self
                        .nodes
                        .get(&r.target)
                        .is_some_and(|t| t.browse_name == e.target_name)
                        && visible(&r.target)
                        && seen.insert(&r.target)
                    {
                        next.push(r.target.clone());
                        if next.len() >= MAX_PATH_FANOUT {
                            break;
                        }
                    }
                }
            }
            if next.is_empty() {
                return fail(StatusCode::BAD_NO_MATCH);
            }
            current = next;
        }
        BrowsePathResult {
            status_code: StatusCode::GOOD,
            targets: Some(
                current
                    .into_iter()
                    .map(|id| BrowsePathTarget {
                        target_id: ExpandedNodeId::new(id),
                        remaining_path_index: u32::MAX,
                    })
                    .collect(),
            ),
        }
    }

    // ----------------------------------------------------------------- Call

    /// The handler and argument definitions of `object_id.method_id` (Call service).
    ///
    /// Checks: `BadNodeIdUnknown` (object), `BadMethodInvalid` (not a method, or not a
    /// component of the object, of its type definition or supertypes), `BadNotExecutable`
    /// (Executable false), `BadNotImplemented` (no handler bound on the method nor on the
    /// same-named method of the object type). UserExecutable is checked by
    /// [`method_handler_for`](Self::method_handler_for).
    pub fn method_handler(
        &self,
        object_id: &NodeId,
        method_id: &NodeId,
    ) -> Result<(MethodHandler, Vec<Argument>, Vec<Argument>), StatusCode> {
        self.method_handler_for(object_id, method_id, &AccessContext::admin())
    }

    /// [`method_handler`](Self::method_handler) with a user context: also returns
    /// `BadUserAccessDenied` when UserExecutable is false for a non-administrator.
    pub fn method_handler_for(
        &self,
        object_id: &NodeId,
        method_id: &NodeId,
        ctx: &AccessContext,
    ) -> Result<(MethodHandler, Vec<Argument>, Vec<Argument>), StatusCode> {
        let object = self.nodes.get(object_id).ok_or(StatusCode::BAD_NODE_ID_UNKNOWN)?;
        if !matches!(object.node_class(), NodeClass::Object | NodeClass::ObjectType) {
            return Err(StatusCode::BAD_NODE_ID_INVALID);
        }
        let method = self.nodes.get(method_id).ok_or(StatusCode::BAD_METHOD_INVALID)?;
        let NodeKind::Method(m) = &method.kind else {
            return Err(StatusCode::BAD_METHOD_INVALID);
        };
        let is_component_of = |owner: &Node| {
            owner.references.iter().any(|r| {
                r.is_forward
                    && &r.target == method_id
                    && self.is_subtype_of(&r.reference_type, &ids::HAS_COMPONENT)
            })
        };
        // the object itself, then its type definition and supertypes
        let mut owners = vec![object];
        let mut ty = if object.node_class() == NodeClass::ObjectType {
            self.supertype(object_id)
        } else {
            object.type_definition()
        };
        for _ in 0..64 {
            let Some(t) = ty else { break };
            if let Some(n) = self.nodes.get(t) {
                owners.push(n);
            }
            ty = self.supertype(t);
        }
        if !owners.iter().any(|o| is_component_of(o)) {
            return Err(StatusCode::BAD_METHOD_INVALID);
        }
        // the method of a type called on an instance is the one of the instance, with its
        // permissions, when it has its own
        if !is_component_of(object) {
            // a component of the object (HasComponent): the second call never gets here
            let own = object
                .references
                .iter()
                .filter(|r| r.is_forward && self.is_subtype_of(&r.reference_type, &ids::HAS_COMPONENT))
                .filter_map(|r| self.nodes.get(&r.target))
                .find(|n| n.as_method().is_some() && n.browse_name == method.browse_name);
            if let Some(own) = own {
                return self.method_handler_for(object_id, &own.node_id, ctx);
            }
        }
        if !m.executable {
            return Err(StatusCode::BAD_NOT_EXECUTABLE);
        }
        if !ctx.user_is_admin && !m.user_executable {
            return Err(StatusCode::BAD_USER_ACCESS_DENIED);
        }
        self.check_channel_access(object_id, ctx, false)?;
        self.check_channel_access(method_id, ctx, false)?;
        let denied = |id: &NodeId| {
            self.enforced_permissions(id, ctx)
                .is_some_and(|p| !p.contains(PermissionType::CALL))
        };
        if denied(object_id) || denied(method_id) {
            return Err(StatusCode::BAD_USER_ACCESS_DENIED);
        }
        let handler = match &m.handler {
            Some(h) => h.clone(),
            None => owners
                .iter()
                .skip(1)
                .flat_map(|t| t.references.iter())
                .filter(|r| r.is_forward && self.is_subtype_of(&r.reference_type, &ids::HAS_COMPONENT))
                .filter_map(|r| self.nodes.get(&r.target))
                .filter(|n| n.browse_name == method.browse_name)
                .find_map(|n| Some((&n.node_id, n.as_method()?.handler.clone()?)))
                .ok_or(StatusCode::BAD_NOT_IMPLEMENTED)
                .and_then(|(owner, handler)| {
                    // the permissions given to the method that is executed apply too
                    self.check_channel_access(owner, ctx, false)?;
                    if denied(owner) {
                        return Err(StatusCode::BAD_USER_ACCESS_DENIED);
                    }
                    Ok(handler)
                })?,
        };
        let inputs = self.method_arguments(method_id, "InputArguments");
        let outputs = self.method_arguments(method_id, "OutputArguments");
        Ok((handler, inputs, outputs))
    }

    /// Decode the `InputArguments` / `OutputArguments` property of a method.
    pub fn method_arguments(&self, method_id: &NodeId, property: &str) -> Vec<Argument> {
        let Some(id) = self.find_child(method_id, &QualifiedName::new(0, property)) else {
            return Vec::new();
        };
        let value = self.current_value(id);
        arguments_from_variant(value.as_ref().and_then(|v| v.value.as_ref()))
    }
}

fn role_permissions_variant(list: Vec<RolePermissionType>) -> Variant {
    let list: Vec<opcua_rs_types::ExtensionObject> = list
        .into_iter()
        .map(opcua_rs_types::ExtensionObject::from_value)
        .collect();
    Variant::Array(Box::new(opcua_rs_types::VariantArray::new(list.into())))
}

/// Decode a RolePermissions value (array of `RolePermissionType` extension objects).
pub(crate) fn role_permissions_from_variant(v: &Variant) -> Option<Vec<RolePermissionType>> {
    let decode = |eo: &opcua_rs_types::ExtensionObject| {
        eo.inner_as::<RolePermissionType>().cloned().or_else(|| {
            eo.decode_inner::<RolePermissionType>(&opcua_rs_types::DecodingOptions::default())
                .ok()
        })
    };
    match v {
        Variant::ExtensionObject(eo) => decode(eo).map(|r| vec![r]),
        Variant::Array(a) => match &a.values {
            opcua_rs_types::ArrayValues::ExtensionObject(list) => list.iter().map(decode).collect(),
            _ => None,
        },
        _ => None,
    }
}

fn dims_variant(d: Option<&[u32]>) -> Variant {
    match d {
        Some(d) => Variant::from(d.to_vec()),
        None => Variant::Empty,
    }
}

fn apply_timestamps(dv: &mut DataValue, ts: TimestampsToReturn) {
    let now = DateTime::now();
    match ts {
        TimestampsToReturn::Source => {
            dv.server_timestamp = None;
            dv.server_picoseconds = None;
        }
        TimestampsToReturn::Server => {
            dv.source_timestamp = None;
            dv.source_picoseconds = None;
            dv.server_timestamp = Some(now);
            dv.server_picoseconds = None;
        }
        TimestampsToReturn::Both => {
            dv.server_timestamp = Some(now);
            dv.server_picoseconds = None;
        }
        _ => {
            dv.source_timestamp = None;
            dv.source_picoseconds = None;
            dv.server_timestamp = None;
            dv.server_picoseconds = None;
        }
    }
}
