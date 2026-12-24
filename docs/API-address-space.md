# opcua-rs-address-space — API reference

In-memory OPC UA address space with the standard nodeset. Port of the node-opcua packages
`node-opcua-address-space`, `-address-space-base`, `-nodesets` and `-model`.
Everything is re-exported at the crate root: `use opcua_rs_address_space::*;`.

## Standard namespace 0 and startup time

`AddressSpace::new_standard()` builds namespace 0 (all 5 477 nodes of
`schemas/Opc.Ua.NodeSet2.xml` 1.05.07: 912 objects, 3 370 variables, 462 methods, 281 object
types, 64 variable types, 308 data types, 80 reference types) without parsing XML.

* The XML is preprocessed **ahead of time** by the crate's own nodeset loader into a compact
  binary snapshot (`src/ns0.bin`, ~1.2 MiB, OPC UA binary encoding of opcua-rs-types),
  embedded with `include_bytes!` and decoded at startup.
* Regenerate it with `cargo run -p opcua-rs-address-space --example generate_ns0`; the test
  `tests/ns0_up_to_date.rs` fails when the committed file is stale (same convention as the
  generated code of opcua-rs-types).
* Why a committed generator output rather than `build.rs`: the runtime loader
  (`load_nodeset_xml`) and the preprocessing share one implementation; a build script would
  need opcua-rs-types as a build dependency (compiled twice, ~90 k generated lines) and would
  re-parse 4 MB of XML on every clean build; a committed blob is deterministic and reviewable
  through the up-to-date test.

Measured (`cargo test --release -p opcua-rs-address-space --test startup -- --nocapture`):

| profile | `new_standard()` |
|---|---|
| release | ~6–8 ms |
| debug | ~50 ms |

Memory: ~6.5 MiB of heap per standard address space (RSS delta).

## Data model

```rust
pub struct AddressSpace { .. }      // Send + Sync, no internal lock (see Locking)
pub struct Node {                    // read-only access through find_node()
    pub node_id: NodeId, pub browse_name: QualifiedName, pub display_name: LocalizedText,
    pub description: LocalizedText, pub write_mask: u32, pub user_write_mask: u32,
    pub references: Vec<Reference>,  // insertion order = browse order
    pub kind: NodeKind,              // Object / Variable / Method / ObjectType / VariableType /
}                                    // ReferenceType / DataType / View (+ attributes)
pub struct Reference { pub reference_type: NodeId, pub is_forward: bool, pub target: NodeId }
pub enum VariableValue { Static(DataValue), Bound { get: ValueGetter, set: Option<ValueSetter> } }
pub type ValueGetter = Arc<dyn Fn() -> DataValue + Send + Sync>;
pub type ValueSetter = Arc<dyn Fn(&DataValue) -> StatusCode + Send + Sync>;
pub type MethodHandler = Arc<dyn Fn(&MethodContext, Vec<Variant>) -> Result<Vec<Variant>, StatusCode> + Send + Sync>;
pub struct AccessContext { pub user_is_admin: bool, pub user_name: Option<String> }
pub struct MethodContext { pub object_id, pub method_id, pub user_is_admin, pub user_name }
```

Every reference between two nodes of the address space is stored on both nodes (forward on
the source, inverse on the target). The type hierarchy (`HasSubtype`) is cached in a parent
map, so `is_subtype_of` costs one hash lookup per level.

Access rules: administrators (`user_is_admin`) get the node `AccessLevel` / `WriteMask` /
`Executable`; other users get `AccessLevel & UserAccessLevel`, `WriteMask & UserWriteMask`,
`Executable && UserExecutable` (set with `VariableOptions::user_access_level`,
`MethodOptions::user_executable`). On top of that, nodes with RolePermissions (or in a
namespace with DefaultRolePermissions) are restricted by the permissions of the caller's
roles (see [Roles and permissions](#roles-and-permissions)).

## node-opcua → opcua-rs

| node-opcua | opcua-rs |
|---|---|
| `addressSpace = AddressSpace.create(); generateAddressSpace(addressSpace, [nodesets.standard])` | `AddressSpace::new_standard()?` |
| `generateAddressSpace(addressSpace, ["my.NodeSet2.xml"])` | `load_nodeset_xml(&mut space, &xml)?` |
| `addressSpace.registerNamespace(uri)` / `getNamespaceIndex(uri)` | `space.register_namespace(uri)` / `space.namespace_index(uri)` |
| `addressSpace.getOwnNamespace()` | `space.namespace(ns)` (a `NamespaceBuilder`) |
| `namespace.addFolder(parent, { browseName })` | `ns.add_folder(&parent, "Name")` (`try_add_folder` returns the error) |
| `namespace.addObject({ browseName, organizedBy, typeDefinition })` | `ns.add_object(ObjectOptions { browse_name, organized_by: Some(..), type_definition, ..Default::default() })?` |
| `namespace.addVariable({ componentOf, browseName, dataType: "Double", value: { get, set } })` | `ns.add_variable(VariableOptions { component_of: Some(..), browse_name, data_type: DataTypeId::Double.into(), value: VariableValue::Bound { get, set }, ..Default::default() })?` |
| `namespace.addVariable({ propertyOf, ... })` | `VariableOptions { property_of: Some(..), .. }` (PropertyType) or `ns.add_property(..)` |
| `namespace.addMethod(obj, { inputArguments, outputArguments })` + `method.bindMethod(fn)` | `ns.add_method(MethodOptions { component_of, input_arguments, output_arguments, handler, ..Default::default() })?` |
| `method.bindMethod(fn)` on an existing (ns0) method | `space.bind_method(&id, handler)?` |
| `variable.bindVariable({ get, set })` | `space.bind_variable(&id, get, set)?` |
| `variable.setValueFromSource(variant)` | `space.set_value(&id, DataValue::new(v))` |
| `node.addReference({ referenceType, nodeId, isForward })` | `ns.add_reference(&src, &ref_type, &target, is_forward)?` |
| `namespace.deleteNode(node)` | `ns.delete_node(&id)?` / `space.delete_node_recursive(&id)?` |
| `addressSpace.findNode(nodeId)` | `space.find_node(&id)` |
| `node.readAttribute(context, attributeId, indexRange)` | `space.read(&id, attr, range, &encoding, timestamps, max_age, &ctx)` |
| `node.writeAttribute(context, writeValue)` | `space.write(&id, attr, range, &data_value, &ctx)` |
| `node.browseNode(browseDescription)` | `space.browse(&desc, &ctx)?` |
| `addressSpace.browsePath(browsePath)` | `space.translate_browse_path(&path)` |
| `makeBrowsePath(root, "/Objects/Server.ServerStatus")` | `space.resolve_path(&root, "/Objects/Server.ServerStatus")?` / `parse_relative_path(&space, s)?` |
| `dataType.isSubtypeOf(base)` | `space.is_subtype_of(&ty, &base)` |
| `engine.bindServerStatus / ServerCapabilities` | `space.install_server_object(ServerObjectInfo { .. })?` |
| `object.raiseEvent(...)`, alarms | see [Events](#events), [Conditions and alarms](#conditions-and-alarms) |
| `variable.on("value_changed", ...)` | `space.watch_value(&id)` → `tokio::sync::watch::Receiver<DataValue>` |

## Example

```rust
use std::sync::Arc;
use opcua_rs_address_space::*;
use opcua_rs_types::*;

let mut space = AddressSpace::new_standard()?;
space.install_server_object(ServerObjectInfo {
    product_uri: "urn:example:server".into(),
    product_name: "Example".into(),
    application_uri: "urn:example-host:server".into(),
    ..Default::default()
})?;
let ns = space.register_namespace("urn:example");
let mut n = space.namespace(ns);
let folder = n.add_folder(&ObjectId::ObjectsFolder.into(), "Plant");
let pump = n.add_object(ObjectOptions {
    browse_name: "Pump".into(),
    organized_by: Some(folder),
    ..Default::default()
})?;
let speed = n.add_variable(VariableOptions {
    browse_name: "Speed".into(),
    component_of: Some(pump.clone()),
    data_type: DataTypeId::Double.into(),
    access_level: AccessLevelType::CURRENT_READ | AccessLevelType::CURRENT_WRITE,
    value: VariableValue::Static(DataValue::new(0.0f64)),
    ..Default::default()
})?;
n.add_method(MethodOptions {
    browse_name: "Start".into(),
    component_of: pump.clone(),
    input_arguments: vec![Argument { name: "rpm".into(), data_type: DataTypeId::Double.into(), value_rank: -1, ..Default::default() }],
    handler: Arc::new(|_ctx, args| { let _ = args; Ok(vec![]) }),
    ..Default::default()
})?;
let mut changes = space.watch_value(&speed).unwrap();
space.set_value(&speed, DataValue::new(1500.0f64));
assert!(changes.has_changed().unwrap());
```

Node ids are generated in the namespace as `ns=<n>;i=1000`, `1001`, ... (skipping ids already
used) unless `node_id: Some(..)` is given (numeric, string, GUID or opaque); duplicates fail
with `AddressSpaceError::NodeIdExists` (`BadNodeIdExists`).

## Service operations (what the server calls)

| method | behaviour |
|---|---|
| `read` | all attributes per node class; unsupported → `BadAttributeIdInvalid` (also RolePermissions, UserRolePermissions, AccessRestrictions when the node has none); role permissions (`BadUserAccessDenied`); Value: `BadNotReadable` / `BadUserAccessDenied`, index range (`BadIndexRangeInvalid` syntax, `BadIndexRangeNoData` outside / non-Value attribute), data encoding (`Default Binary` only, `BadDataEncodingInvalid` for non-structured values or non-Value attributes, `BadDataEncodingUnsupported` otherwise), timestamps filtered per `TimestampsToReturn` (server timestamp = now, source timestamp kept, now for getters without one), `Invalid` → `BadTimestampsToReturnInvalid`. `max_age` is ignored (values are always current). |
| `write` | Value: `BadNotWritable` (AccessLevel), `BadUserAccessDenied`, `BadTypeMismatch` (DataType incl. subtypes, enumerations as Int32, structures checked through their encoding id, ValueRank, ArrayDimensions, null), `BadWriteNotSupported` for status / timestamps without StatusWrite / TimestampWrite, index range writes on arrays / strings / byte strings (exact size). Bound variables call the setter (`BadNotWritable` without one). Other attributes: WriteMask / UserWriteMask bits (`BadNotWritable` / `BadUserAccessDenied`). Watchers are notified on success. |
| `browse` | targets without the Browse permission are hidden (starting node: `BadNodeIdUnknown`); direction, reference type + `include_subtypes`, node class mask, result mask, deterministic order; `BadNodeIdUnknown`, `BadBrowseDirectionInvalid`, `BadReferenceTypeIdInvalid`. All references are returned: the server cuts them per `requestedMaxReferencesPerNode` and manages continuation points. Check the request view first with `check_view` (null view ok, other → must be a View node, else `BadViewIdUnknown`; view filtering itself is not implemented). |
| `translate_browse_path_for` | same with the permissions of the caller: nodes without the Browse permission do not exist (`BadNodeIdUnknown` / `BadNoMatch`). |
| `check_value_readable` | whether the caller may read the Value now (monitored items fed by `watch_value`). |
| `translate_browse_path` | reference type / inverse / include_subtypes per element, null reference type = any, target names compared with namespace; `BadNothingToDo`, `BadBrowseNameInvalid`, `BadNoMatch`, `BadNodeIdUnknown`; `remaining_path_index = u32::MAX`. |
| `method_handler` | object exists (`BadNodeIdUnknown`), method is a `HasComponent` (or subtype) child of the object, its type definition or a supertype (`BadMethodInvalid`), Executable (`BadNotExecutable`), handler bound on the method or on the same-named method of the type (`BadNotImplemented`). `method_handler_for(.., &ctx)` also checks UserExecutable and the Call permission on the object and the method (`BadUserAccessDenied`). Returns the input / output `Argument`s for argument validation. |
| `watch_value` | `tokio::sync::watch` receiver, created lazily per variable, initialised with the current value, updated by successful `write` and `set_value`. Values of bound variables that change on their own are not seen: sample them (`Node::is_bound`). |
| `set_value` | server-side update without checks, sets missing timestamps to now, notifies watchers; on a bound variable only notifies. |

Additional helpers: `check_value` (type check), `builtin_type_of`, `supertype`,
`binary_encoding_of`, `data_type_of_encoding`, `find_child`, `reference_type_by_name`,
`current_value`, `value_binding`, `method_arguments`, `generate_node_id`, `add_node`,
`add_reference`, `delete_reference`, `IndexRange` (NumericRange parsing / application),
`to_snapshot` / `from_snapshot`, `is_data_type`.

## Type instantiation

Port of node-opcua `objectType.instantiate()` / `variableType.instantiate()`.

```rust
let boiler = space.instantiate_object(&boiler_type, InstantiateOptions {
    browse_name: QualifiedName::new(ns, "Boiler1"),
    organized_by: Some(ObjectId::ObjectsFolder.into()),   // or component_of / property_of
    node_id_strategy: NodeIdStrategy::BrowsePath,          // ns=<ns>;s=Boiler1, s=Boiler1-Pipe...
    optionals: vec!["Pipe.Material".into()],               // optional children to create
    ..Default::default()
})?;
let temperature = space.instantiate_variable(&VariableTypeId::AnalogItemType.into(), InstantiateOptions {
    browse_name: QualifiedName::new(ns, "Temperature"),
    component_of: Some(boiler.clone()),
    data_type: Some(DataTypeId::Double.into()),
    value: Some(VariableValue::Static(DataValue::new(21.5f64))),
    access_level: Some(AccessLevelType::CURRENT_READ | AccessLevelType::CURRENT_WRITE),
    ..Default::default()
})?;                                                       // EURange (Mandatory) is created
```

* Copies every InstanceDeclaration of the type, of its supertypes and of the interfaces they
  implement (`HasInterface`) whose ModellingRule is `Mandatory`, plus the `Optional` ones
  listed in `optionals` (browse-name paths relative to the instance, names without namespace
  prefix) or all of them with `all_optionals`. `MandatoryPlaceholder`, `OptionalPlaceholder`,
  `ExposesItsArray` and declarations without ModellingRule are not instantiated. When a
  subtype redeclares a child (same browse name), the most derived declaration wins.
* Recursive: each child gets the children of its own declaration and the mandatory members of
  its type definition. HasComponent / HasProperty / Organizes / HasOrderedComponent... are
  preserved, as are type definitions, attributes (value, data type, value rank, access
  levels, write masks, executable flags) and default values (timestamped now).
* Non-hierarchical references between declarations (`HasCause`, `HasEffect`, ...) are
  recreated between the copies; those to outside nodes are copied as is.
* Methods are copied **without handler**: `method_handler` falls back to the handler bound on
  the same-named method of the type definition (bind it once on the type), or bind one per
  instance with `bind_method`.
* NodeIds: `NodeIdStrategy::Numeric` (default, generated `i=1000...` in the target namespace)
  or `NodeIdStrategy::BrowsePath` (stable strings `<parent>-<BrowseName>`, node-opcua
  convention); `node_id` fixes the root id. Namespace: `namespace`, else that of `node_id`,
  else that of `browse_name` when not 0, else 1 (0 when no other namespace exists).
* `copy_modelling_rules` keeps the ModellingRule on the copies and `modelling_rule` sets the
  one of the root (instantiation inside a type, to build InstanceDeclarations).
* Atomic: everything is planned and validated (ids, collisions) before the first insertion.
  Errors: `NodeNotFound`, `InvalidNodeClass`, `InvalidArgument` (abstract type, empty browse
  name, several parents), `NodeIdExists`, `NamespaceUnknown`, `LimitExceeded` (more than
  `MAX_INSTANTIATE_DEPTH` = 32 levels, e.g. a recursive mandatory child, or
  `MAX_INSTANTIATE_NODES` = 100 000 nodes).
* `space.set_modelling_rule(&id, Some(ModellingRule::Mandatory))` /
  `space.modelling_rule(&id)`: the builders do not set ModellingRules on InstanceDeclarations
  (except `add_method` on an ObjectType, which adds `Mandatory`); set them before
  instantiating a type built in Rust.

## Node management (AddNodes / AddReferences / DeleteNodes / DeleteReferences)

Model-level implementation of Part 4 §5.7, one result per item (the server only decodes the
request and calls these under the write lock):

```rust
let results: Vec<AddNodesResult> = space.add_nodes(&request.nodes_to_add.unwrap_or_default(), &ctx);
let results: Vec<StatusCode> = space.add_references(&items, &ctx);
let results: Vec<StatusCode> = space.delete_nodes(&items, &ctx);
let results: Vec<StatusCode> = space.delete_references(&items, &ctx);
```

| operation | status codes |
|---|---|
| `add_nodes` | `BadParentNodeIdInvalid` (unknown / remote parent), `BadReferenceTypeIdInvalid`, `BadReferenceNotAllowed` (abstract or non-hierarchical reference type, or one that cannot link the parent and the new node class: HasSubtype between types of the same class only, HasProperty to Variables, HasComponent to Objects / Variables / Methods from a suitable parent, types only under their supertype), `BadNodeIdRejected` (remote, unknown namespace, namespace 0, no namespace 1 for generated ids), `BadNodeIdExists`, `BadBrowseNameInvalid`, `BadBrowseNameDuplicated` (sibling with the same browse name), `BadNodeClassInvalid`, `BadTypeDefinitionInvalid` (missing, unknown, abstract or of the wrong class for Objects / Variables, PropertyType required under HasProperty, present for the other classes), `BadNodeAttributesInvalid` (attributes of another class, undecodable, unknown DataType), `BadTypeMismatch` (value vs data type), `BadUserAccessDenied` (no AddNode permission on the parent), `BadTooManyOperations` (> 10 000 items). Objects and Variables are **instantiated** from their type definition (mandatory children created). `SpecifiedAttributes` is honoured: unspecified attributes take defaults (display name = browse name, Executable = true...). |
| `add_references` | `BadSourceNodeIdInvalid`, `BadReferenceTypeIdInvalid`, `BadReferenceNotAllowed` (abstract type, HasSubtype across classes or creating a second supertype / a cycle, a second HasTypeDefinition, HasTypeDefinition to a non type), `BadReferenceLocalOnly` (target server URI / index), `BadTargetNodeIdInvalid`, `BadNodeClassInvalid` (`target_node_class` mismatch), `BadDuplicateReferenceNotAllowed`, `BadUserAccessDenied` (no AddReference permission on the source, or both ends in namespace 0). |
| `delete_nodes` | `BadNodeIdUnknown`, `BadUserAccessDenied` (no DeleteNode permission, namespace 0 nodes). Aggregated children without another parent are deleted too. `delete_target_references = true` removes every reference to the node; `false` removes only the references whose source is the node (the forward references of other nodes are left dangling, per spec). |
| `delete_references` | `BadSourceNodeIdInvalid`, `BadReferenceTypeIdInvalid`, `BadTargetNodeIdInvalid` (remote), `BadUserAccessDenied` (no RemoveReference permission, both ends in namespace 0), `BadNotFound`. `delete_bidirectional` also removes the opposite direction stored on the target. |

The RoleSet, the roles and their properties can only be changed by SecurityAdmin (AddNodes,
AddReferences, DeleteNodes, DeleteReferences).

An inverse reference needs the permission on its target too, and the children deleted with a node need
the DeleteNode permission as well. Members cannot be added to the types of namespace 0. From
1 000 000 nodes (`set_client_node_limit`), AddNodes answers `BadResourceUnavailable`.

Default policy: when no RolePermissions apply, AddNode / DeleteNode / AddReference /
RemoveReference are granted to the ConfigureAdmin and SecurityAdmin roles only (and so to
administrators): anonymous and plain authenticated users get `BadUserAccessDenied`.

## Roles and permissions

Port of node-opcua `node-opcua-role-set-*`, `SessionContext.checkPermission` and
`userManager.getUserRoles`.

* **Well-known roles** (`WellKnownRole::{Anonymous, AuthenticatedUser, Observer, Operator,
  Engineer, Supervisor, ConfigureAdmin, SecurityAdmin, TrustedApplication}`, `.node_id()`)
  are the ns0 objects of `Server.ServerCapabilities.RoleSet`. `new_standard()` maps the
  `Anonymous` role to anonymous sessions and `AuthenticatedUser` to authenticated ones
  (their `Identities` properties).
* **Identity mapping**: `IdentityCriteria::{UserName, Thumbprint (case insensitive),
  Role, GroupId, Anonymous, AuthenticatedUser, Application, X509Subject,
  TrustedApplication}` (`to_rule()` / `from_rule()` ⇄ `IdentityMappingRuleType`).
  `space.roles_for_session(&RoleClaims { identities, application_uri, endpoint_url })` —
  what the server calls at ActivateSession — returns every role whose `Identities` match a
  claim and whose `Applications` / `Endpoints` (allow lists, or deny lists with
  `ApplicationsExclude` / `EndpointsExclude`) accept the client. `roles_for_identity(&c)`
  resolves one claim; `role_info(&role)` returns the configuration of a role.
* **Roles of an `AccessContext`** (`roles_for_context`): `AccessContext::roles` when the server
  set them (`with_roles`, 0.2), else derived from the user: anonymous ⇒ claims `[Anonymous]`;
  user name ⇒ `[AuthenticatedUser, UserName(name)]`; `user_is_admin` ⇒ also
  `SecurityAdmin` and `ConfigureAdmin`. `AccessContext::channel` (`with_channel`) is the
  protection of the secure channel; `None` = internal call, AccessRestrictions not checked.
  `MethodContext` carries both (`access_context()`). `role_revision()` changes with the
  configuration of the roles.
* **Matching rules** (0.2): a role with an `Applications` list, allowed or excluded, is not granted
  to an unauthenticated application (`application_uri: None`); `Endpoints` entries match URL,
  security mode and policy, empty fields matching everything.
* **RoleSet management** (server side, no permission check): `add_role(name,
  namespace_uri)` (a `RoleType` instance under the RoleSet; `InvalidArgument` when empty or
  duplicated), `remove_role` (not the well-known ones), `add_role_identity` /
  `remove_role_identity`, `add_role_application` / `remove_role_application`,
  `add_role_endpoint` / `remove_role_endpoint`, `set_role_exclude_flags`, `role_ids`,
  `is_role`, `role_identities`. Bounds: `MAX_ROLES`, `MAX_ROLE_ENTRIES` (1 000).
* **RoleSet / Role methods**: `AddressSpace::bind_role_methods(&Arc<RwLock<AddressSpace>>)`
  binds `AddRole`, `RemoveRole` (RoleSet and RoleSetType) and `AddIdentity`,
  `RemoveIdentity`, `AddApplication`, `RemoveApplication`, `AddEndpoint`, `RemoveEndpoint`
  (on RoleType, so they serve every role). The handlers keep a `Weak`, take the write lock
  themselves (the server must call method handlers without holding the lock, as
  documented) and require the SecurityAdmin role (`BadUserAccessDenied`); errors:
  `BadInvalidArgument`, `BadBrowseNameDuplicated`, `BadNodeIdUnknown`, `BadNotFound`,
  `BadTypeMismatch`, `BadArgumentsMissing`.
* **Attributes**: `RolePermissions` (the node's own list, else the namespace
  DefaultRolePermissions; `BadAttributeIdInvalid` when neither exists), `UserRolePermissions`
  (the entries of the caller's roles) and `AccessRestrictions` are readable; RolePermissions
  and AccessRestrictions are writable by callers with the WriteRolePermissions permission
  (SecurityAdmin only when no RolePermissions apply) — callers without the SecurityAdmin role
  also need the WriteMask / UserWriteMask bit. Server-side API: `role_permissions`,
  `set_role_permissions`, `effective_role_permissions`, `access_restrictions`,
  `set_access_restrictions`, `default_role_permissions`, `set_default_role_permissions`.
  The XML loader reads `<RolePermissions>`, `AccessRestrictions="..."` and the
  RolePermissions of `<Model>` (DefaultRolePermissions); snapshots keep them.
* **Effective permissions**: `permissions_for(&id, &ctx) -> PermissionType` (union of the
  entries of the caller's roles; without RolePermissions: every permission except
  `ADMIN_ONLY_PERMISSIONS` = AddNode, DeleteNode, AddReference, RemoveReference,
  WriteRolePermissions, which need ConfigureAdmin / SecurityAdmin), `permissions_for_roles`,
  `has_permission`, `check_permission` (→ `BadUserAccessDenied`; use it for HistoryRead /
  HistoryUpdate / event subscriptions: `READ_HISTORY`, `INSERT_HISTORY`...,
  `RECEIVE_EVENTS`), `is_admin_context`, `is_security_admin`,
  `check_access_restrictions(&id, signed, encrypted, in_session)` (→
  `BadSecurityModeInsufficient`).
* **Enforcement in the services**: Read of the Value needs `Read` and other attributes
  `Browse` (RolePermissions: `ReadRolePermissions`); Write of the Value needs `Write`,
  Historizing `WriteHistorizing`, other attributes `WriteAttribute`; UserAccessLevel /
  UserWriteMask / UserExecutable reflect Read, Write, ReadHistory, history updates,
  WriteAttribute and Call; Browse hides targets without `Browse` and a starting node
  without it is `BadNodeIdUnknown`; Call needs `Call` on the object and on the method; node
  management as above. Denials are `BadUserAccessDenied`.
* **0.1 compatibility**: nodes without RolePermissions (in a namespace without
  DefaultRolePermissions) behave exactly as before for read / write / browse / call. The
  standard nodeset carries RolePermissions on ~1 400 security related nodes that would hide
  them from authenticated users: they are served by Read but **not enforced** unless
  `space.set_enforce_standard_role_permissions(true)`. RolePermissions and AccessRestrictions set
  at run time on a namespace 0 node are always enforced.

## Events

```rust
// a custom event type and its source (node-opcua namespace.addEventType, eventSourceOf, notifierOf)
let pump_event = space.add_event_type(ns, "PumpEventType", &ObjectTypeId::BaseEventType.into(),
    &[("PumpId", DataTypeId::UInt32.into())])?;
space.add_event_source(&pump, &speed)?;                 // HasEventSource + SubscribeToEvents bit
space.add_notifier(&ObjectId::Server.into(), &pump)?;   // HasNotifier

// raise: only needs &self, i.e. the read lock of a shared address space
let event = space.raise_event(&speed, &pump_event,
    EventFields::new().message("too fast").severity(700).set("1:PumpId", 7u32))?;

// receive
let rx = space.subscribe_events(1000);                  // bounded queue
if let EventDelivery::Event(e) = rx.recv().await { println!("{}", e.message().text); }
```

* `EventId` (16 bytes, unique), `EventType`, `SourceNode`, `SourceName`, `Time`, `ReceiveTime`,
  `Severity` (1, clamped to 1..=1000) and `Message` (display name of the type) are filled in when absent.
  Fields are named by browse path (`"1:PumpId"`, `"ActiveState.Id"`); fields a type does
  not declare are accepted but clients cannot select them.
* Propagation: `Event::notifiers()` = the source, the nodes reached by inverse `HasEventSource` /
  `HasNotifier` references (subtypes included, cycles tolerated), and always the Server object.
* `raise_event` never blocks and calls no user code: it pushes an `Arc<Event>` into the queue of
  every `EventReceiver`. A full queue loses its oldest event (`rx.dropped()`).

### Event filters

`CompiledEventFilter` (module `events::filter`) is independent of the server; a historian can use
it for HistoryRead of events:

```rust
let c = CompiledEventFilter::compile(&space, &event_filter, &EventFilterLimits::default(), &decoding_options);
c.result;                       // EventFilterResult to return to the client
let filter = c.filter?;         // or BadEventFilterInvalid / BadTooManyOperations
if filter.matches(&*event) { fields.push(filter.select(&*event)); }   // no address space needed
```

`matches` / `select` take any `FilterTarget` (`is_of_type`, `field`); `Event` implements it.

* **Select clauses**: checked against the fields declared by the event types (index rebuilt when
  the nodes change): `BadTypeDefinitionInvalid`, `BadNodeIdUnknown` (no event type has the path),
  `BadBrowseNameInvalid`, `BadAttributeIdInvalid` (only Value, and NodeId for the ConditionId),
  `BadIndexRangeInvalid`. An invalid clause gives null fields; a filter without any valid clause
  is refused. With `typeDefinitionId = BaseEventType` the path applies to every event; with
  another type it is null for the events of other types.
* **Where clause**: Equals, IsNull, GreaterThan(OrEqual), LessThan(OrEqual), Like, Not, Between,
  InList, And, Or, Cast, BitwiseAnd, BitwiseOr, OfType with element, literal and
  simple attribute operands. InView, RelatedTo (`BadFilterOperatorUnsupported`) and
  AttributeOperand are only for queries. Implicit and explicit conversions and type precedence follow
  the tables of Part 4 §7.7; NULL operands give NULL (three-valued And / Or / Not), operands without
  common type give FALSE; an event passes only when the first element is TRUE.
* **Limits** (`EventFilterLimits`): clauses, elements, operands, path length, literal bytes, and a
  budget of work units per evaluation (elements are evaluated once each, `Like` backtracks to the last
  `%` only). Loops are refused; elements that cannot be reached from the first are ignored.

## Conditions and alarms

```rust
let alarm = space.instantiate_exclusive_limit_alarm(LimitAlarmKind::Level, LimitAlarmOptions {
    condition: ConditionOptions {
        browse_name: QualifiedName::new(ns, "LevelAlarm"),
        condition_source: level.clone(),          // SourceNode, HasCondition reference
        component_of: Some(tank),
        confirmable: true, shelvable: true, suppressible: true,
        ..Default::default()
    },
    input_node: level.clone(),
    high_high_limit: Some(90.0), high_limit: Some(80.0),
    severities: LimitSeverities { high_high: Some(900), ..Default::default() },
    deadband: 1.0,
    ..Default::default()
})?;
space.set_value(&level, DataValue::new(85.0));    // (or a client Write) raises the event
```

| node-opcua | opcua-rs |
|---|---|
| `object.raiseEvent(type, data)` | `space.raise_event(&source, &type, EventFields)` |
| `namespace.addEventType` | `space.add_event_type(ns, name, &supertype, &properties)` |
| `eventSourceOf`, `notifierOf` | `space.add_event_source(&notifier, &source)`, `space.add_notifier(&parent, &notifier)` |
| `instantiateExclusiveLimitAlarm`, `...DeviationAlarm` | `instantiate_exclusive_limit_alarm(LimitAlarmKind::{Limit, Level, Deviation, RateOfChange}, ..)` |
| `instantiateNonExclusiveLimitAlarm`, `...DeviationAlarm` | `instantiate_non_exclusive_limit_alarm(kind, ..)` |
| `instantiateOffNormalAlarm`, `instantiateDiscreteAlarm` | `instantiate_off_normal_alarm(..)`, `instantiate_discrete_alarm(..)` |
| `instantiateCondition` | `instantiate_condition(ConditionOptions { type_definition, .. })`, `instantiate_dialog(..)` |
| `alarm.activateAlarm()`, `signalNewCondition` | `set_alarm_active(&id, active, message, severity)` |
| `condition.raiseNewCondition({ message, severity })` | `raise_condition_event(&id, message, severity, needs_acknowledge)` |
| `installAlarmsAndConditionsService()` | `AddressSpace::bind_condition_methods(&shared)` (done by the server) |

* The **state** is in the variables of the instance; `condition_state(&id)` reads it at once. Each
  transition raises an event with a snapshot of all the variables of the instance.
* **Inputs**: Write or `set_value` on the input, a limit, the setpoint or the normal value evaluates
  the alarm at once, in the same call. Inputs bound to a getter are sampled by
  `AddressSpace::poll_alarms(&lock)`, which calls the getters **without** holding the lock and also
  ends the timed shelvings; the server calls it every 200 ms. A bad input value keeps the
  state and updates `Quality`.
* **Acknowledgement**: becoming active or reaching a more severe limit starts a new state to
  acknowledge. Only the EventIds raised since then are accepted (`BadEventIdUnknown` otherwise).
  `ConfirmedState` becomes false when the state is acknowledged. `Retain` = enabled and (active or
  dialog active or not acknowledged or not confirmed).
* **Methods**, with their status codes: Enable / Disable (`BadConditionAlreadyEnabled` / `Disabled`),
  AddComment, Acknowledge (`BadConditionBranchAlreadyAcked`), Confirm
  (`BadConditionBranchAlreadyConfirmed`), TimedShelve / OneShotShelve / Unshelve
  (`BadConditionAlreadyShelved`, `BadConditionNotShelved`, `BadShelvingTimeOutOfRange`), Suppress,
  Unsuppress, RemoveFromService, PlaceInService, Respond (`BadDialogNotActive`,
  `BadDialogResponseInvalid`) and their `2` variants with a comment. On a disabled condition:
  `BadConditionDisabled`; called on a type: `BadNodeIdInvalid`. The same operations exist as Rust
  functions (`acknowledge_condition`, `timed_shelve`...).
* `condition_refresh(&receiver, tag)` queues RefreshStart, the last event of the retained
  conditions (same EventId) and RefreshEnd for one receiver.

Limitations: no branches (`BranchId` is always null: when an unacknowledged alarm becomes active
again, only the last state can be acknowledged), no OnDelay / OffDelay, latching, re-alarming, silencing,
alarm groups or suppression groups, no CertificateExpiration or Discrepancy logic (the types can be
instantiated with `instantiate_condition` and driven by the application). Conditions
created by the nodeset loader or the AddNodes service are plain nodes, not registered conditions.

## Hooks for historical access

* `set_value_observer(&id, Some(observer))`: called, under the write lock, with **every** value set by
  Write or `set_value` (`watch_value` only keeps the latest one). One observer per variable.
* `set_historizing`, `set_access_levels`: attributes of an existing variable.
* `check_history_access(&id, &ctx, update)`: access level bits and permissions of HistoryRead
  (`None`) or HistoryUpdate (`Some(permissions)`).

History itself is in `opcua-rs-server`, see [API-history](API-history.md).

## Dynamic structures

`opcua_rs_address_space::dynamic` (port of node-opcua
`node-opcua-client-dynamic-extension-object`, model part) encodes and decodes structures
known only by their DataTypeDefinition. It needs no address space at decoding time, so the
client can use it with definitions read from a server.

```rust
use opcua_rs_address_space::dynamic::*;
let dict = TypeDictionary::from_address_space(&space);     // or TypeDictionary::new() +
                                                           // add_structure / add_enum /
                                                           // add_subtype / add_encoding
let s: DynamicStructure = dict.decode_extension_object(&eo, &DecodingOptions::default())?;
if let Some(DynamicValue::Scalar(Variant::Double(x))) = s.get("Speed") { .. }
let eo = dict.to_extension_object(&s)?;                    // binary body + encoding id
```

* `DynamicStructure { data_type, fields: Vec<DynamicField { name, value }> }` (definition
  order; absent optional fields and unselected union fields are omitted), `DynamicValue::
  {Null (null array), Scalar(Variant), Enum(i32), Structure(Box<..>), Array(Vec<..>),
  Matrix { dimensions, values }}`; `get` / `set` / `remove`.
* Supported: Structure, StructureWithOptionalFields (encoding mask), Union (switch = field
  index + 1), StructureWithSubtypedValues / UnionWithSubtypedValues (fields that allow
  subtypes travel as ExtensionObject or Variant), arrays, matrices (ValueRank > 1), nested
  and recursive structures, enumerations, simple subtypes of built-in types, namespace 0
  structures (from their definitions), fields of the abstract `Structure` type
  (ExtensionObject, decoded into `Structure` when the encoding is known) and of
  `BaseDataType` / `Number` / `Integer` / `UInteger` (Variant).
* Bounds: the `DecodingOptions` (string / array lengths, `max_recursion_depth` — nested
  structures count —, decoded memory) plus `DynamicLimits { max_depth: 32, max_values:
  1 000 000 }` (`set_limits`). `TypeDictionary::decode_body(&data_type, &bytes, &options)`
  never panics and is the fuzzing entry point.
* Helpers: `structure_definition`, `enum_definition`, `type_name`, `enum_value_name`,
  `data_type_of_encoding`, `binary_encoding_of`, `space.type_dictionary()`.

## Namespace snapshots

`space.to_namespace_snapshot(ns, &required_model_uris)` serializes the nodes of one
namespace (a companion model) in the compact snapshot format;
`space.load_namespace_snapshot(&bytes)` loads it into another address space, registering the
namespaces and remapping every namespace index (node ids, browse names, references, data
types and definitions, values, extension object type ids, NodeIds / QualifiedNames inside
decoded ns0 structures and — through the dynamic codec — inside companion structure values),
validates that no node exists before inserting, and completes the references on the nodes of
the other namespaces. `AddressSpace::namespace_snapshot_info(&bytes)` reads the header. This
is what `opcua-rs-nodesets` uses (see `docs/API-nodesets.md`). The full snapshot format is
version 2 (RolePermissions, AccessRestrictions and DefaultRolePermissions added); version 1
snapshots still load.


## Sessions and users in handlers

* `MethodContext::session` is the `SessionScope` of the caller: one per session **and user**. A handler
  that opens something for a client registers a `SessionListener` with `listen` (which answers `false` when the
  session ended meanwhile) and releases it in `session_ended`.
* `bind_user_value(&id, getter)`: the value read depends on the `AccessContext` of the reader
  (`UserWritable` of a file).

## Locking guidance for the server

* Share the address space as `Arc<parking_lot::RwLock<AddressSpace>>`. Lock granularity is
  the whole address space: Read, Browse, TranslateBrowsePaths, `method_handler` and
  `watch_value` take the **read** lock (many sessions in parallel); Write, `set_value`,
  `register_namespace` and node management take the **write** lock.
* `AddressSpace` has no internal lock except a small mutex guarding the lazily created watch
  senders (taken by `watch_value`; never held while calling user code).
* **Value getters and setters are called while the caller holds the lock**: they must be fast,
  must not block and must never lock the address space (deadlock). For slow sources, read
  them in a background task and push values with `set_value`, or take the binding with
  `value_binding(&id)` under the read lock and call it after releasing the lock.
* **Method handlers are never called by the address space**: `method_handler` returns a clone
  of the `Arc`, so call it after dropping the guard (the handler may then lock the address
  space itself, e.g. to `set_value`). For long-running methods, spawn a task.
* Keep lock sections short and do not hold a guard across `.await`; for monitored items,
  subscribe with `watch_value` under the read lock and await on the receiver without it.

## Runtime nodeset loader

```rust
let summary = load_nodeset_xml(&mut space, &std::fs::read_to_string("Pumps.NodeSet2.xml")?)?;
// NamespaceUris of the file are registered and remapped: summary.namespace_indices
let summary = load_nodeset_xml_with_options(&mut space, &xml, &XmlLoadOptions { max_nodes: 10_000, ..Default::default() })?;
```

Supported: UAObject, UAVariable, UAMethod, UAObjectType, UAVariableType, UADataType (with
`Definition`, enumerations, option sets, structures with optional fields and unions;
inherited fields are prepended), UAReferenceType, UAView, Aliases, `nsu=` node ids,
References with IsForward, all attributes listed in the spec, Value elements of every built-in
type, `ListOf*`, `Matrix`, ExtensionObject (any structure with a `DataTypeDefinition` in the
address space, including companion types; ns0 bodies are decoded into the generated Rust
structures, others are kept as binary bodies).

Bounds (`XmlLoadOptions`): file size (64 MiB), nodes (500 000), elements (20 M), depth (64),
attributes per element (64), namespace URIs (1 000), value nesting (16). `<!DOCTYPE>` is
rejected, so no entity can be declared; quick-xml does not resolve entities and only the five
predefined entities and character references are accepted — no billion laughs, no external
entities. Nodes are validated (syntax, duplicates) before the address space is modified;
invalid values become warnings (`summary.warnings`) unless `strict_values` is set.

## Known limitations

* Views are not filtered (any existing View is accepted as the whole address space).
* DefaultAccessRestrictions of a namespace are not supported (per node only).
* `max_age` is ignored. Event fields: only the Value attribute (and the ConditionId).
* XML values: `XmlElement` values keep their text only, `DiagnosticInfo` values are empty,
  `DataValue` values keep only their value.
* The builders (`add_object`...) create the node and its `HasTypeDefinition` reference only;
  use `instantiate_object` / `instantiate_variable` to get the children of the type.
* Instantiation does not copy RolePermissions of InstanceDeclarations; `ExposesItsArray`
  is not instantiated.
* Dynamic structures: XML bodies are not decoded; optional arrays decoded as present but
  null re-encode as empty arrays.
* Snapshots do not keep value bindings, method handlers or value timestamps.
