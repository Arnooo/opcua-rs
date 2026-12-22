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
`MethodOptions::user_executable`).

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
| `read` | all attributes per node class; unsupported → `BadAttributeIdInvalid` (also RolePermissions, UserRolePermissions, AccessRestrictions); Value: `BadNotReadable` / `BadUserAccessDenied`, index range (`BadIndexRangeInvalid` syntax, `BadIndexRangeNoData` outside / non-Value attribute), data encoding (`Default Binary` only, `BadDataEncodingInvalid` for non-structured values or non-Value attributes, `BadDataEncodingUnsupported` otherwise), timestamps filtered per `TimestampsToReturn` (server timestamp = now, source timestamp kept, now for getters without one), `Invalid` → `BadTimestampsToReturnInvalid`. `max_age` is ignored (values are always current). |
| `write` | Value: `BadNotWritable` (AccessLevel), `BadUserAccessDenied`, `BadTypeMismatch` (DataType incl. subtypes, enumerations as Int32, structures checked through their encoding id, ValueRank, ArrayDimensions, null), `BadWriteNotSupported` for status / timestamps without StatusWrite / TimestampWrite, index range writes on arrays / strings / byte strings (exact size). Bound variables call the setter (`BadNotWritable` without one). Other attributes: WriteMask / UserWriteMask bits (`BadNotWritable` / `BadUserAccessDenied`). Watchers are notified on success. |
| `browse` | direction, reference type + `include_subtypes`, node class mask, result mask, deterministic order; `BadNodeIdUnknown`, `BadBrowseDirectionInvalid`, `BadReferenceTypeIdInvalid`. All references are returned: the server cuts them per `requestedMaxReferencesPerNode` and manages continuation points. Check the request view first with `check_view` (null view ok, other → must be a View node, else `BadViewIdUnknown`; view filtering itself is not implemented). |
| `translate_browse_path` | reference type / inverse / include_subtypes per element, null reference type = any, target names compared with namespace; `BadNothingToDo`, `BadBrowseNameInvalid`, `BadNoMatch`, `BadNodeIdUnknown`; `remaining_path_index = u32::MAX`. |
| `method_handler` | object exists (`BadNodeIdUnknown`), method is a `HasComponent` (or subtype) child of the object, its type definition or a supertype (`BadMethodInvalid`), Executable (`BadNotExecutable`), handler bound on the method or on the same-named method of the type (`BadNotImplemented`). `method_handler_for(.., &ctx)` also checks UserExecutable (`BadUserAccessDenied`). Returns the input / output `Argument`s for argument validation. |
| `watch_value` | `tokio::sync::watch` receiver, created lazily per variable, initialised with the current value, updated by successful `write` and `set_value`. Values of bound variables that change on their own are not seen: sample them (`Node::is_bound`). |
| `set_value` | server-side update without checks, sets missing timestamps to now, notifies watchers; on a bound variable only notifies. |

Additional helpers: `check_value` (type check), `builtin_type_of`, `supertype`,
`binary_encoding_of`, `data_type_of_encoding`, `find_child`, `reference_type_by_name`,
`current_value`, `value_binding`, `method_arguments`, `generate_node_id`, `add_node`,
`add_reference`, `delete_reference`, `IndexRange` (NumericRange parsing / application),
`to_snapshot` / `from_snapshot`.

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
* RolePermissions / UserRolePermissions / AccessRestrictions are not supported
  (`BadAttributeIdInvalid`); user access is admin / non-admin only.
* `max_age` is ignored; no history.
* XML values: `XmlElement` values keep their text only, `DiagnosticInfo` values are empty,
  `DataValue` values keep only their value.
* Instantiating object types (copying mandatory children) is not implemented yet: the
  builders create the node and its `HasTypeDefinition` reference only.
* Snapshots do not keep value bindings, method handlers or value timestamps.
