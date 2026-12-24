# Historical access

Port of node-opcua-service-history, node-opcua-aggregates, node-opcua-history-sql and of the
historizing part of node-opcua-address-space. OPC 10000-11 (historical access) and OPC 10000-13
(aggregates), 1.05.

| Part | Where |
|---|---|
| Storage trait, memory and SQLite back ends | `opcua-rs-history` (`HistoryStorage`, `MemoryHistory`, `SqliteHistory`) |
| Aggregate engine (pure functions) | `opcua_rs_history::aggregate` |
| Recording, HistoryRead, HistoryUpdate, capabilities | `opcua_rs_server::history` (`Server::history()`), which re-exports the above |
| Client helpers | `opcua_rs_client::Session::history_*` |

Examples: `cargo run -p opcua-rs-server --example history_server` and
`cargo run -p opcua-rs-client --example history_client`.

## Server

```rust
use opcua_rs_server::history::{HistoryOptions, MemoryHistory};

let mut space = server.address_space().write();
server.history().install(
    &mut space,
    &temperature,
    HistoryOptions::new(MemoryHistory::with_capacity(100_000)),
)?;
```

`install`:

* records the current value, then **every** value set by a Write request or by `set_value`
  (an observer called for each value, not the "latest value only" watch of the subscriptions).
  A variable bound to a getter changes without the server knowing: push its values with
  `set_value` to have them recorded;
* sets Historizing and the HistoryRead bit of AccessLevel / UserAccessLevel;
* adds `HA Configuration` (`HistoricalDataConfigurationType`, reference
  `HasHistoricalConfiguration`): Stepped, AggregateConfiguration, AggregateFunctions;
* fills `HistoryServerCapabilities`, the history `OperationLimits` and the
  `AggregateFunctions` folders of the server.

`uninstall` reverts it and keeps the stored values.

| `HistoryOptions` | Default | |
|---|---|---|
| `storage` | `MemoryHistory::default()` | `HistoryOptions::shared(arc)` to share a storage between variables |
| `record` | `true` | `false` for an archive filled otherwise |
| `writable` | `false` | accept HistoryUpdate (HistoryWrite bit, for every user) |
| `aggregate_options` | 100 % / 100 %, uncertain as bad, not stepped, stepped extrapolation | defaults of the variable |
| `aggregates` | all | aggregates offered; others answer `BadAggregateNotSupported` |
| `annotations` | `false` | adds an `Annotations` property with its own history |

### node-opcua → opcua-rs

| node-opcua | opcua-rs |
|---|---|
| `addressSpace.installHistoricalDataNode(v, { maxOnlineValues })` | `server.history().install(&mut space, &v, HistoryOptions::new(MemoryHistory::with_capacity(n)))` |
| `addAggregateSupport(addressSpace)`, `installAggregateConfigurationOptions(v, {...}, [...])` | done by `install` (`aggregate_options`, `aggregates`) |
| `historian: new SqliteHistoryStore(...)` | `HistoryOptions::new(SqliteHistory::open(path, options)?)`, feature `history-sqlite` |
| `IHistoryStore` | `HistoryStorage` |
| `session.readHistoryValue(node, start, end, { numValuesPerNode })` | `session.history_read_raw(&node, &HistoryRange::between(start, end), limit)` |
| `session.readAggregateValue(node, start, end, fn, interval)` | `session.history_read_processed(&node, &ProcessedRead { .. }, limit)` |
| `session.historyRead(request)` | `session.history_read(details, timestamps, release, nodes)` |

### Rights

HistoryRead needs the HistoryRead bit of the UserAccessLevel and the `ReadHistory`
permission. HistoryUpdate needs the HistoryWrite bit and: Insert `InsertHistory`; Replace
`ModifyHistory`; Update both; every deletion `DeleteHistory`. A variable without the access
level bit answers `BadHistoryOperationUnsupported`, a refused user `BadUserAccessDenied`, a channel
not meeting the AccessRestrictions `BadSecurityModeInsufficient`. The roles are those of the session.
The rights of a variable also apply to its `Annotations` property.
`writable` opens the updates to every user able to open a session: restrict them with
`set_role_permissions` or `set_access_levels`.

### Services

| Request | Behaviour |
|---|---|
| Raw | end excluded, both directions, one time + number of values, bounding values: all the examples of Part 11 §4.6 Table 1 are tests |
| Modified | inserted values, old values of replaced / deleted ones, most recent modification first at a timestamp |
| At time | the raw value if any, else interpolated (interpolated or simple bounds) |
| Processed | see [Aggregates](#aggregates); several per request (one per node) |
| Annotations | ReadAnnotationDataDetails, or raw reads of the `Annotations` property |
| Events | in memory with `install_events`, or your own `HistoryEventSource`, see below |
| Update | insert, replace, update; values checked against DataType / ValueRank; `UpdateStructureData` also removes |
| Delete | raw or modified values of a range (end excluded), values at given times |

Raw values hiding modified ones carry the ExtraData bit. Values are identified by their source
timestamp (100 ns): one value per timestamp and, for annotations, one annotation per
timestamp. TimestampsToReturn Source, Server and Both; index ranges on each value; only the
`Default Binary` encoding.

### Limits (`HistoryLimits`)

`server.history().set_limits(..)`, then `publish_capabilities` (or do it before `install`).

| Limit | Default | When exceeded |
|---|---|---|
| `max_nodes_per_read`, `max_nodes_per_update` | 100 | `BadTooManyOperations` |
| `max_values_per_update` | 10 000 | `BadTooManyOperations` |
| `max_return_values`, `max_return_events` | 10 000, 1 000 per node | continuation point |
| `max_response_bytes` | 8 MiB per response (approximate) | continuation point |
| `max_times_per_read` | 10 000 per request | `BadTooManyOperations` for one node, continuation point for the sum |
| `max_continuation_points` | 100 per session | `BadNoContinuationPoints` |
| `continuation_point_lifetime` | 5 min | `BadContinuationPointInvalid` |
| `max_aggregate_values` | 500 000 raw values loaded at once (about 40 MB) | fewer intervals per response; `BadResourceUnavailable` when a single interval holds more |
| `max_concurrent_requests` | 4 | the others wait (fixed when the server is built) |

A continuation point is a small cursor (never buffered values), used once, bound to its
session, node, kind of read, and to the user, roles and channel protection that opened it: a change
of any of them invalidates it. The requests run on the blocking thread pool, without holding
the address space lock during storage accesses.

### Event history

```rust
// every event of the server; or only those of some objects
let history = server.history().install_events(
    &mut space,
    &[ObjectId::Server.into()],
    MemoryEventHistoryOptions { max_events: 50_000, ..Default::default() },
)?;
history.len();
history.lost_events();   // raised faster than recorded
```

`MemoryEventHistory` records the events from now on. Bounds: 10 000 events, 32 MiB, optional age;
the oldest ones (by `Time`) are forgotten. A read examines at most 2 000 events per page, then
returns a continuation point, possibly with an empty page when the filter accepts few events.
Start included, end excluded, latest first when the start is after the end;
`NumValuesPerNode` is a total with one time only, a page size with both.

The reader gets the events it could receive with a monitored item: `ReceiveEvents` permission
on the source, the type and the condition of **each event**, SecurityAdmin over an encrypted
channel for audit events, besides `ReadHistory` on the notifier. The permissions are those at the
time of the read; the events of a source deleted since are not returned.

DeleteEventDetails is accepted with `deletable: true` (`BadNoEntryExists` for the ids not found)
from the users with `DeleteHistory` on the notifier — everybody without RolePermissions. The
events cannot be inserted nor modified.

Client: `session.history_read_events(&notifier, &range, &filter, limit)` and
`history_delete_events(&notifier, &ids)`.

#### Another storage

A `HistoryEventSource` registered with
`set_event_source(&mut space, &notifier, source)` receives the `EventFilter` untouched, a page
limit and an opaque position. `query.compile_filter()` gives a `CompiledEventFilter`;
**`query.may_receive(&event)` must be checked for each event**. It returns `HistoryEventFieldList`s; the limits, the permissions on the notifier
(`ReadHistory`, `InsertHistory`...) and the continuation points are done by the server. Its
`update` and `delete` answer `BadHistoryOperationUnsupported` by default. The caller sets the
`EVENT_NOTIFIER_HISTORY_READ` bit with `space.add_event_notifier_bits`. Without source, event reads answer
`BadHistoryOperationUnsupported`.

## Storage

```rust
pub trait HistoryStorage: Send + Sync + Debug {
    fn append(&self, values: &[(NodeId, DataValue)]) -> Result<(), HistoryError>;
    fn read_raw(&self, node: &NodeId, query: &RawQuery) -> Result<RawPage, HistoryError>;
    // optional, "not supported" by default
    fn read_modified(..); fn update(..); fn delete_range(..); fn delete_at(..);
    fn is_fast(&self) -> bool { false }
}
```

Synchronous methods, called from the blocking thread pool. A back end that is not
`is_fast` is written by a thread through a bounded queue (100 000 values, 64 MiB; batches of
5 000 values or 250 ms). Reads write the queue first, so a client sees the values set before
its request, and `ServerHandle::shutdown` writes the rest. When the storage cannot follow or
fails, values are lost, logged and counted (`HistoryManager::lost_values`).

**`MemoryHistory`**: per node, 10 000 values, 16 MiB and 1 000 modifications by default,
optional age limit; the oldest values are dropped first. An insertion older than everything kept
by a full store answers `BadOutOfRange`.

By default `SqliteHistory` keeps every value: set `max_values` or `max_age` when clients may write the
history (`writable`), they could fill the disk.

**`SqliteHistory`** (feature `sqlite` of `opcua-rs-history`, `history-sqlite` of the server and of
the facade): SQLite is compiled in (public domain; rusqlite is MIT). The feature needs **Rust
1.89**, the requirement of the first rusqlite release (0.41) with a SQLite free of RUSTSEC-2026-0459;
everything else builds with 1.88. Keep the database folder writable by the server only. WAL, one writing and one
read-only connection, prepared statements with bound parameters only. Retention by number of
values and age, applied every `retention_batch` appended values, or by `prune()`. NodeIds are
stored as text (`ns=2;s=...`): keep the namespace indexes stable between runs. Values are stored
in the OPC UA binary encoding, with source timestamp and status in columns. A damaged row
gives an error, never a panic.

## Aggregates

All 37 standard aggregates of Part 13, in both time directions: Interpolative; Average,
TimeAverage, TimeAverage2, Total, Total2; Minimum, Maximum, MinimumActualTime,
MaximumActualTime, Range and their `2` variants; Count, AnnotationCount (needs
`annotations`), DurationInStateZero, DurationInStateNonZero, NumberOfTransitions; Start, End,
Delta, StartBound, EndBound, DeltaBounds; DurationGood, DurationBad, PercentGood, PercentBad,
WorstQuality, WorstQuality2; StandardDeviationSample, VarianceSample,
StandardDeviationPopulation, VariancePopulation.

```rust
use opcua_rs_history::aggregate::{AggregateOptions, AggregateType, Series, compute};
let r = compute(AggregateType::Average, &Series::new(&points), start, end, 60_000.0,
                &AggregateOptions::default())?;
```

* Statuses carry the historian bits (Calculated, Interpolated, Partial, MultiValue) **with**
  InfoType = DataValue (`0x0400`), as Part 4 requires. node-opcua omits InfoType.
* "Same as Source" results keep the data type of the variable; 64-bit integers are compared
  exactly. A result that does not fit (negative Delta of an unsigned variable) is
  `BadAggregateInvalidInputs`.
* Boolean and non-numeric values are always stepped. Numeric aggregates of a variable of
  another type answer `BadAggregateNotSupported`, of an array `BadNotSupported`.
* `PercentDataGood < 100 - PercentDataBad`, or a percentage above 100:
  `BadAggregateInvalidInputs`.
* Values around the interval are searched up to 1 024 values away.

### Conformance to the examples

`tests/part13_examples.rs` computes the 159 tables of the normative example file
(`AggregateExamples.csv` 1.05): 1 358 rows are identical (value, timestamp, status, bits). 35
rows differ, on purpose:

| Example | opcua-rs | Reason |
|---|---|---|
| Total, Historian3 (18 rows) | sloped | §5.4.3.8 "always uses a SlopedInterpolation", like the TimeAverage example |
| TimeAverage2 and Total2, Historian3 (4 + 4 rows) | Bad | 60 % of bad data, PercentDataBad = 50 (§5.4.3.2) |
| Maximum, MaximumActualTime, Range, Historian5 (3 rows) | Uncertain | an uncertain value above the maximum (§5.4.3.11) |
| DurationBad, PercentBad, Historian3 and 4 (4 rows) | 3 000 ms | uncertain start bound treated as bad, like Historian2 |
| WorstQuality2, Historian2 (2 rows) | Uncertain, multiple | TreatUncertainAsBad must be ignored (§5.4.3.36), like the other historians |

Where the text is silent the examples win: the end bound counts for WorstQuality2, a
partial first interval is compared with the full width of the interval, and time based aggregates
stop 1 ms after the last value. The AnnotationCount examples count one annotation per raw
value; the test does the same.

`tests/node_opcua_aggregates.rs` runs the expectations of node-opcua's own tests: 289 rows
identical, 5 differences (three Maximum without the Calculated bit, one Count and one
PercentGood reported Bad), where opcua-rs follows the examples of the standard.

## Client

```rust
use opcua_rs_client::{HistoryRange, ProcessedRead};

let day = HistoryRange::between(start, end);
let r = session.history_read_raw(&node, &day, 100_000).await?;     // r.values, r.truncated
let last = session.history_read_raw(&node, &HistoryRange::last_before(now, 10), 10).await?;

let mut values = std::pin::pin!(session.history_stream_raw(&node, &day.page_size(1_000)));
while let Some(v) = values.next().await { let v = v?; /* ... */ }

let hourly = session.history_read_processed(&node, &ProcessedRead {
    start, end, processing_interval: 3_600_000.0,
    aggregate: ObjectId::AggregateFunction_Average.into(),
    configuration: None,                                            // the one of the server
}, 10_000).await?;
```

Also `history_read_modified`, `history_read_at_time`, `history_update_data` /
`history_update_structure_data` (insert, replace, update, remove), `history_delete_range`,
`history_delete_at_time`, and the raw services `history_read` / `history_update`. The helpers
follow the continuation points, stop at `limit` values, and release the continuation point when
they stop early (streams do it when dropped). A server answering empty pages for ever is given
up after 1 000 pages.

## Interoperability

`tests/interop/scenarios/history/run.mjs` (instructions at the top of the file): the
node-opcua 2.197.1 and opcua-rs clients read the same 2 510 values from both servers; every
value, timestamp and status is compared.

| Scenario | node-opcua client → opcua-rs | opcua-rs client → node-opcua | Both servers agree |
|---|---|---|---|
| Raw, 2 500 values, 3 continuations | same as opcua-rs client | same as node-opcua client | yes |
| Raw, last 10 values | same | same | yes |
| Raw backwards | same | same | node-opcua also returns the value at the end time (excluded, Part 11 §3.1.10) |
| Raw with bounds | same | same | node-opcua interpolates the bounds instead of returning the outer values (§4.6) |
| Interpolative, Average, Count, DurationGood, DurationBad, PercentBad × 2 datasets | same | same | yes |
| Minimum, Maximum × 2 | same | same | values yes; node-opcua reports Raw instead of Calculated when the interval starts on a value |
| PercentGood × 2 | same | same | all but one row (Bad instead of 0 %) |
| TimeAverage, Total2, Range, Delta, StandardDeviationSample, VariancePopulation | same | `BadAggregateNotSupported` | not implemented by node-opcua |
| At time | same | `BadHistoryOperationUnsupported` | not implemented by the node-opcua server |
| Insert, replace, delete | same | `BadServiceUnsupported` | not implemented by the node-opcua server |

## Performance

`cargo bench -p opcua-rs-history --features sqlite`, 1 M Double values, one core of a shared
VPS (orders of magnitude):

| | Memory | SQLite (file, WAL) |
|---|---|---|
| Append 1 M values, batches of 1 000 | 0.35 s (2.8 M/s) | 1.9 s (520 k/s) |
| Read 1 M raw values, pages of 10 000 | 66 ms (15 M/s) | 266 ms (3.8 M/s) |
| Read 1 000 values in the middle | 38 µs | 267 µs |

| Aggregate over 1 M values, 1 000 intervals | Time |
|---|---|
| DurationGood | 10 ms |
| TimeAverage | 12 ms |
| StandardDeviationSample | 13 ms |
| Average | 13 ms |
| Minimum | 23 ms |
| TimeAverage2 | 34 ms |

## Limitations

* Monitored items: see "Aggregate filters" in [API-server](API-server.md); they never read the history.
* The event history is in memory only (no SQLite), without insertion; ReadEventDetails2 and ReadEventDetailsSorted are
  not supported.
* No audit event for HistoryUpdate.
* `StartOfArchive`, `MaxTimeInterval`, `ExceptionDeviation` and the other optional properties of
  `HA Configuration` are not created; there is no exception-based (deadband) collection.
* One value per source timestamp and node; SourcePicoseconds do not distinguish values.
* An aggregate over one interval of more than `max_aggregate_values` values is refused.
