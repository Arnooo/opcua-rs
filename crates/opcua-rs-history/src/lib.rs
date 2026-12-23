//! OPC UA historical access building blocks, independent from the server:
//!
//! * [`HistoryStorage`]: the trait of the storage back ends, with [`MemoryHistory`] (bounded,
//!   in memory) and, with the feature `sqlite`, `SqliteHistory`;
//! * [`aggregate`]: the aggregates of OPC 10000-13 as pure functions over sorted
//!   [`DataValue`](opcua_rs_types::DataValue) slices.
//!
//! Port of node-opcua-aggregates, node-opcua-history-sql and of the history stores of
//! node-opcua-address-space. Part of [opcua-rs](https://github.com/Arnooo/opcua-rs); the
//! services are in `opcua-rs-server` (`HistoryManager`), see `docs/API-history.md`.
//!
//! ```
//! use opcua_rs_history::aggregate::{AggregateOptions, AggregateType, Series, compute};
//! use opcua_rs_types::{DataValue, DateTime, Variant};
//!
//! let points: Vec<DataValue> = (0..10)
//!     .map(|i| DataValue::new(f64::from(i)).with_source_timestamp(DateTime::from_unix_millis(i64::from(i) * 1000)))
//!     .collect();
//! let (start, end) = (DateTime::from_unix_millis(0), DateTime::from_unix_millis(9_000));
//! let averages = compute(
//!     AggregateType::Average,
//!     &Series::new(&points),
//!     start,
//!     end,
//!     3_000.0,
//!     &AggregateOptions::default(),
//! )?;
//! assert_eq!(averages.len(), 3);
//! assert_eq!(averages[0].value, Some(Variant::Double(1.0)));
//! # Ok::<(), opcua_rs_types::StatusCode>(())
//! ```

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod aggregate;
mod error;
mod memory;
#[cfg(feature = "sqlite")]
mod sqlite;
mod storage;

pub use error::HistoryError;
pub use memory::{MemoryHistory, MemoryHistoryOptions};
#[cfg(feature = "sqlite")]
pub use sqlite::{SqliteHistory, SqliteHistoryOptions};
pub use storage::{
    HistoryStorage, ModificationContext, ModifiedPage, ModifiedPosition, ModifiedQuery, ModifiedValue,
    RawPage, RawQuery, UpdateMode, normalize_value, value_time,
};
