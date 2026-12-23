//! SQLite back end (node-opcua-history-sql): one file, WAL, prepared statements only.

use std::path::Path;
use std::time::Duration;

use opcua_rs_types::{
    DataValue, DateTime, DecodingOptions, HistoryUpdateType, ModificationInfo, NodeId, StatusCode,
    decode_from_slice, encode_to_vec,
};
use parking_lot::Mutex;
use rusqlite::{Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior, params};

use crate::error::HistoryError;
use crate::storage::{
    HistoryStorage, ModificationContext, ModifiedPage, ModifiedPosition, ModifiedQuery, ModifiedValue,
    RawPage, RawQuery, UpdateMode, mark_extra, normalize_value, value_time,
};

/// Options of a [`SqliteHistory`].
#[derive(Debug, Clone, PartialEq)]
pub struct SqliteHistoryOptions {
    /// Values kept per node, the oldest are deleted first (default: no limit).
    pub max_values: Option<u64>,
    /// Delete values older than this (default: no limit).
    pub max_age: Option<Duration>,
    /// Modified values kept per node (default 10 000).
    pub max_modified: u64,
    /// Values appended between two retention passes (default 1 000): the limits may be
    /// exceeded by this number of values.
    pub retention_batch: u64,
    /// `PRAGMA synchronous = FULL` instead of `NORMAL`: no loss of the last transactions on a
    /// power failure, slower (default `false`; the file cannot be corrupted either way).
    pub full_sync: bool,
}

impl Default for SqliteHistoryOptions {
    fn default() -> Self {
        Self {
            max_values: None,
            max_age: None,
            max_modified: 10_000,
            retention_batch: 1_000,
            full_sync: false,
        }
    }
}

const SCHEMA_VERSION: i64 = 1;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS node (
    id INTEGER PRIMARY KEY,
    node_id TEXT NOT NULL UNIQUE
) STRICT;
CREATE TABLE IF NOT EXISTS value (
    node INTEGER NOT NULL REFERENCES node(id),
    time INTEGER NOT NULL,
    status INTEGER NOT NULL,
    extra INTEGER NOT NULL DEFAULT 0,
    data BLOB NOT NULL,
    PRIMARY KEY (node, time)
) STRICT, WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS modified (
    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    node INTEGER NOT NULL REFERENCES node(id),
    time INTEGER NOT NULL,
    modification_time INTEGER NOT NULL,
    update_type INTEGER NOT NULL,
    user_name TEXT NOT NULL,
    data BLOB NOT NULL
) STRICT;
CREATE INDEX IF NOT EXISTS modified_time ON modified (node, time, sequence);
";

#[derive(Debug)]
struct Writer {
    connection: Connection,
    since_retention: u64,
}

/// History stored in an SQLite database (feature `sqlite`).
///
/// One connection writes, another one reads (WAL: readers do not wait for the writer). The
/// values are stored in the OPC UA binary encoding, with their source timestamp (OPC UA ticks,
/// 100 ns since 1601-01-01) and status in plain columns.
#[derive(Debug)]
pub struct SqliteHistory {
    writer: Mutex<Writer>,
    /// `None` for an in-memory database, which cannot be shared between connections.
    reader: Option<Mutex<Connection>>,
    options: SqliteHistoryOptions,
}

fn encode(v: &DataValue) -> Result<Vec<u8>, HistoryError> {
    encode_to_vec(v).map_err(|e| HistoryError::Backend(e.to_string()))
}

fn decode(data: &[u8]) -> Result<DataValue, HistoryError> {
    decode_from_slice(data, &DecodingOptions::default()).map_err(|e| HistoryError::Corrupt(e.to_string()))
}

fn sql_limit(n: usize) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

fn node_key(c: &Connection, node: &NodeId) -> Result<Option<i64>, HistoryError> {
    Ok(c.prepare_cached("SELECT id FROM node WHERE node_id = ?1")?
        .query_row([node.to_string()], |r| r.get(0))
        .optional()?)
}

fn node_key_or_create(c: &Connection, node: &NodeId) -> Result<i64, HistoryError> {
    if let Some(k) = node_key(c, node)? {
        return Ok(k);
    }
    c.prepare_cached("INSERT INTO node (node_id) VALUES (?1)")?
        .execute([node.to_string()])?;
    Ok(c.last_insert_rowid())
}

fn put(c: &Connection, node: i64, time: i64, v: &DataValue, extra: bool) -> Result<(), HistoryError> {
    c.prepare_cached(
        "INSERT INTO value (node, time, status, extra, data) VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT (node, time) DO UPDATE SET status = ?3, data = ?5, extra = max(extra, ?4)",
    )?
    .execute(params![node, time, v.status().bits(), extra, encode(v)?])?;
    Ok(())
}

fn record(
    c: &Connection,
    node: i64,
    time: i64,
    data: &[u8],
    kind: HistoryUpdateType,
    ctx: &ModificationContext,
) -> Result<(), HistoryError> {
    c.prepare_cached(
        "INSERT INTO modified (node, time, modification_time, update_type, user_name, data)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
    )?
    .execute(params![
        node,
        time,
        ctx.time.ticks(),
        kind.as_i32(),
        ctx.user_name,
        data
    ])?;
    Ok(())
}

fn existing(c: &Connection, node: i64, time: i64) -> Result<Option<Vec<u8>>, HistoryError> {
    Ok(
        c.prepare_cached("SELECT data FROM value WHERE node = ?1 AND time = ?2")?
            .query_row([node, time], |r| r.get(0))
            .optional()?,
    )
}

impl SqliteHistory {
    /// Opens (or creates) a database file.
    pub fn open(path: impl AsRef<Path>, options: SqliteHistoryOptions) -> Result<Self, HistoryError> {
        let path = path.as_ref();
        let writer = Connection::open(path)?;
        Self::configure(&writer, &options)?;
        let reader = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        reader.busy_timeout(Duration::from_secs(5))?;
        Ok(Self::with(writer, Some(reader), options))
    }

    /// A private in-memory database (tests).
    pub fn open_in_memory(options: SqliteHistoryOptions) -> Result<Self, HistoryError> {
        let writer = Connection::open_in_memory()?;
        Self::configure(&writer, &options)?;
        Ok(Self::with(writer, None, options))
    }

    fn with(connection: Connection, reader: Option<Connection>, options: SqliteHistoryOptions) -> Self {
        Self {
            writer: Mutex::new(Writer {
                connection,
                // first pass at the first append: the options may be stricter than before
                since_retention: options.retention_batch,
            }),
            reader: reader.map(Mutex::new),
            options,
        }
    }

    fn configure(c: &Connection, options: &SqliteHistoryOptions) -> Result<(), HistoryError> {
        c.busy_timeout(Duration::from_secs(5))?;
        c.pragma_update(None, "journal_mode", "WAL")?;
        c.pragma_update(
            None,
            "synchronous",
            if options.full_sync { "FULL" } else { "NORMAL" },
        )?;
        let version: i64 = c.pragma_query_value(None, "user_version", |r| r.get(0))?;
        if version > SCHEMA_VERSION {
            return Err(HistoryError::Backend(format!(
                "the database has schema version {version}, newer than {SCHEMA_VERSION}"
            )));
        }
        c.execute_batch(SCHEMA)?;
        c.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        Ok(())
    }

    fn read<T>(&self, f: impl FnOnce(&Connection) -> Result<T, HistoryError>) -> Result<T, HistoryError> {
        match &self.reader {
            Some(r) => f(&r.lock()),
            None => f(&self.writer.lock().connection),
        }
    }

    fn write<T>(
        &self,
        appended: usize,
        f: impl FnOnce(&Transaction<'_>) -> Result<T, HistoryError>,
    ) -> Result<T, HistoryError> {
        let mut w = self.writer.lock();
        w.since_retention = w
            .since_retention
            .saturating_add(u64::try_from(appended).unwrap_or(u64::MAX));
        let retention = appended > 0 && w.since_retention >= self.options.retention_batch;
        let tx = w
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let r = f(&tx)?;
        if retention {
            self.apply_retention(&tx)?;
        }
        tx.commit()?;
        if retention {
            w.since_retention = 0;
        }
        Ok(r)
    }

    fn cutoff(&self) -> i64 {
        match self.options.max_age {
            Some(age) => {
                let ticks = i64::try_from(age.as_nanos() / 100).unwrap_or(i64::MAX);
                DateTime::now().ticks().saturating_sub(ticks)
            }
            None => i64::MIN,
        }
    }

    fn apply_retention(&self, c: &Connection) -> Result<(), HistoryError> {
        let nodes: Vec<i64> = c
            .prepare_cached("SELECT id FROM node")?
            .query_map([], |r| r.get(0))?
            .collect::<Result<_, _>>()?;
        let cutoff = self.cutoff();
        for n in nodes {
            if self.options.max_age.is_some() {
                c.prepare_cached("DELETE FROM value WHERE node = ?1 AND time < ?2")?
                    .execute([n, cutoff])?;
            }
            if let Some(max) = self.options.max_values {
                c.prepare_cached(
                    "DELETE FROM value WHERE node = ?1 AND time <= (
                        SELECT time FROM value WHERE node = ?1 ORDER BY time DESC LIMIT 1 OFFSET ?2)",
                )?
                .execute([n, i64::try_from(max).unwrap_or(i64::MAX)])?;
            }
            c.prepare_cached(
                "DELETE FROM modified WHERE node = ?1 AND sequence <= (
                    SELECT sequence FROM modified WHERE node = ?1
                    ORDER BY sequence DESC LIMIT 1 OFFSET ?2)",
            )?
            .execute([n, i64::try_from(self.options.max_modified).unwrap_or(i64::MAX)])?;
        }
        Ok(())
    }

    /// Applies the retention limits now.
    pub fn prune(&self) -> Result<(), HistoryError> {
        let mut w = self.writer.lock();
        let tx = w
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        self.apply_retention(&tx)?;
        tx.commit()?;
        w.since_retention = 0;
        Ok(())
    }
}

impl HistoryStorage for SqliteHistory {
    fn append(&self, values: &[(NodeId, DataValue)]) -> Result<(), HistoryError> {
        if values.is_empty() {
            return Ok(());
        }
        let now = DateTime::now();
        self.write(values.len(), |tx| {
            for group in values.chunk_by(|a, b| a.0 == b.0) {
                let Some((node, _)) = group.first() else {
                    continue;
                };
                let key = node_key_or_create(tx, node)?;
                for (_, v) in group {
                    let v = normalize_value(v.clone(), now);
                    put(tx, key, value_time(&v).unwrap_or(now).ticks(), &v, false)?;
                }
            }
            Ok(())
        })
    }

    fn read_raw(&self, node: &NodeId, q: &RawQuery) -> Result<RawPage, HistoryError> {
        self.read(|c| {
            let mut page = RawPage::default();
            let Some(key) = node_key(c, node)? else {
                return Ok(page);
            };
            let mut st = c.prepare_cached(if q.descending {
                "SELECT data, extra FROM value WHERE node = ?1 AND time BETWEEN ?2 AND ?3
                 ORDER BY time DESC LIMIT ?4"
            } else {
                "SELECT data, extra FROM value WHERE node = ?1 AND time BETWEEN ?2 AND ?3
                 ORDER BY time LIMIT ?4"
            })?;
            let mut rows = st.query(params![
                key,
                q.from.ticks(),
                q.to.ticks(),
                sql_limit(q.limit.saturating_add(1))
            ])?;
            let mut bytes = 0usize;
            while let Some(row) = rows.next()? {
                let data = row.get_ref(0)?.as_blob().map_err(rusqlite::Error::from)?;
                bytes = bytes.saturating_add(data.len());
                if page.values.len() >= q.limit || (bytes > q.max_bytes && !page.values.is_empty()) {
                    page.more = true;
                    break;
                }
                let mut v = decode(data)?;
                if row.get(1)? {
                    mark_extra(&mut v);
                }
                page.values.push(v);
            }
            Ok(page)
        })
    }

    fn read_modified(&self, node: &NodeId, q: &ModifiedQuery) -> Result<ModifiedPage, HistoryError> {
        let r = &q.range;
        self.read(|c| {
            let mut page = ModifiedPage::default();
            let Some(key) = node_key(c, node)? else {
                return Ok(page);
            };
            // ?5, ?6: last position (or before the first one)
            let (after_time, after_sequence) = match (q.after, r.descending) {
                (Some(p), _) => (p.time.ticks(), p.sequence),
                (None, false) => (i64::MIN, 0),
                (None, true) => (i64::MAX, i64::MAX),
            };
            let mut st = c.prepare_cached(if r.descending {
                "SELECT time, sequence, modification_time, update_type, user_name, data FROM modified
                 WHERE node = ?1 AND time BETWEEN ?2 AND ?3
                   AND (time < ?5 OR (time = ?5 AND sequence > ?6))
                 ORDER BY time DESC, sequence LIMIT ?4"
            } else {
                "SELECT time, sequence, modification_time, update_type, user_name, data FROM modified
                 WHERE node = ?1 AND time BETWEEN ?2 AND ?3
                   AND (time > ?5 OR (time = ?5 AND sequence < ?6))
                 ORDER BY time, sequence DESC LIMIT ?4"
            })?;
            let mut rows = st.query(params![
                key,
                r.from.ticks(),
                r.to.ticks(),
                sql_limit(r.limit.saturating_add(1)),
                after_time,
                after_sequence,
            ])?;
            let mut bytes = 0usize;
            let mut last = None;
            while let Some(row) = rows.next()? {
                let data = row.get_ref(5)?.as_blob().map_err(rusqlite::Error::from)?;
                bytes = bytes.saturating_add(data.len());
                if page.values.len() >= r.limit || (bytes > r.max_bytes && !page.values.is_empty()) {
                    page.next = last;
                    break;
                }
                let kind: i32 = row.get(3)?;
                let user: String = row.get(4)?;
                page.values.push(ModifiedValue {
                    value: decode(data)?,
                    info: ModificationInfo {
                        modification_time: DateTime::from_ticks(row.get(2)?),
                        update_type: HistoryUpdateType::try_from(kind)
                            .map_err(|_| HistoryError::Corrupt(format!("update type {kind}")))?,
                        user_name: user.into(),
                    },
                });
                last = Some(ModifiedPosition {
                    time: DateTime::from_ticks(row.get(0)?),
                    sequence: row.get(1)?,
                });
            }
            Ok(page)
        })
    }

    fn update(
        &self,
        node: &NodeId,
        mode: UpdateMode,
        values: &[DataValue],
        context: &ModificationContext,
    ) -> Result<Vec<StatusCode>, HistoryError> {
        let cutoff = self.cutoff();
        self.write(values.len(), |tx| {
            let key = node_key_or_create(tx, node)?;
            let mut results = Vec::with_capacity(values.len());
            for v in values {
                let v = normalize_value(v.clone(), context.time);
                let time = value_time(&v).unwrap_or(context.time).ticks();
                let old = existing(tx, key, time)?;
                results.push(match (mode, old) {
                    (UpdateMode::Insert, Some(_)) => StatusCode::BAD_ENTRY_EXISTS,
                    (UpdateMode::Replace, None) => StatusCode::BAD_NO_ENTRY_EXISTS,
                    (_, Some(old)) => {
                        record(tx, key, time, &old, mode.update_type(), context)?;
                        put(tx, key, time, &v, true)?;
                        StatusCode::GOOD_ENTRY_REPLACED
                    }
                    (_, None) if time < cutoff => StatusCode::BAD_OUT_OF_RANGE,
                    (_, None) => {
                        record(tx, key, time, &encode(&v)?, HistoryUpdateType::Insert, context)?;
                        put(tx, key, time, &v, false)?;
                        StatusCode::GOOD_ENTRY_INSERTED
                    }
                });
            }
            Ok(results)
        })
    }

    fn delete_range(
        &self,
        node: &NodeId,
        from: DateTime,
        to: DateTime,
        modified: bool,
        context: &ModificationContext,
    ) -> Result<u64, HistoryError> {
        self.write(1, |tx| {
            let Some(key) = node_key(tx, node)? else {
                return Ok(0);
            };
            let (from, to) = (from.ticks(), to.ticks());
            let n = if modified {
                tx.prepare_cached(
                    "UPDATE value SET extra = 0 WHERE node = ?1 AND time BETWEEN ?2 AND ?3 AND extra <> 0",
                )?
                .execute([key, from, to])?;
                tx.prepare_cached("DELETE FROM modified WHERE node = ?1 AND time BETWEEN ?2 AND ?3")?
                    .execute([key, from, to])?
            } else {
                tx.prepare_cached(
                    "INSERT INTO modified (node, time, modification_time, update_type, user_name, data)
                     SELECT node, time, ?4, ?5, ?6, data FROM value
                     WHERE node = ?1 AND time BETWEEN ?2 AND ?3 ORDER BY time DESC LIMIT ?7",
                )?
                .execute(params![
                    key,
                    from,
                    to,
                    context.time.ticks(),
                    HistoryUpdateType::Delete.as_i32(),
                    context.user_name,
                    i64::try_from(self.options.max_modified).unwrap_or(i64::MAX),
                ])?;
                tx.prepare_cached("DELETE FROM value WHERE node = ?1 AND time BETWEEN ?2 AND ?3")?
                    .execute([key, from, to])?
            };
            Ok(u64::try_from(n).unwrap_or(u64::MAX))
        })
    }

    fn delete_at(
        &self,
        node: &NodeId,
        times: &[DateTime],
        context: &ModificationContext,
    ) -> Result<Vec<StatusCode>, HistoryError> {
        self.write(times.len(), |tx| {
            let Some(key) = node_key(tx, node)? else {
                return Ok(vec![StatusCode::BAD_NO_ENTRY_EXISTS; times.len()]);
            };
            times
                .iter()
                .map(|t| {
                    let time = t.ticks();
                    let Some(old) = existing(tx, key, time)? else {
                        return Ok(StatusCode::BAD_NO_ENTRY_EXISTS);
                    };
                    record(tx, key, time, &old, HistoryUpdateType::Delete, context)?;
                    tx.prepare_cached("DELETE FROM value WHERE node = ?1 AND time = ?2")?
                        .execute([key, time])?;
                    Ok(StatusCode::GOOD)
                })
                .collect()
        })
    }
}
