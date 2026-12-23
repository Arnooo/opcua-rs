//! Collection of values: from the address space observers to the storage.
//!
//! The observers run under the address space write lock, so a storage doing I/O is fed through
//! a bounded queue and a writer thread; the reads flush the queue first, so that a client
//! always sees the values set before its request.

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use opcua_rs_history::{HistoryStorage, normalize_value};
use opcua_rs_types::{BinaryEncode, DataValue, DateTime, NodeId};
use parking_lot::{Condvar, Mutex};

/// Values written in one transaction.
const BATCH: usize = 5_000;
/// Longest time a value waits in the queue.
const MAX_DELAY: Duration = Duration::from_millis(250);
/// Queue limits: beyond, the oldest values are lost (and counted).
const MAX_QUEUED: usize = 100_000;
const MAX_QUEUED_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Default)]
struct Queue {
    values: VecDeque<(NodeId, DataValue, usize)>,
    bytes: usize,
}

#[derive(Debug)]
pub(crate) struct Recorder {
    storage: Arc<dyn HistoryStorage>,
    fast: bool,
    queue: Mutex<Queue>,
    wake: Condvar,
    /// Held while a batch is written: keeps the order, and lets `flush` wait for the writer.
    writing: Mutex<()>,
    stop: AtomicBool,
    lost: AtomicU64,
}

impl Recorder {
    /// Starts the writer thread when the storage needs one.
    pub fn start(storage: Arc<dyn HistoryStorage>) -> std::io::Result<Arc<Self>> {
        let fast = storage.is_fast();
        let r = Arc::new(Self {
            storage,
            fast,
            queue: Mutex::default(),
            wake: Condvar::new(),
            writing: Mutex::new(()),
            stop: AtomicBool::new(false),
            lost: AtomicU64::new(0),
        });
        if !fast {
            let r = r.clone();
            std::thread::Builder::new()
                .name("opcua-history".into())
                .spawn(move || r.run())?;
        }
        Ok(r)
    }

    pub fn storage(&self) -> &Arc<dyn HistoryStorage> {
        &self.storage
    }

    /// Number of values lost (queue full or storage errors).
    pub fn lost(&self) -> u64 {
        self.lost.load(Ordering::Relaxed)
    }

    fn lose(&self, n: usize) {
        let n = u64::try_from(n).unwrap_or(u64::MAX);
        if self.lost.fetch_add(n, Ordering::Relaxed) == 0 {
            tracing::warn!("history values lost: the storage is too slow or failing");
        }
    }

    /// Records a value (called under the address space lock).
    pub fn record(&self, node: &NodeId, value: &DataValue) {
        // stamped now: the storage may only see it later
        let value = normalize_value(value.clone(), DateTime::now());
        if self.fast {
            if let Err(error) = self.storage.append(&[(node.clone(), value)]) {
                tracing::warn!(%node, %error, "history value not stored");
                self.lose(1);
            }
            return;
        }
        let size = value.byte_len();
        let mut dropped = 0;
        let mut q = self.queue.lock();
        while q.values.len() >= MAX_QUEUED || (q.bytes.saturating_add(size) > MAX_QUEUED_BYTES) {
            let Some((_, _, s)) = q.values.pop_front() else {
                break;
            };
            q.bytes = q.bytes.saturating_sub(s);
            dropped += 1;
        }
        q.bytes = q.bytes.saturating_add(size);
        q.values.push_back((node.clone(), value, size));
        let wake = q.values.len() == 1 || q.values.len() == BATCH;
        drop(q);
        if wake {
            self.wake.notify_one();
        }
        if dropped > 0 {
            self.lose(dropped);
        }
    }

    /// Writes the queued values. Blocking.
    pub fn flush(&self) {
        if self.fast {
            return;
        }
        let _writing = self.writing.lock();
        // only the values queued before the call: a steady producer cannot hold a reader
        let mut remaining = self.queue.lock().values.len();
        while remaining > 0 {
            let batch: Vec<(NodeId, DataValue)> = {
                let mut q = self.queue.lock();
                let n = q.values.len().min(BATCH).min(remaining);
                let batch: Vec<_> = q.values.drain(..n).collect();
                let bytes: usize = batch.iter().map(|(_, _, s)| s).sum();
                q.bytes = q.bytes.saturating_sub(bytes);
                batch.into_iter().map(|(n, v, _)| (n, v)).collect()
            };
            if batch.is_empty() {
                return;
            }
            remaining = remaining.saturating_sub(batch.len());
            if let Err(error) = self.storage.append(&batch) {
                tracing::error!(%error, values = batch.len(), "history values not stored");
                self.lose(batch.len());
            }
        }
    }

    /// Stops the writer thread once the queue is written.
    pub fn stop(&self) {
        self.stop.store(true, Ordering::Release);
        // under the lock: the thread is either waiting or about to check `stop`
        let _q = self.queue.lock();
        self.wake.notify_all();
    }

    fn run(&self) {
        loop {
            {
                let mut q = self.queue.lock();
                while q.values.is_empty() && !self.stop.load(Ordering::Acquire) {
                    self.wake.wait(&mut q);
                }
                if q.values.is_empty() {
                    return;
                }
                if q.values.len() < BATCH && !self.stop.load(Ordering::Acquire) {
                    // group the values of the next instants
                    self.wake.wait_for(&mut q, MAX_DELAY);
                }
            }
            self.flush();
        }
    }
}
