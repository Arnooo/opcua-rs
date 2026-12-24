//! Bounded data change streams.
//!
//! Each [`Subscription::monitor`](crate::Subscription::monitor) call gets its own stream.
//! The publish engine pushes values without ever waiting: when the stream is full (the
//! consumer lags), the **oldest** value is dropped, the stream's drop counter is
//! incremented and the oldest value still buffered carries `overflow = true`.

use std::collections::VecDeque;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};

use futures::Stream;
use futures::task::AtomicWaker;
use opcua_rs_types::{BinaryEncode, DataValue};
use parking_lot::Mutex;

/// Client handle of a monitored item (unique within a session, stable across
/// reconnections, node-opcua `monitoredItem.clientHandle`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct MonitoredItemHandle(pub u32);

impl std::fmt::Display for MonitoredItemHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "#{}", self.0)
    }
}

/// A value change of a monitored item.
#[derive(Debug, Clone, PartialEq)]
pub struct DataChange {
    /// The monitored item.
    pub item: MonitoredItemHandle,
    /// The new value.
    pub value: DataValue,
    /// `true` when values older than this one were dropped because the consumer lagged.
    pub overflow: bool,
}

/// Encoded size of the values kept in a stream at most: their number is limited, but one value may
/// be as large as a message.
pub(crate) const MAX_QUEUED_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Default)]
struct Inner {
    /// The changes and their encoded sizes.
    items: VecDeque<(usize, DataChange)>,
    bytes: usize,
    closed: bool,
}

impl Inner {
    fn pop(&mut self) -> Option<DataChange> {
        let (size, change) = self.items.pop_front()?;
        self.bytes = self.bytes.saturating_sub(size);
        Some(change)
    }
}

/// Shared queue between the publish engine (producer) and a [`DataChangeStream`].
#[derive(Debug)]
pub(crate) struct ChangeQueue {
    inner: Mutex<Inner>,
    waker: AtomicWaker,
    capacity: usize,
    dropped: AtomicU64,
}

impl ChangeQueue {
    pub(crate) fn new(capacity: usize) -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(Inner::default()),
            waker: AtomicWaker::new(),
            capacity: capacity.max(1),
            dropped: AtomicU64::new(0),
        })
    }

    /// Pushes a value, dropping the oldest when full. Never blocks.
    pub(crate) fn push(&self, item: MonitoredItemHandle, value: DataValue) {
        {
            let mut inner = self.inner.lock();
            if inner.closed {
                return;
            }
            let size = value.byte_len();
            let mut overflow = false;
            while inner.items.len() >= self.capacity
                || inner.bytes.saturating_add(size) > MAX_QUEUED_BYTES && !inner.items.is_empty()
            {
                inner.pop();
                self.dropped.fetch_add(1, Ordering::Relaxed);
                match inner.items.front_mut() {
                    Some((_, front)) => front.overflow = true,
                    None => overflow = true,
                }
            }
            inner.bytes += size;
            inner.items.push_back((
                size,
                DataChange {
                    item,
                    value,
                    overflow,
                },
            ));
        }
        self.waker.wake();
    }

    /// Ends the stream once the buffered values are consumed.
    pub(crate) fn close(&self) {
        self.inner.lock().closed = true;
        self.waker.wake();
    }

    fn poll(&self, cx: &mut Context<'_>) -> Poll<Option<DataChange>> {
        if let Some(v) = self.try_pop() {
            return v;
        }
        self.waker.register(cx.waker());
        self.try_pop().unwrap_or(Poll::Pending)
    }

    fn try_pop(&self) -> Option<Poll<Option<DataChange>>> {
        let mut inner = self.inner.lock();
        match inner.pop() {
            Some(v) => Some(Poll::Ready(Some(v))),
            None if inner.closed => Some(Poll::Ready(None)),
            None => None,
        }
    }

    fn len(&self) -> usize {
        self.inner.lock().items.len()
    }
}

/// Stream of [`DataChange`]s of the monitored items created by one
/// [`Subscription::monitor`](crate::Subscription::monitor) call.
///
/// Bounded ([`ClientBuilder::data_change_queue_size`](crate::ClientBuilder::data_change_queue_size)):
/// and at most 64 MiB of encoded values:
/// a lagging consumer loses the oldest values (see [`dropped`](Self::dropped)), the publish
/// loop is never blocked. The stream keeps working across reconnections and ends (`None`)
/// when the subscription is deleted, the items are removed or the session is closed.
#[derive(Debug)]
pub struct DataChangeStream {
    queue: Arc<ChangeQueue>,
}

impl DataChangeStream {
    pub(crate) fn new(queue: Arc<ChangeQueue>) -> Self {
        Self { queue }
    }

    /// Number of values dropped so far because the consumer lagged.
    pub fn dropped(&self) -> u64 {
        self.queue.dropped.load(Ordering::Relaxed)
    }

    /// Number of buffered values.
    pub fn buffered(&self) -> usize {
        self.queue.len()
    }

    /// Next value (`None` once the stream ended).
    pub async fn recv(&mut self) -> Option<DataChange> {
        futures::StreamExt::next(self).await
    }
}

impl Stream for DataChangeStream {
    type Item = DataChange;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<DataChange>> {
        self.queue.poll(cx)
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )]
    use super::*;
    use opcua_rs_types::Variant;

    fn dv(i: i32) -> DataValue {
        DataValue::new(Variant::Int32(i))
    }

    #[tokio::test]
    async fn drops_oldest_when_full() {
        let q = ChangeQueue::new(3);
        let mut s = DataChangeStream::new(q.clone());
        for i in 0..5 {
            q.push(MonitoredItemHandle(1), dv(i));
        }
        assert_eq!(s.dropped(), 2);
        let first = s.recv().await.unwrap();
        // 0 and 1 dropped: the oldest value kept carries the flag
        assert_eq!(first.value, dv(2));
        assert!(first.overflow);
        let rest: Vec<_> = [s.recv().await.unwrap(), s.recv().await.unwrap()].into();
        assert_eq!(rest[0].value, dv(3));
        assert_eq!(rest[1].value, dv(4));
        assert!(!rest[0].overflow && !rest[1].overflow);
        q.push(MonitoredItemHandle(1), dv(5));
        assert!(!s.recv().await.unwrap().overflow);
    }

    #[tokio::test]
    async fn wakes_consumer_and_closes() {
        let q = ChangeQueue::new(8);
        let mut s = DataChangeStream::new(q.clone());
        let producer = tokio::spawn({
            let q = q.clone();
            async move {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                q.push(MonitoredItemHandle(7), dv(1));
                q.close();
                q.push(MonitoredItemHandle(7), dv(2)); // ignored after close
            }
        });
        let v = s.recv().await.unwrap();
        assert_eq!(v.item, MonitoredItemHandle(7));
        assert!(s.recv().await.is_none());
        producer.await.unwrap();
    }
}
