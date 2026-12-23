//! Global decoded-memory budget shared by all the decoders of a process (A-02).
//!
//! [`DecodingOptions::max_decoded_memory`](crate::DecodingOptions::max_decoded_memory) bounds
//! the memory of *one* decoded message. A server decoding many messages concurrently (many
//! connections, each with queued requests) still needs a bound on the *sum*: a
//! [`MemoryBudget`] is that bound. Put one (`Arc<MemoryBudget>`) in
//! [`DecodingOptions::memory_budget`](crate::DecodingOptions::memory_budget) and every decoder
//! using those options reserves its decoded memory from the shared budget.
//!
//! # Accounting model
//!
//! Exact "release on drop" accounting of decoded values would need a hook in every `Drop`
//! of every type. Instead the budget accounts for *reservations*:
//!
//! * while decoding, the decoder reserves the memory it charges (the same estimate as
//!   `max_decoded_memory`: array elements and nested values), in chunks of
//!   [`MemoryBudget::RESERVATION_CHUNK`] bytes so that the hot path stays a comparison;
//! * the reservation is a [`MemoryReservation`] RAII guard. By default it is released when
//!   the decoder is dropped (the budget then bounds the memory of messages *being decoded*);
//!   [`decode_reserved`](crate::decode_reserved) instead returns it with the value (as a
//!   [`Reserved`]) so that it can be held for as long as the decoded message lives
//!   (e.g. until the response of a request has been sent): the budget then bounds the
//!   decoded messages *in flight*. `decode_reserved` also reserves the input length, an
//!   upper bound of the string and byte string contents, which the per-message estimate
//!   does not count.
//!
//! A decoder whose reservation fails stops with [`EncodingError::LimitExceeded`]
//! (`"global decoded memory"`), i.e. `BadEncodingLimitsExceeded`, and releases what it had
//! reserved.

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::encoding::{EncodingError, EncodingResult};

/// A process-wide (or server-wide) cap on decoded memory, shared through an `Arc`.
///
/// Thread-safe (one atomic counter). Two `MemoryBudget` values compare equal only if they
/// are the same object, so that [`DecodingOptions`](crate::DecodingOptions) keeps `Eq`.
pub struct MemoryBudget {
    limit: usize,
    used: AtomicUsize,
}

impl MemoryBudget {
    /// Granularity of the reservations made by decoders (64 KiB): a decoder reserves at
    /// least this much at a time, so a message holds at most one chunk more than it uses.
    pub const RESERVATION_CHUNK: usize = 64 * 1024;

    /// The `what` of the [`EncodingError::LimitExceeded`] of an exhausted budget.
    pub const LIMIT_NAME: &'static str = "global decoded memory";

    /// A budget of `limit` bytes, ready to be shared.
    pub fn new(limit: usize) -> Arc<Self> {
        Arc::new(Self {
            limit,
            used: AtomicUsize::new(0),
        })
    }

    /// The configured limit.
    pub fn limit(&self) -> usize {
        self.limit
    }

    /// Bytes currently reserved.
    pub fn used(&self) -> usize {
        self.used.load(Ordering::Relaxed)
    }

    /// Bytes still available.
    pub fn available(&self) -> usize {
        self.limit.saturating_sub(self.used())
    }

    /// Reserve `bytes`, or fail with [`EncodingError::LimitExceeded`] without reserving
    /// anything if the budget would be exceeded.
    pub fn try_reserve(self: &Arc<Self>, bytes: usize) -> EncodingResult<MemoryReservation> {
        self.acquire(bytes)?;
        Ok(MemoryReservation {
            budget: Some(Arc::clone(self)),
            bytes,
        })
    }

    fn acquire(&self, bytes: usize) -> EncodingResult<()> {
        let mut current = self.used.load(Ordering::Relaxed);
        loop {
            let next = current.saturating_add(bytes);
            if next > self.limit {
                return Err(EncodingError::LimitExceeded {
                    what: Self::LIMIT_NAME,
                    length: next,
                    limit: self.limit,
                });
            }
            match self
                .used
                .compare_exchange_weak(current, next, Ordering::AcqRel, Ordering::Relaxed)
            {
                Ok(_) => return Ok(()),
                Err(actual) => current = actual,
            }
        }
    }

    fn release(&self, bytes: usize) {
        // never underflows: a reservation only releases what it acquired
        self.used.fetch_sub(bytes, Ordering::AcqRel);
    }
}

impl fmt::Debug for MemoryBudget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemoryBudget")
            .field("limit", &self.limit)
            .field("used", &self.used())
            .finish()
    }
}

impl PartialEq for MemoryBudget {
    /// Identity: the same budget object.
    fn eq(&self, other: &Self) -> bool {
        std::ptr::eq(self, other)
    }
}

impl Eq for MemoryBudget {}

/// Bytes reserved from a [`MemoryBudget`], released when dropped.
///
/// A reservation that is not attached to any budget ([`MemoryReservation::none`]) is
/// free and does nothing.
#[derive(Default)]
pub struct MemoryReservation {
    budget: Option<Arc<MemoryBudget>>,
    bytes: usize,
}

impl MemoryReservation {
    /// An empty reservation attached to no budget.
    pub const fn none() -> Self {
        Self {
            budget: None,
            bytes: 0,
        }
    }

    /// Bytes held.
    pub fn bytes(&self) -> usize {
        self.bytes
    }

    /// The budget this reservation belongs to, if any.
    pub fn budget(&self) -> Option<&Arc<MemoryBudget>> {
        self.budget.as_ref()
    }

    /// Reserve `bytes` more from the same budget (no-op without budget).
    pub fn grow(&mut self, bytes: usize) -> EncodingResult<()> {
        if let Some(b) = &self.budget {
            b.acquire(bytes)?;
            self.bytes = self.bytes.saturating_add(bytes);
        }
        Ok(())
    }

    /// Give back `bytes` (at most what is held) to the budget.
    pub fn shrink(&mut self, bytes: usize) {
        if let Some(b) = &self.budget {
            let bytes = bytes.min(self.bytes);
            b.release(bytes);
            self.bytes -= bytes;
        }
    }

    /// Move the bytes of `other` into `self` (both must belong to the same budget, or
    /// `self` must be empty).
    pub fn merge(&mut self, mut other: MemoryReservation) {
        if self.budget.is_none() {
            std::mem::swap(self, &mut other);
            return;
        }
        let same = match (&self.budget, &other.budget) {
            (Some(a), Some(b)) => Arc::ptr_eq(a, b),
            _ => false,
        };
        if same {
            self.bytes = self.bytes.saturating_add(other.bytes);
            other.bytes = 0;
        }
        // otherwise `other` releases its own bytes when dropped
    }
}

impl Drop for MemoryReservation {
    fn drop(&mut self) {
        if let Some(b) = &self.budget {
            b.release(self.bytes);
        }
    }
}

impl fmt::Debug for MemoryReservation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemoryReservation")
            .field("bytes", &self.bytes)
            .field("budget", &self.budget.as_ref().map(|b| b.limit()))
            .finish()
    }
}

/// A decoded value together with the [`MemoryReservation`] that accounts for it; returned by
/// [`decode_reserved`](crate::decode_reserved). Keep it (not just the value) alive for as long
/// as the value is in use, then drop it to release the budget.
#[derive(Debug)]
pub struct Reserved<T> {
    /// The decoded value.
    pub value: T,
    /// Memory reserved for it.
    pub reservation: MemoryReservation,
}

impl<T> Reserved<T> {
    /// Split into the value and the reservation.
    pub fn into_parts(self) -> (T, MemoryReservation) {
        (self.value, self.reservation)
    }
}

impl<T> std::ops::Deref for Reserved<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.value
    }
}

impl<T> std::ops::DerefMut for Reserved<T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.value
    }
}
