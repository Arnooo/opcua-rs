//! Server counters (published in `Server.ServerDiagnostics.ServerDiagnosticsSummary`).

use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

/// Live counters, updated with relaxed atomics.
#[derive(Debug, Default)]
pub(crate) struct Metrics {
    pub connections: AtomicUsize,
    pub cumulated_connections: AtomicU64,
    pub rejected_connections: AtomicU64,
    pub sessions: AtomicUsize,
    pub cumulated_sessions: AtomicU64,
    pub rejected_sessions: AtomicU64,
    pub security_rejected_sessions: AtomicU64,
    pub session_timeouts: AtomicU64,
    pub session_aborts: AtomicU64,
    pub subscriptions: AtomicUsize,
    pub cumulated_subscriptions: AtomicU64,
    pub monitored_items: AtomicUsize,
    pub requests: AtomicU64,
    pub rejected_requests: AtomicU64,
    pub security_rejected_requests: AtomicU64,
    pub failed_logins: AtomicU64,
    /// `Server.ServerDiagnostics.EnabledFlag`.
    diagnostics_enabled: AtomicBool,
    diagnostics_changed: AtomicBool,
}

impl Metrics {
    pub fn new(diagnostics_enabled: bool) -> Self {
        Self {
            diagnostics_enabled: AtomicBool::new(diagnostics_enabled),
            ..Self::default()
        }
    }

    pub fn diagnostics_enabled(&self) -> bool {
        self.diagnostics_enabled.load(Ordering::Acquire)
    }

    pub fn set_diagnostics_enabled(&self, enabled: bool) {
        if self.diagnostics_enabled.swap(enabled, Ordering::AcqRel) != enabled {
            self.diagnostics_changed.store(true, Ordering::Release);
        }
    }

    /// The new value of the flag, once after each change.
    pub fn take_diagnostics_change(&self) -> Option<bool> {
        (self.diagnostics_changed.load(Ordering::Acquire)
            && self.diagnostics_changed.swap(false, Ordering::AcqRel))
        .then(|| self.diagnostics_enabled())
    }

    /// Counts a new subscription, `false` when there are already `max` of them.
    pub fn try_add_subscription(&self, max: usize) -> bool {
        let mut added = false;
        update(&self.subscriptions, |v| {
            added = v < max;
            v + usize::from(added)
        });
        if added {
            self.cumulated_subscriptions.fetch_add(1, Ordering::Relaxed);
        }
        added
    }

    pub fn subscription_deleted(&self) {
        update(&self.subscriptions, |v| v.saturating_sub(1));
    }

    pub fn monitored_items_removed(&self, n: usize) {
        update(&self.monitored_items, |v| v.saturating_sub(n));
    }

    /// Reserves `n` monitored items under the global limit; returns how many were reserved.
    pub fn reserve_monitored_items(&self, n: usize, max: usize) -> usize {
        let mut reserved = 0;
        update(&self.monitored_items, |v| {
            reserved = n.min(max.saturating_sub(v));
            v + reserved
        });
        reserved
    }

    pub fn snapshot(&self) -> ServerMetrics {
        let l = |a: &AtomicU64| a.load(Ordering::Relaxed);
        let u = |a: &AtomicUsize| a.load(Ordering::Relaxed);
        ServerMetrics {
            connections: u(&self.connections),
            cumulated_connections: l(&self.cumulated_connections),
            rejected_connections: l(&self.rejected_connections),
            sessions: u(&self.sessions),
            cumulated_sessions: l(&self.cumulated_sessions),
            rejected_sessions: l(&self.rejected_sessions),
            security_rejected_sessions: l(&self.security_rejected_sessions),
            session_timeouts: l(&self.session_timeouts),
            session_aborts: l(&self.session_aborts),
            subscriptions: u(&self.subscriptions),
            cumulated_subscriptions: l(&self.cumulated_subscriptions),
            monitored_items: u(&self.monitored_items),
            requests: l(&self.requests),
            rejected_requests: l(&self.rejected_requests),
            security_rejected_requests: l(&self.security_rejected_requests),
            failed_logins: l(&self.failed_logins),
        }
    }
}

/// A snapshot of the server counters ([`ServerHandle::metrics`](crate::ServerHandle::metrics)).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ServerMetrics {
    /// Open secure channels.
    pub connections: usize,
    /// Accepted TCP connections since start.
    pub cumulated_connections: u64,
    /// Connections refused (max connections, failed handshake).
    pub rejected_connections: u64,
    /// Current sessions.
    pub sessions: usize,
    /// Sessions created since start.
    pub cumulated_sessions: u64,
    /// CreateSession / ActivateSession refused.
    pub rejected_sessions: u64,
    /// Sessions refused for security reasons (signatures, certificates, identity).
    pub security_rejected_sessions: u64,
    /// Sessions closed by timeout.
    pub session_timeouts: u64,
    /// Sessions closed without CloseSession (timeout, shutdown).
    pub session_aborts: u64,
    /// Current subscriptions.
    pub subscriptions: usize,
    /// Subscriptions created since start.
    pub cumulated_subscriptions: u64,
    /// Current monitored items.
    pub monitored_items: usize,
    /// Service requests received.
    pub requests: u64,
    /// Requests answered with a bad service result.
    pub rejected_requests: u64,
    /// Requests refused for security reasons (session / channel mismatch).
    pub security_rejected_requests: u64,
    /// Failed user authentications.
    pub failed_logins: u64,
}

/// Atomic read-modify-write with a compare-exchange loop (`AtomicUsize::fetch_update` is
/// deprecated on recent toolchains while its replacement is newer than the MSRV).
fn update(cell: &AtomicUsize, mut f: impl FnMut(usize) -> usize) {
    let mut current = cell.load(Ordering::Relaxed);
    loop {
        match cell.compare_exchange_weak(current, f(current), Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return,
            Err(actual) => current = actual,
        }
    }
}
