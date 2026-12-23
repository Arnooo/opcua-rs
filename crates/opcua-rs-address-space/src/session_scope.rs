//! [`SessionScope`]: the lifetime of what a client opened through a method (file handles,
//! transactions).

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Weak};

use opcua_rs_types::NodeId;
use parking_lot::Mutex;

static NEXT_SCOPE: AtomicU64 = AtomicU64::new(1);

/// Told when a [`SessionScope`] ends.
pub trait SessionListener: Send + Sync {
    /// The session was closed, or its user changed: release everything opened by `scope`.
    ///
    /// Called on a thread of the async runtime: it must not block.
    fn session_ended(&self, scope: &SessionScope);
}

#[derive(Default)]
struct State {
    ended: bool,
    listeners: Vec<Weak<dyn SessionListener>>,
}

struct Inner {
    id: u64,
    session_id: NodeId,
    state: Mutex<State>,
}

/// A session, as long as it has the same user and protection.
///
/// The server gives the scope of the calling session to the method handlers
/// ([`MethodContext::session`](crate::MethodContext::session)) and ends it when the session is
/// closed, when ActivateSession changes its user, or when it moves to a less protected channel:
/// what was opened by the previous user is never available to the next one. Two scopes are
/// equal when they are the same scope: a session has a new one after a change of user.
#[derive(Clone)]
pub struct SessionScope(Arc<Inner>);

impl SessionScope {
    /// A new scope of the session `session_id`.
    pub fn new(session_id: NodeId) -> Self {
        Self(Arc::new(Inner {
            id: NEXT_SCOPE.fetch_add(1, Ordering::Relaxed),
            session_id,
            state: Mutex::new(State::default()),
        }))
    }

    /// The session.
    pub fn session_id(&self) -> &NodeId {
        &self.0.session_id
    }

    /// `true` once the scope ended.
    pub fn is_ended(&self) -> bool {
        self.0.state.lock().ended
    }

    /// Registers a listener (once, held weakly). Returns `false`, without registering it, when
    /// the scope ended already: the caller must release what it just opened.
    #[must_use]
    pub fn listen(&self, listener: &Weak<dyn SessionListener>) -> bool {
        let mut state = self.0.state.lock();
        if state.ended {
            return false;
        }
        if !state.listeners.iter().any(|l| l.ptr_eq(listener)) {
            state.listeners.retain(|l| l.strong_count() > 0);
            state.listeners.push(listener.clone());
        }
        true
    }

    /// Ends the scope and tells its listeners (once).
    pub fn end(&self) {
        let listeners = {
            let mut state = self.0.state.lock();
            state.ended = true;
            std::mem::take(&mut state.listeners)
        };
        for l in listeners.iter().filter_map(Weak::upgrade) {
            l.session_ended(self);
        }
    }
}

impl PartialEq for SessionScope {
    fn eq(&self, other: &Self) -> bool {
        self.0.id == other.0.id
    }
}

impl Eq for SessionScope {}

impl std::fmt::Debug for SessionScope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionScope")
            .field("session_id", &self.0.session_id)
            .field("ended", &self.is_ended())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    #[derive(Default)]
    struct Count(AtomicUsize);
    impl SessionListener for Count {
        fn session_ended(&self, scope: &SessionScope) {
            assert!(scope.is_ended());
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[test]
    fn listeners_are_told_once() {
        let scope = SessionScope::new(NodeId::numeric(1, 1));
        let count = Arc::new(Count::default());
        let as_dyn: Arc<dyn SessionListener> = count.clone();
        let listener = Arc::downgrade(&as_dyn);
        assert!(scope.listen(&listener));
        assert!(scope.listen(&listener));
        scope.end();
        scope.end();
        assert_eq!(count.0.load(Ordering::Relaxed), 1);
        assert!(!scope.listen(&listener));
        assert_ne!(scope, SessionScope::new(NodeId::numeric(1, 1)));
    }
}
