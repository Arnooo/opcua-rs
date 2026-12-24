//! Sessions (node-opcua `ServerSession`) and the session manager.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

use opcua_rs_address_space::{AccessContext, RoleClaims, SessionScope};
use opcua_rs_crypto::Certificate;
use opcua_rs_secure_channel::{MessageSecurityMode, SecurityPolicy};
use opcua_rs_types::{
    ApplicationDescription, DateTime, MemoryReservation, NodeId, ReferenceDescription, StatusCode, UaString,
};
use parking_lot::{Mutex, RwLock};

use crate::auth::SessionIdentity;
use crate::diagnostics::ServiceCounters;
use crate::identities::UserTokenKey;
use crate::subscription::{SessionSubscriptions, SubscriptionEnv};

/// Mutable part of a session.
#[derive(Debug)]
pub(crate) struct SessionState {
    pub channel_id: u32,
    pub policy: SecurityPolicy,
    pub mode: MessageSecurityMode,
    pub activated: bool,
    pub identity: Option<SessionIdentity>,
    /// Last nonce sent to the client (CreateSession / ActivateSession).
    pub server_nonce: Vec<u8>,
    pub access: AccessContext,
    /// Lifetime of what the current user opened with methods (file handles).
    pub scope: SessionScope,
    /// Facts the roles were resolved from (resolved again when the RoleSet changes).
    pub role_claims: RoleClaims,
    /// Roles given by the authenticator.
    pub extra_roles: Vec<NodeId>,
    /// Ephemeral key given to the client for its next user token (ECC policies).
    pub user_token_key: Option<UserTokenKey>,
    pub locale_ids: Vec<UaString>,
    /// Names of the users that activated the session, last one included (diagnostics).
    pub user_history: Vec<UaString>,
}

/// What the client told about itself in CreateSession (not authenticated: diagnostics and
/// comparisons only).
#[derive(Debug, Clone, Default)]
pub(crate) struct ClientInfo {
    pub description: ApplicationDescription,
    pub server_uri: UaString,
    pub endpoint_url: UaString,
    pub max_response_message_size: u32,
}

/// A browse continuation point.
#[derive(Debug)]
pub(crate) struct ContinuationPoint {
    pub id: Vec<u8>,
    pub remaining: VecDeque<ReferenceDescription>,
    pub max: usize,
    /// Memory of `remaining`.
    pub memory: MemoryReservation,
}

/// An OPC UA session.
#[derive(Debug)]
pub(crate) struct Session {
    pub session_id: NodeId,
    pub auth_token: NodeId,
    pub name: String,
    pub timeout: Duration,
    pub client_certificate: Option<Certificate>,
    pub client: ClientInfo,
    pub created: DateTime,
    pub counters: ServiceCounters,
    last_activity: Mutex<(Instant, DateTime)>,
    pub state: Mutex<SessionState>,
    /// Serializes the propagation of the access context to the subscriptions.
    access_sync: Mutex<()>,
    pub continuation_points: Mutex<VecDeque<ContinuationPoint>>,
    pub subscriptions: Arc<SessionSubscriptions>,
    pub history: crate::history::HistoryContinuationPoints,
}

impl Session {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        session_id: NodeId,
        auth_token: NodeId,
        name: String,
        timeout: Duration,
        client_certificate: Option<Certificate>,
        client: ClientInfo,
        state: SessionState,
    ) -> Self {
        Self {
            session_id,
            auth_token,
            name,
            timeout,
            client_certificate,
            client,
            created: DateTime::now(),
            counters: ServiceCounters::default(),
            last_activity: Mutex::new((Instant::now(), DateTime::now())),
            state: Mutex::new(state),
            access_sync: Mutex::new(()),
            continuation_points: Mutex::new(VecDeque::new()),
            subscriptions: SessionSubscriptions::new(),
            history: Default::default(),
        }
    }

    pub fn touch(&self) {
        *self.last_activity.lock() = (Instant::now(), DateTime::now());
    }

    pub fn is_expired(&self, now: Instant) -> bool {
        let timeout = if self.state.lock().activated {
            self.timeout
        } else {
            self.timeout.min(ACTIVATION_TIMEOUT)
        };
        now.saturating_duration_since(self.last_activity()) > timeout
    }

    fn last_activity(&self) -> Instant {
        self.last_activity.lock().0
    }

    /// Time of the last request.
    pub fn last_contact(&self) -> DateTime {
        self.last_activity.lock().1
    }

    /// Gives the current access context of the session to its subscriptions (see
    /// [`Subscription::set_access`](crate::subscription::Subscription::set_access)). The
    /// context is read here, under a lock: when an activation and a role change propagate at
    /// the same time, the last one to run always applies the latest context, never an older
    /// one computed for a previous user.
    pub fn propagate_access(&self, env: &SubscriptionEnv, forget: bool) {
        let _guard = self.access_sync.lock();
        let access = self.access();
        for sub in self.subscriptions.all() {
            sub.set_access(env, access.clone(), forget);
        }
    }

    pub fn access(&self) -> AccessContext {
        self.state.lock().access.clone()
    }
}

/// All sessions, indexed by authentication token.
/// A session must be activated within this delay (or its own timeout, if shorter).
pub(crate) const ACTIVATION_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Default)]
pub(crate) struct SessionManager {
    sessions: RwLock<HashMap<NodeId, Arc<Session>>>,
}

impl SessionManager {
    /// Inserts a session unless `max` sessions exist already.
    /// Insert a new session. When `max` sessions exist, the oldest session that was never
    /// activated is evicted (and returned) to make room: unauthenticated clients cannot
    /// lock legitimate ones out by creating sessions they never activate. Without such a
    /// session the call fails with `BadTooManySessions`.
    pub fn insert(&self, session: Arc<Session>, max: usize) -> Result<Option<Arc<Session>>, StatusCode> {
        let mut map = self.sessions.write();
        let mut evicted = None;
        if map.len() >= max {
            let oldest = map
                .iter()
                .filter(|(_, s)| !s.state.lock().activated)
                .min_by_key(|(_, s)| s.last_activity())
                .map(|(k, _)| k.clone());
            match oldest.and_then(|k| map.remove(&k)) {
                Some(s) => evicted = Some(s),
                None => return Err(StatusCode::BAD_TOO_MANY_SESSIONS),
            }
        }
        map.insert(session.auth_token.clone(), session);
        Ok(evicted)
    }

    pub fn get(&self, token: &NodeId) -> Option<Arc<Session>> {
        self.sessions.read().get(token).cloned()
    }

    pub fn remove(&self, token: &NodeId) -> Option<Arc<Session>> {
        self.sessions.write().remove(token)
    }

    /// `true` when an activated session is bound to the channel.
    pub fn is_bound(&self, channel_id: u32) -> bool {
        self.sessions.read().values().any(|s| {
            let st = s.state.lock();
            st.activated && st.channel_id == channel_id
        })
    }

    pub fn all(&self) -> Vec<Arc<Session>> {
        self.sessions.read().values().cloned().collect()
    }

    /// The activated session of a request received on `channel_id`.
    pub fn find_for_request(&self, token: &NodeId, channel_id: u32) -> Result<Arc<Session>, StatusCode> {
        let session = self.get(token).ok_or(StatusCode::BAD_SESSION_ID_INVALID)?;
        {
            let st = session.state.lock();
            if st.channel_id != channel_id {
                return Err(StatusCode::BAD_SECURE_CHANNEL_ID_INVALID);
            }
            if !st.activated {
                return Err(StatusCode::BAD_SESSION_NOT_ACTIVATED);
            }
        }
        Ok(session)
    }

    /// Removes the expired sessions.
    pub fn take_expired(&self, now: Instant) -> Vec<Arc<Session>> {
        let mut map = self.sessions.write();
        let expired: Vec<NodeId> = map
            .iter()
            .filter(|(_, s)| s.is_expired(now))
            .map(|(k, _)| k.clone())
            .collect();
        expired.iter().filter_map(|k| map.remove(k)).collect()
    }

    pub fn drain(&self) -> Vec<Arc<Session>> {
        self.sessions.write().drain().map(|(_, s)| s).collect()
    }
}
