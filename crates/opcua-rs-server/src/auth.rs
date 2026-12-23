//! User authentication: [`Authenticator`] (user name / password), [`X509Authenticator`]
//! (user certificates), the built-in [`UserStore`] (Argon2 PHC hashes) and
//! [`X509UserStore`], and the failed-login throttle.

use std::collections::HashMap;
use std::fmt;
use std::net::IpAddr;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use opcua_rs_address_space::AccessContext;
use opcua_rs_crypto::{Certificate, hash_password, verify_password};
use opcua_rs_types::{NodeId, StatusCode};
use parking_lot::Mutex;

/// An authenticated user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserIdentity {
    /// User name (for X.509 users: the name mapped to the certificate).
    pub name: String,
    /// Administrators see `AccessLevel` / `WriteMask` / `Executable` instead of the `User*`
    /// variants of these attributes.
    pub is_admin: bool,
}

impl UserIdentity {
    /// A non-administrator user.
    pub fn user(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            is_admin: false,
        }
    }

    /// An administrator.
    pub fn admin(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            is_admin: true,
        }
    }
}

/// Identity of an activated session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionIdentity {
    /// Anonymous user.
    Anonymous,
    /// User name / password.
    UserName(UserIdentity),
    /// X.509 user certificate (thumbprint of the certificate).
    Certificate(UserIdentity, [u8; 20]),
}

impl SessionIdentity {
    /// The access context used for attribute and method access checks.
    pub fn access_context(&self) -> AccessContext {
        match self {
            SessionIdentity::Anonymous => AccessContext::anonymous(),
            SessionIdentity::UserName(u) | SessionIdentity::Certificate(u, _) => AccessContext {
                user_is_admin: u.is_admin,
                user_name: Some(u.name.clone()),
                ..AccessContext::default()
            },
        }
    }

    /// User name, if any.
    pub fn user_name(&self) -> Option<&str> {
        match self {
            SessionIdentity::Anonymous => None,
            SessionIdentity::UserName(u) | SessionIdentity::Certificate(u, _) => Some(&u.name),
        }
    }
}

/// User name / password authentication (node-opcua `userManager.isValidUser`).
///
/// Called on a blocking thread (`spawn_blocking`): an implementation may hash, query a
/// database or a directory. Return `BadUserAccessDenied` for unknown users and wrong
/// passwords (do not distinguish them, to avoid user enumeration).
pub trait Authenticator: Send + Sync + 'static {
    /// Checks `password` (decrypted, never logged) for `user_name`.
    fn authenticate(&self, user_name: &str, password: &[u8]) -> Result<UserIdentity, StatusCode>;

    /// Roles granted to the authenticated `user` in addition to those of the RoleSet
    /// identity mapping (node-opcua `userManager.getUserRoles`). Default: none.
    fn roles(&self, user: &UserIdentity) -> Vec<NodeId> {
        let _ = user;
        Vec::new()
    }
}

/// X.509 user certificate authentication. The server has already verified the user
/// token signature (proof of possession of the private key) when this is called.
pub trait X509Authenticator: Send + Sync + 'static {
    /// Maps a user certificate to a user, or refuses it (`BadIdentityTokenRejected`).
    fn authenticate_certificate(&self, certificate: &Certificate) -> Result<UserIdentity, StatusCode>;

    /// Roles granted to the authenticated `user` in addition to those of the RoleSet
    /// identity mapping. Default: none.
    fn roles(&self, user: &UserIdentity) -> Vec<NodeId> {
        let _ = user;
        Vec::new()
    }
}

impl<F> Authenticator for F
where
    F: Fn(&str, &[u8]) -> Result<UserIdentity, StatusCode> + Send + Sync + 'static,
{
    fn authenticate(&self, user_name: &str, password: &[u8]) -> Result<UserIdentity, StatusCode> {
        self(user_name, password)
    }
}

#[derive(Clone)]
struct StoredUser {
    phc: String,
    is_admin: bool,
    roles: Vec<NodeId>,
}

/// In-memory user database with Argon2id password hashes (PHC strings produced by
/// [`opcua_rs_crypto::hash_password`]). Unknown users are checked against a dummy hash so
/// that the response time does not reveal which user names exist.
#[derive(Clone, Default)]
pub struct UserStore {
    users: HashMap<String, StoredUser>,
}

impl fmt::Debug for UserStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut names: Vec<&String> = self.users.keys().collect();
        names.sort();
        f.debug_struct("UserStore").field("users", &names).finish()
    }
}

impl UserStore {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// A store of non-administrator users from `(user name, PHC hash)` pairs.
    pub fn from_hashes<I, U, H>(users: I) -> Self
    where
        I: IntoIterator<Item = (U, H)>,
        U: Into<String>,
        H: Into<String>,
    {
        let mut store = Self::new();
        for (u, h) in users {
            store.add_user_hash(u, h, false);
        }
        store
    }

    /// Adds (or replaces) a user with an Argon2 PHC hash.
    pub fn add_user_hash(&mut self, user: impl Into<String>, phc: impl Into<String>, is_admin: bool) {
        self.users.insert(
            user.into(),
            StoredUser {
                phc: phc.into(),
                is_admin,
                roles: Vec::new(),
            },
        );
    }

    /// Grants roles to an existing user (e.g. `WellKnownRole::Operator`), in addition to
    /// those of the RoleSet identity mapping; replaces the roles set before. `false` when the
    /// user is unknown.
    pub fn set_user_roles<R: Into<NodeId>>(
        &mut self,
        user: &str,
        roles: impl IntoIterator<Item = R>,
    ) -> bool {
        match self.users.get_mut(user) {
            Some(u) => {
                u.roles = roles.into_iter().map(Into::into).collect();
                true
            }
            None => false,
        }
    }

    /// Builder form of [`add_user_hash`](Self::add_user_hash).
    pub fn with_user_hash(mut self, user: impl Into<String>, phc: impl Into<String>, is_admin: bool) -> Self {
        self.add_user_hash(user, phc, is_admin);
        self
    }

    /// Hashes `password` (Argon2id) and adds the user. Prefer storing hashes.
    pub fn add_user_password(
        &mut self,
        user: impl Into<String>,
        password: &str,
        is_admin: bool,
    ) -> Result<(), opcua_rs_crypto::CryptoError> {
        let phc = hash_password(password)?;
        self.add_user_hash(user, phc, is_admin);
        Ok(())
    }

    /// Number of users.
    pub fn len(&self) -> usize {
        self.users.len()
    }

    /// `true` without users.
    pub fn is_empty(&self) -> bool {
        self.users.is_empty()
    }
}

fn dummy_hash() -> &'static str {
    static DUMMY: OnceLock<String> = OnceLock::new();
    DUMMY.get_or_init(|| hash_password("opcua-rs dummy password").unwrap_or_default())
}

impl Authenticator for UserStore {
    fn authenticate(&self, user_name: &str, password: &[u8]) -> Result<UserIdentity, StatusCode> {
        let password = std::str::from_utf8(password).map_err(|_| StatusCode::BAD_USER_ACCESS_DENIED)?;
        match self.users.get(user_name) {
            Some(u) if verify_password(password, &u.phc) => Ok(UserIdentity {
                name: user_name.to_owned(),
                is_admin: u.is_admin,
            }),
            Some(_) => Err(StatusCode::BAD_USER_ACCESS_DENIED),
            None => {
                let _ = verify_password(password, dummy_hash());
                Err(StatusCode::BAD_USER_ACCESS_DENIED)
            }
        }
    }

    fn roles(&self, user: &UserIdentity) -> Vec<NodeId> {
        self.users
            .get(&user.name)
            .map(|u| u.roles.clone())
            .unwrap_or_default()
    }
}

/// Maps trusted user certificates (by SHA-1 thumbprint) to users.
#[derive(Clone, Default)]
pub struct X509UserStore {
    users: HashMap<[u8; 20], UserIdentity>,
}

impl fmt::Debug for X509UserStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("X509UserStore")
            .field("certificates", &self.users.len())
            .finish()
    }
}

impl X509UserStore {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Accepts `certificate` as `user`.
    pub fn add(&mut self, certificate: &Certificate, user: UserIdentity) {
        self.users.insert(certificate.thumbprint(), user);
    }

    /// Builder form of [`add`](Self::add).
    pub fn with(mut self, certificate: &Certificate, user: UserIdentity) -> Self {
        self.add(certificate, user);
        self
    }
}

impl X509Authenticator for X509UserStore {
    fn authenticate_certificate(&self, certificate: &Certificate) -> Result<UserIdentity, StatusCode> {
        if !certificate.is_valid_at(std::time::SystemTime::now()) {
            return Err(StatusCode::BAD_IDENTITY_TOKEN_REJECTED);
        }
        self.users
            .get(&certificate.thumbprint())
            .cloned()
            .ok_or(StatusCode::BAD_IDENTITY_TOKEN_REJECTED)
    }
}

/// Exponential delay of authentication attempts per remote address after failures
/// (100 ms, 200 ms, ... up to 5 s), forgotten after 10 minutes without failure.
#[derive(Debug, Default)]
pub(crate) struct LoginThrottle {
    entries: Mutex<HashMap<IpAddr, (u32, Instant)>>,
}

const THROTTLE_MAX_ENTRIES: usize = 10_000;
const THROTTLE_FORGET: Duration = Duration::from_secs(600);
const THROTTLE_MAX_DELAY: Duration = Duration::from_secs(5);

impl LoginThrottle {
    /// Delay to apply before checking credentials from `ip`.
    pub(crate) fn delay(&self, ip: Option<IpAddr>) -> Duration {
        let Some(ip) = ip else { return Duration::ZERO };
        let entries = self.entries.lock();
        match entries.get(&ip) {
            Some((n, last)) if *n > 0 && last.elapsed() < THROTTLE_FORGET => {
                let exp = n.saturating_sub(1).min(16);
                Duration::from_millis(100u64.saturating_mul(1u64 << exp)).min(THROTTLE_MAX_DELAY)
            }
            _ => Duration::ZERO,
        }
    }

    pub(crate) fn failure(&self, ip: Option<IpAddr>) {
        let Some(ip) = ip else { return };
        let mut entries = self.entries.lock();
        if entries.len() >= THROTTLE_MAX_ENTRIES {
            entries.retain(|_, (_, last)| last.elapsed() < THROTTLE_FORGET);
            if entries.len() >= THROTTLE_MAX_ENTRIES {
                // still full: drop the oldest entry
                if let Some(oldest) = entries.iter().min_by_key(|(_, (_, t))| *t).map(|(k, _)| *k) {
                    entries.remove(&oldest);
                }
            }
        }
        let e = entries.entry(ip).or_insert((0, Instant::now()));
        if e.1.elapsed() >= THROTTLE_FORGET {
            e.0 = 0;
        }
        e.0 = e.0.saturating_add(1);
        e.1 = Instant::now();
    }

    pub(crate) fn success(&self, ip: Option<IpAddr>) {
        if let Some(ip) = ip {
            self.entries.lock().remove(&ip);
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn throttle_grows_and_resets() {
        let t = LoginThrottle::default();
        let ip: Option<IpAddr> = Some("10.0.0.1".parse().unwrap());
        assert_eq!(t.delay(ip), Duration::ZERO);
        t.failure(ip);
        assert_eq!(t.delay(ip), Duration::from_millis(100));
        t.failure(ip);
        assert_eq!(t.delay(ip), Duration::from_millis(200));
        for _ in 0..20 {
            t.failure(ip);
        }
        assert_eq!(t.delay(ip), THROTTLE_MAX_DELAY);
        t.success(ip);
        assert_eq!(t.delay(ip), Duration::ZERO);
    }

    #[test]
    fn user_store() {
        let store = UserStore::from_hashes([("u", hash_password("p").unwrap())]);
        assert_eq!(store.authenticate("u", b"p"), Ok(UserIdentity::user("u")));
        assert_eq!(
            store.authenticate("u", b"x"),
            Err(StatusCode::BAD_USER_ACCESS_DENIED)
        );
        assert_eq!(
            store.authenticate("v", b"p"),
            Err(StatusCode::BAD_USER_ACCESS_DENIED)
        );
    }
}
