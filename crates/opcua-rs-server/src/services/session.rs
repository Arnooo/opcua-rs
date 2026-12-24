//! Session service set: CreateSession, ActivateSession, CloseSession, Cancel
//! (node-opcua `ServerEngine.createSession`, `OPCUAServer._on_ActivateSessionRequest`).

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use opcua_rs_address_space::SessionScope;
use opcua_rs_crypto::{
    Certificate, decrypt_ecc_user_secret, decrypt_user_secret, random_bytes, zeroize::Zeroizing,
};
use opcua_rs_secure_channel::{MessageSecurityMode, SecurityPolicy};
use opcua_rs_types::additional_header::read_ecdh_policy_uri;
use opcua_rs_types::{
    ActivateSessionRequest, ActivateSessionResponse, AnonymousIdentityToken, ApplicationDescription,
    ByteString, CancelRequest, CancelResponse, CloseSessionRequest, CloseSessionResponse,
    CreateSessionRequest, CreateSessionResponse, DecodingOptions, ExtensionObject, ExtensionObjectBody, Guid,
    LocalizedText, NodeId, ResponseHeader, ServiceResponse, SignatureData, StatusCode, UaString, UaStructure,
    UserNameIdentityToken, UserTokenPolicy, UserTokenType, X509IdentityToken,
};

use super::fault;
use crate::access;
use crate::auth::SessionIdentity;
use crate::identities::{key_for_create_session, renew_after_activation};
use crate::server::{Connection, ServerInner};
use crate::session::{ClientInfo, Session, SessionState};

const NONCE_LENGTH: usize = 32;
const MAX_SESSION_NAME: usize = 256;
/// Bytes kept of each client-provided text (diagnostics).
const MAX_CLIENT_TEXT: usize = 4096;
const MAX_LOCALE_IDS: usize = 32;
const MAX_USER_HISTORY: usize = 16;

fn revise_timeout(inner: &ServerInner, requested_ms: f64) -> Duration {
    let l = &inner.config.limits;
    let max = l.max_session_timeout.max(l.min_session_timeout);
    if !(requested_ms.is_finite() && requested_ms > 0.0) {
        return max;
    }
    Duration::from_secs_f64((requested_ms / 1000.0).min(max.as_secs_f64())).clamp(l.min_session_timeout, max)
}

fn security_rejected(
    inner: &ServerInner,
    header: &opcua_rs_types::RequestHeader,
    status: StatusCode,
) -> ServiceResponse {
    inner.metrics.rejected_sessions.fetch_add(1, Ordering::Relaxed);
    inner
        .metrics
        .security_rejected_sessions
        .fetch_add(1, Ordering::Relaxed);
    fault(header, status)
}

/// The algorithm of a SignatureData, null for the ECC policies.
fn signature_algorithm(policy: SecurityPolicy) -> UaString {
    match policy.signature_data_algorithm() {
        "" => UaString::null(),
        uri => uri.into(),
    }
}

/// CreateSession.
pub(crate) async fn create_session(
    inner: &ServerInner,
    conn: &Connection,
    r: CreateSessionRequest,
) -> ServiceResponse {
    let h = &r.request_header;
    if inner.shutdown.is_cancelled() {
        return fault(h, StatusCode::BAD_SERVER_HALTED);
    }
    let policy = conn.info.policy;
    let secure = !policy.is_none();
    let client_certificate = match r.client_certificate.value() {
        Some(der) if !der.is_empty() => match Certificate::from_der(der) {
            Ok(c) => Some(c),
            Err(_) => return security_rejected(inner, h, StatusCode::BAD_CERTIFICATE_INVALID),
        },
        _ => None,
    };
    if secure {
        let Some(remote) = &conn.info.remote_certificate else {
            return security_rejected(inner, h, StatusCode::BAD_SECURITY_CHECKS_FAILED);
        };
        // the session certificate must be the channel certificate
        match &client_certificate {
            Some(c) if c.as_der() == remote.as_der() => {}
            _ => return security_rejected(inner, h, StatusCode::BAD_CERTIFICATE_INVALID),
        }
        if remote.application_uri() != Some(r.client_description.application_uri.as_str()) {
            tracing::warn!("CreateSession refused: client ApplicationUri does not match its certificate");
            return security_rejected(inner, h, StatusCode::BAD_CERTIFICATE_URI_INVALID);
        }
        if r.client_nonce.as_bytes().len() < NONCE_LENGTH {
            return security_rejected(inner, h, StatusCode::BAD_NONCE_INVALID);
        }
    }
    // the certificate this channel was opened with (one per key type)
    let own = conn.security.identities.for_channel(policy);
    let server_nonce = random_bytes(NONCE_LENGTH);
    let server_signature = if secure {
        let (Some(own), Some(cert)) = (own, &client_certificate) else {
            return security_rejected(inner, h, StatusCode::BAD_SECURITY_CHECKS_FAILED);
        };
        let mut data = cert.as_der().to_vec();
        data.extend_from_slice(r.client_nonce.as_bytes());
        // a private key operation takes about 1 ms (RSA 2048): not on the threads of the runtime, and
        // not more at once than there are CPUs
        let signed = {
            let Ok(_permit) = inner.sign_permits.acquire().await else {
                return fault(h, StatusCode::BAD_INTERNAL_ERROR);
            };
            let key = own.key.clone();
            blocking(move || policy.asymmetric_sign(&key, &data)).await
        };
        match signed.and_then(|s| s.map_err(|_| StatusCode::BAD_SECURITY_CHECKS_FAILED)) {
            Ok(sig) => SignatureData {
                algorithm: signature_algorithm(policy),
                signature: ByteString::from(sig),
            },
            Err(_) => return security_rejected(inner, h, StatusCode::BAD_SECURITY_CHECKS_FAILED),
        }
    } else {
        SignatureData::default()
    };
    let timeout = revise_timeout(inner, r.requested_session_timeout);
    // ephemeral key for the password of an ECC user token (OPC 10000-6 §6.8.2)
    let token_types: Vec<UserTokenType> = inner
        .endpoint_for(policy, conn.info.mode)
        .and_then(|e| e.user_identity_tokens)
        .unwrap_or_default()
        .iter()
        .map(|t| t.token_type)
        .collect();
    let requested_policy = read_ecdh_policy_uri(&h.additional_header, &inner.decoding);
    let (user_token_key, key_header) =
        key_for_create_session(policy, own, requested_policy.as_ref(), &token_types);
    let session_id = {
        let mut b = [0u8; 16];
        for (d, s) in b.iter_mut().zip(random_bytes(16)) {
            *d = s;
        }
        NodeId::guid(1, Guid::from_bytes(b))
    };
    let auth_token = NodeId::opaque(0, random_bytes(32));
    // client-provided: no control characters in logs
    let mut name: String = r
        .session_name
        .as_str()
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_SESSION_NAME)
        .collect();
    if name.is_empty() {
        name = format!("session{}", inner.next_session_id.fetch_add(1, Ordering::Relaxed));
    }
    let session = Arc::new(Session::new(
        session_id.clone(),
        auth_token.clone(),
        name,
        timeout,
        client_certificate,
        ClientInfo {
            description: bounded_description(r.client_description),
            server_uri: bounded(r.server_uri),
            endpoint_url: bounded(r.endpoint_url),
            max_response_message_size: r.max_response_message_size,
        },
        SessionState {
            channel_id: conn.info.channel_id,
            policy,
            mode: conn.info.mode,
            activated: false,
            identity: None,
            server_nonce: server_nonce.clone(),
            access: opcua_rs_address_space::AccessContext::anonymous().with_roles(Vec::new()),
            scope: SessionScope::new(session_id.clone()),
            role_claims: Default::default(),
            extra_roles: Vec::new(),
            user_token_key,
            locale_ids: Vec::new(),
            user_history: Vec::new(),
        },
    ));
    if inner.shutdown.is_cancelled() {
        return fault(h, StatusCode::BAD_SERVER_HALTED);
    }
    match inner
        .sessions
        .insert(session.clone(), inner.config.limits.max_sessions)
    {
        Ok(None) => {
            inner.metrics.sessions.fetch_add(1, Ordering::Relaxed);
        }
        Ok(Some(evicted)) => {
            // the session count is unchanged
            inner.metrics.session_aborts.fetch_add(1, Ordering::Relaxed);
            tracing::warn!(session = %evicted.session_id, "session table full: oldest session never activated evicted");
        }
        Err(status) => {
            inner.metrics.rejected_sessions.fetch_add(1, Ordering::Relaxed);
            tracing::warn!("CreateSession refused: too many sessions");
            return fault(h, status);
        }
    }
    inner.metrics.cumulated_sessions.fetch_add(1, Ordering::Relaxed);
    tracing::info!(session = %session_id, name = %session.name, timeout_ms = timeout.as_millis(), "session created");
    CreateSessionResponse {
        response_header: ResponseHeader {
            additional_header: key_header,
            ..ResponseHeader::new(h, StatusCode::GOOD)
        },
        session_id,
        authentication_token: auth_token,
        revised_session_timeout: timeout.as_secs_f64() * 1000.0,
        server_nonce: ByteString::from(server_nonce),
        server_certificate: own.map_or_else(ByteString::null, |i| ByteString::from(i.certificate.to_der())),
        server_endpoints: Some(inner.endpoints()),
        server_software_certificates: None,
        server_signature,
        max_request_message_size: inner.config.limits.max_request_size,
    }
    .into()
}

fn find_policy<'a>(
    policies: &'a [UserTokenPolicy],
    policy_id: &str,
    token_type: UserTokenType,
) -> Option<&'a UserTokenPolicy> {
    policies
        .iter()
        .find(|p| p.policy_id.as_str() == policy_id && p.token_type == token_type)
        // be lenient with clients that send an empty / unknown policy id
        .or_else(|| policies.iter().find(|p| p.token_type == token_type))
}

fn token_security_policy(
    policy: &UserTokenPolicy,
    channel: SecurityPolicy,
) -> Result<SecurityPolicy, StatusCode> {
    let uri = policy.security_policy_uri.as_str();
    if uri.is_empty() {
        Ok(channel)
    } else {
        SecurityPolicy::from_uri(uri).ok_or(StatusCode::BAD_IDENTITY_TOKEN_INVALID)
    }
}

/// The identity token of a request, without leaving a copy of it (it may hold a password).
fn take_token<T: UaStructure>(token: ExtensionObject, opts: &DecodingOptions) -> Result<T, StatusCode> {
    match token.body {
        ExtensionObjectBody::Decoded(b) => b.into_any().downcast::<T>().map(|t| *t).ok(),
        body => {
            let type_id = token.type_id;
            ExtensionObject { type_id, body }.decode_inner(opts).ok()
        }
    }
    .ok_or(StatusCode::BAD_IDENTITY_TOKEN_INVALID)
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Result<T, StatusCode> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|_| StatusCode::BAD_INTERNAL_ERROR)
}

/// A verified user identity token.
struct Authenticated {
    identity: SessionIdentity,
    /// Subject of the user certificate.
    subject: Option<String>,
    /// Roles given by the authenticator.
    roles: Vec<NodeId>,
}

impl Authenticated {
    fn anonymous() -> Self {
        Self {
            identity: SessionIdentity::Anonymous,
            subject: None,
            roles: Vec::new(),
        }
    }
}

/// Client-provided text kept in the session: bounded.
fn bounded(s: UaString) -> UaString {
    if s.as_str().len() <= MAX_CLIENT_TEXT {
        s
    } else {
        UaString::from(s.as_str().chars().take(MAX_CLIENT_TEXT / 4).collect::<String>())
    }
}

/// The ClientDescription kept in the session, without what the client has no use for.
fn bounded_description(d: ApplicationDescription) -> ApplicationDescription {
    ApplicationDescription {
        application_uri: bounded(d.application_uri),
        product_uri: bounded(d.product_uri),
        application_name: LocalizedText {
            locale: bounded(d.application_name.locale),
            text: bounded(d.application_name.text),
        },
        application_type: d.application_type,
        ..Default::default()
    }
}

/// The password of a UserNameIdentityToken, decrypted as its security policy requires.
async fn decrypt_password(
    inner: &Arc<ServerInner>,
    session: &Session,
    conn: &Connection,
    sec: SecurityPolicy,
    secret: Zeroizing<Vec<u8>>,
    server_nonce: &[u8],
) -> Result<Zeroizing<Vec<u8>>, StatusCode> {
    let invalid = StatusCode::BAD_IDENTITY_TOKEN_INVALID;
    let nonce = server_nonce.to_vec();
    let _permit = inner
        .auth_permits
        .acquire()
        .await
        .map_err(|_| StatusCode::BAD_INTERNAL_ERROR)?;
    if sec.is_ecc() {
        // EccEncryptedSecret for the ephemeral key given to this session, signed by the client
        // application of this channel
        let sender = conn.info.remote_certificate.clone().ok_or(invalid)?;
        let key = {
            let st = session.state.lock();
            let k = st.user_token_key.as_ref().filter(|k| k.policy == sec);
            k.map(|k| k.key.clone()).ok_or(invalid)?
        };
        let ephemeral = key.clone();
        let password =
            blocking(move || decrypt_ecc_user_secret(sec, &ephemeral, &sender, &secret, &nonce)).await?;
        let password = password.map_err(|e| {
            tracing::debug!(error = %e, "user secret refused");
            invalid
        })?;
        if let Some(k) = session.state.lock().user_token_key.as_mut()
            && Arc::ptr_eq(&k.key, &key)
        {
            k.used = true;
        }
        return Ok(password);
    }
    // on a None channel the token is encrypted with the default (RSA) certificate
    let own = conn
        .security
        .identities
        .for_channel(conn.info.policy)
        .filter(|i| sec.check_private_key(&i.key).is_ok())
        .ok_or(invalid)?;
    let key = own.key.clone();
    blocking(move || decrypt_user_secret(sec, &key, &secret, &nonce))
        .await?
        .map_err(|_| invalid)
}

/// Checks the user identity token of an ActivateSession request.
async fn identify(
    inner: &Arc<ServerInner>,
    session: &Session,
    conn: &Connection,
    token: ExtensionObject,
    user_token_signature: &SignatureData,
    server_nonce: &[u8],
) -> Result<Authenticated, StatusCode> {
    let info = &conn.info;
    let policies = inner
        .endpoint_for(info.policy, info.mode)
        .and_then(|e| e.user_identity_tokens)
        .unwrap_or_default();
    let opts = &inner.decoding;
    if token.is_null() {
        // a null token is an anonymous token
        return find_policy(&policies, "", UserTokenType::Anonymous)
            .map(|_| Authenticated::anonymous())
            .ok_or(StatusCode::BAD_IDENTITY_TOKEN_INVALID);
    }
    let type_id = &token.type_id.clone();
    if *type_id == AnonymousIdentityToken::binary_encoding_id() {
        let t: AnonymousIdentityToken = token
            .decode_inner(opts)
            .map_err(|_| StatusCode::BAD_IDENTITY_TOKEN_INVALID)?;
        find_policy(&policies, t.policy_id.as_str(), UserTokenType::Anonymous)
            .ok_or(StatusCode::BAD_IDENTITY_TOKEN_INVALID)?;
        return Ok(Authenticated::anonymous());
    }
    if *type_id == UserNameIdentityToken::binary_encoding_id() {
        let t = take_token::<UserNameIdentityToken>(token, opts)?;
        // may be a clear-text password: wiped when dropped
        let secret = Zeroizing::new(t.password.into_inner().unwrap_or_default());
        let policy = find_policy(&policies, t.policy_id.as_str(), UserTokenType::UserName)
            .ok_or(StatusCode::BAD_IDENTITY_TOKEN_INVALID)?;
        let authenticator = inner
            .config
            .authenticator
            .clone()
            .ok_or(StatusCode::BAD_IDENTITY_TOKEN_INVALID)?;
        let sec = token_security_policy(policy, info.policy)?;
        let password: Zeroizing<Vec<u8>> = if sec.is_none() {
            if info.mode != MessageSecurityMode::SignAndEncrypt && !inner.config.allow_plaintext_password {
                tracing::warn!("clear-text password refused on an unencrypted channel");
                return Err(StatusCode::BAD_IDENTITY_TOKEN_REJECTED);
            }
            if !t.encryption_algorithm.as_str().is_empty() {
                return Err(StatusCode::BAD_IDENTITY_TOKEN_INVALID);
            }
            secret
        } else {
            if t.encryption_algorithm.as_str() != sec.asymmetric_encryption_algorithm_uri() {
                return Err(StatusCode::BAD_IDENTITY_TOKEN_INVALID);
            }
            decrypt_password(inner, session, conn, sec, secret, server_nonce).await?
        };
        let user = t.user_name.as_str().to_owned();
        let ip = info.remote_addr.map(|a| a.ip());
        let delay = inner.throttle.delay(ip);
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        let name = user.clone();
        // Argon2 needs ~19 MiB per verification: bound how many run at once (a flood of
        // ActivateSession requests would otherwise fill the blocking pool and the memory)
        let result = {
            let _permit = inner
                .auth_permits
                .acquire()
                .await
                .map_err(|_| StatusCode::BAD_INTERNAL_ERROR)?;
            blocking(move || {
                let user = authenticator.authenticate(&name, &password)?;
                let roles = authenticator.roles(&user);
                Ok::<_, StatusCode>((user, roles))
            })
            .await?
        };
        return match result {
            Ok((user, roles)) => {
                inner.throttle.success(ip);
                Ok(Authenticated {
                    identity: SessionIdentity::UserName(user),
                    subject: None,
                    roles,
                })
            }
            Err(status) => {
                inner.throttle.failure(ip);
                inner.metrics.failed_logins.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(user = ?user, remote = ?ip, %status, "authentication failed");
                Err(if status.is_bad() {
                    status
                } else {
                    StatusCode::BAD_USER_ACCESS_DENIED
                })
            }
        };
    }
    if *type_id == X509IdentityToken::binary_encoding_id() {
        let t: X509IdentityToken = token
            .decode_inner(opts)
            .map_err(|_| StatusCode::BAD_IDENTITY_TOKEN_INVALID)?;
        let policy = find_policy(&policies, t.policy_id.as_str(), UserTokenType::Certificate)
            .ok_or(StatusCode::BAD_IDENTITY_TOKEN_INVALID)?;
        let authenticator = inner
            .config
            .x509_authenticator
            .clone()
            .ok_or(StatusCode::BAD_IDENTITY_TOKEN_INVALID)?;
        let sec = token_security_policy(policy, info.policy)?;
        if sec.is_none() {
            return Err(StatusCode::BAD_IDENTITY_TOKEN_REJECTED);
        }
        let own = conn
            .security
            .identities
            .for_channel(info.policy)
            .ok_or(StatusCode::BAD_IDENTITY_TOKEN_INVALID)?;
        if !sec.accepts_signature_algorithm(user_token_signature.algorithm.as_str()) {
            return Err(StatusCode::BAD_USER_SIGNATURE_INVALID);
        }
        let mut data = own.certificate.as_der().to_vec();
        data.extend_from_slice(server_nonce);
        let signature = user_token_signature.signature.clone();
        let ip = info.remote_addr.map(|a| a.ip());
        let delay = inner.throttle.delay(ip);
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        let result = {
            let _permit = inner
                .auth_permits
                .acquire()
                .await
                .map_err(|_| StatusCode::BAD_INTERNAL_ERROR)?;
            blocking(move || {
                let cert = Certificate::from_der(t.certificate_data.as_bytes())
                    .map_err(|_| StatusCode::BAD_IDENTITY_TOKEN_INVALID)?;
                sec.asymmetric_verify(&cert, &data, signature.as_bytes())
                    .map_err(|_| StatusCode::BAD_USER_SIGNATURE_INVALID)?;
                let user = authenticator.authenticate_certificate(&cert)?;
                let roles = authenticator.roles(&user);
                Ok::<_, StatusCode>(Authenticated {
                    identity: SessionIdentity::Certificate(user, cert.thumbprint()),
                    subject: Some(cert.subject().to_string()),
                    roles,
                })
            })
            .await?
        };
        return match result {
            Ok(authenticated) => {
                inner.throttle.success(ip);
                Ok(authenticated)
            }
            Err(status) => {
                inner.throttle.failure(ip);
                inner.metrics.failed_logins.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(remote = ?ip, %status, "X.509 user certificate refused");
                Err(if status.is_bad() {
                    status
                } else {
                    StatusCode::BAD_IDENTITY_TOKEN_REJECTED
                })
            }
        };
    }
    Err(StatusCode::BAD_IDENTITY_TOKEN_INVALID)
}

/// ActivateSession.
pub(crate) async fn activate_session(
    inner: &Arc<ServerInner>,
    conn: &Connection,
    r: ActivateSessionRequest,
) -> ServiceResponse {
    let h = &r.request_header;
    let Some(session) = inner.sessions.get(&h.authentication_token) else {
        return fault(h, StatusCode::BAD_SESSION_ID_INVALID);
    };
    let info = &conn.info;
    let (activated, old_channel_id, nonce, previous) = {
        let st = session.state.lock();
        (
            st.activated,
            st.channel_id,
            st.server_nonce.clone(),
            st.identity.clone(),
        )
    };
    let rebind = old_channel_id != info.channel_id;
    if rebind {
        if !activated {
            return security_rejected(inner, h, StatusCode::BAD_SECURE_CHANNEL_ID_INVALID);
        }
        // the new channel must belong to the same client application
        let same_cert = match (&info.remote_certificate, &session.client_certificate) {
            (Some(a), Some(b)) => a.as_der() == b.as_der(),
            (None, None) => true,
            _ => false,
        };
        if !same_cert {
            return security_rejected(inner, h, StatusCode::BAD_SECURITY_CHECKS_FAILED);
        }
    }
    if !info.policy.is_none() {
        let own = conn.security.identities.for_policy(info.policy);
        let (Some(client_cert), Some(own)) = (&session.client_certificate, own) else {
            return security_rejected(inner, h, StatusCode::BAD_SECURITY_CHECKS_FAILED);
        };
        let sig = &r.client_signature;
        let mut data = own.certificate.as_der().to_vec();
        data.extend_from_slice(&nonce);
        if !info.policy.accepts_signature_algorithm(sig.algorithm.as_str())
            || info
                .policy
                .asymmetric_verify(client_cert, &data, sig.signature.as_bytes())
                .is_err()
        {
            tracing::warn!(session = %session.session_id, "ActivateSession refused: bad client signature");
            return security_rejected(inner, h, StatusCode::BAD_APPLICATION_SIGNATURE_INVALID);
        }
    }
    let authenticated = match identify(
        inner,
        &session,
        conn,
        r.user_identity_token,
        &r.user_token_signature,
        &nonce,
    )
    .await
    {
        Ok(a) => a,
        Err(status) => {
            inner.metrics.rejected_sessions.fetch_add(1, Ordering::Relaxed);
            inner
                .metrics
                .security_rejected_sessions
                .fetch_add(1, Ordering::Relaxed);
            // the nonce is kept: the client may retry with the nonce it knows
            return fault(h, status);
        }
    };
    let Authenticated {
        identity,
        subject,
        roles: extra_roles,
    } = authenticated;
    if identity == SessionIdentity::Anonymous && !inner.config.allow_anonymous {
        return security_rejected(inner, h, StatusCode::BAD_IDENTITY_TOKEN_INVALID);
    }
    if rebind && previous.as_ref() != Some(&identity) {
        tracing::warn!(session = %session.session_id, "session transfer to another channel refused: other user");
        return security_rejected(inner, h, StatusCode::BAD_USER_ACCESS_DENIED);
    }
    let new_nonce = random_bytes(NONCE_LENGTH);
    let role_claims = access::role_claims(inner, &identity, subject, info);
    let requested_policy = read_ecdh_policy_uri(&h.additional_header, &inner.decoding);
    let user_changed = previous.as_ref().is_some_and(|p| *p != identity);
    let (previous_scope, key_header) = {
        // the roles are resolved and stored under the address space lock: a concurrent change
        // of the role configuration is seen either here or by `access::refresh_roles`
        let space = inner.address_space.read();
        let access = access::access_context(&space, &identity, &role_claims, &extra_roles, info.mode);
        let mut st = session.state.lock();
        if st.server_nonce != nonce {
            // another ActivateSession completed meanwhile: this one was verified against the
            // previous nonce and user
            drop(st);
            drop(space);
            return security_rejected(inner, h, StatusCode::BAD_NONCE_INVALID);
        }
        let weaker = st.activated && access::is_weaker(access.channel, st.access.channel);
        st.channel_id = info.channel_id;
        st.policy = info.policy;
        st.mode = info.mode;
        st.activated = true;
        st.identity = Some(identity.clone());
        st.server_nonce = new_nonce.clone();
        st.access = access;
        // what the previous user opened, or opened on a better protected channel, is closed
        let previous_scope = (user_changed || weaker)
            .then(|| std::mem::replace(&mut st.scope, SessionScope::new(session.session_id.clone())));
        st.role_claims = role_claims;
        st.extra_roles = extra_roles;
        if let Some(l) = r.locale_ids.filter(|l| !l.is_empty()) {
            st.locale_ids = l.into_iter().take(MAX_LOCALE_IDS).map(bounded).collect();
        }
        let user = UaString::from(identity.user_name().unwrap_or(""));
        if st.user_history.last() != Some(&user) {
            if st.user_history.len() >= MAX_USER_HISTORY {
                st.user_history.remove(0);
            }
            st.user_history.push(user);
        }
        let key_header = renew_after_activation(
            &mut st.user_token_key,
            info.policy,
            conn.security.identities.for_policy(info.policy),
            requested_policy.as_ref(),
        );
        (previous_scope, key_header)
    };
    if inner.sessions.get(&h.authentication_token).is_none() {
        // closed or evicted while the user token was being checked
        let scope = {
            let mut st = session.state.lock();
            st.activated = false;
            st.scope.clone()
        };
        for scope in previous_scope.iter().chain(Some(&scope)) {
            scope.end();
        }
        return fault(h, StatusCode::BAD_SESSION_ID_INVALID);
    }
    inner.update_channel_binding(info.channel_id);
    let current_channel = || session.state.lock().channel_id;
    for p in session.subscriptions.queue.set_channel(current_channel) {
        tokio::spawn(p.fail(StatusCode::BAD_SECURE_CHANNEL_ID_INVALID));
    }
    if rebind {
        inner.update_channel_binding(old_channel_id);
    }
    if previous_scope.is_some() {
        // browse results computed for the previous user, or for a better protected channel
        session.continuation_points.lock().clear();
        session.history.clear();
    }
    // values read for another user, or for a better protected channel, are not delivered
    session.propagate_access(&inner.env, previous_scope.is_some());
    if let Some(scope) = previous_scope {
        scope.end();
    }
    crate::diagnostics::add_session(inner, &session);
    session.touch();
    tracing::info!(
        session = %session.session_id,
        user = identity.user_name().unwrap_or("<anonymous>"),
        rebind,
        "session activated"
    );
    let n = r.client_software_certificates.as_ref().map_or(0, Vec::len);
    ActivateSessionResponse {
        response_header: ResponseHeader {
            additional_header: key_header,
            ..ResponseHeader::new(h, StatusCode::GOOD)
        },
        server_nonce: ByteString::from(new_nonce),
        results: Some(vec![StatusCode::GOOD; n]),
        diagnostic_infos: None,
    }
    .into()
}

/// CloseSession: the subscriptions are always deleted (no transfer of orphan subscriptions).
pub(crate) async fn close_session(
    inner: &Arc<ServerInner>,
    conn: &Connection,
    r: &CloseSessionRequest,
) -> ServiceResponse {
    let h = &r.request_header;
    let Some(session) = inner.sessions.get(&h.authentication_token) else {
        return fault(h, StatusCode::BAD_SESSION_ID_INVALID);
    };
    if session.state.lock().channel_id != conn.info.channel_id {
        return security_rejected(inner, h, StatusCode::BAD_SECURE_CHANNEL_ID_INVALID);
    }
    if inner.sessions.remove(&h.authentication_token).is_some() {
        inner.metrics.sessions.fetch_sub(1, Ordering::Relaxed);
    }
    inner
        .session_closed(&session, StatusCode::BAD_SESSION_CLOSED)
        .await;
    tracing::info!(session = %session.session_id, "session closed");
    CloseSessionResponse {
        response_header: ResponseHeader::new(h, StatusCode::GOOD),
    }
    .into()
}

/// Cancel: of the waiting Publish requests. The other requests complete quickly.
pub(crate) fn cancel(session: &Session, r: &CancelRequest) -> ServiceResponse {
    let cancelled = session.subscriptions.queue.cancel(r.request_handle);
    let cancel_count = u32::try_from(cancelled.len()).unwrap_or(u32::MAX);
    for p in cancelled {
        tokio::spawn(p.fail(StatusCode::BAD_REQUEST_CANCELLED_BY_CLIENT));
    }
    CancelResponse {
        response_header: ResponseHeader::new(&r.request_header, StatusCode::GOOD),
        cancel_count,
    }
    .into()
}
