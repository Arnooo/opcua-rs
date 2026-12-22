//! Session service set: CreateSession, ActivateSession, CloseSession, Cancel
//! (node-opcua `ServerEngine.createSession`, `OPCUAServer._on_ActivateSessionRequest`).

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use opcua_rs_crypto::{Certificate, decrypt_user_secret, random_bytes, zeroize::Zeroizing};
use opcua_rs_secure_channel::{MessageSecurityMode, SecurityPolicy};
use opcua_rs_types::{
    ActivateSessionRequest, ActivateSessionResponse, AnonymousIdentityToken, ByteString, CancelRequest,
    CancelResponse, CloseSessionRequest, CloseSessionResponse, CreateSessionRequest, CreateSessionResponse,
    ExtensionObject, Guid, NodeId, ResponseHeader, ServiceResponse, SignatureData, StatusCode, UaStructure,
    UserNameIdentityToken, UserTokenPolicy, UserTokenType, X509IdentityToken,
};

use super::fault;
use crate::auth::SessionIdentity;
use crate::server::{Connection, ServerInner};
use crate::session::{Session, SessionState};

const NONCE_LENGTH: usize = 32;
const MAX_SESSION_NAME: usize = 256;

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

/// CreateSession.
pub(crate) fn create_session(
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
    let server_nonce = random_bytes(NONCE_LENGTH);
    let server_signature = if secure {
        let (Some(key), Some(cert)) = (&inner.private_key, &client_certificate) else {
            return security_rejected(inner, h, StatusCode::BAD_SECURITY_CHECKS_FAILED);
        };
        let mut data = cert.as_der().to_vec();
        data.extend_from_slice(r.client_nonce.as_bytes());
        match policy.asymmetric_sign(key, &data) {
            Ok(sig) => SignatureData {
                algorithm: policy.asymmetric_signature_algorithm_uri().into(),
                signature: ByteString::from(sig),
            },
            Err(_) => return security_rejected(inner, h, StatusCode::BAD_SECURITY_CHECKS_FAILED),
        }
    } else {
        SignatureData::default()
    };
    let timeout = revise_timeout(inner, r.requested_session_timeout);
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
        SessionState {
            channel_id: conn.info.channel_id,
            policy,
            mode: conn.info.mode,
            activated: false,
            identity: None,
            server_nonce: server_nonce.clone(),
            access: opcua_rs_address_space::AccessContext::anonymous(),
        },
    ));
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
        response_header: ResponseHeader::new(h, StatusCode::GOOD),
        session_id,
        authentication_token: auth_token,
        revised_session_timeout: timeout.as_secs_f64() * 1000.0,
        server_nonce: ByteString::from(server_nonce),
        server_certificate: inner
            .certificate
            .as_ref()
            .map_or_else(ByteString::null, |c| ByteString::from(c.to_der())),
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

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Result<T, StatusCode> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|_| StatusCode::BAD_INTERNAL_ERROR)
}

/// Checks the user identity token of an ActivateSession request.
async fn identify(
    inner: &Arc<ServerInner>,
    conn: &Connection,
    token: &ExtensionObject,
    user_token_signature: &SignatureData,
    server_nonce: &[u8],
) -> Result<SessionIdentity, StatusCode> {
    let info = &conn.info;
    let policies = inner
        .endpoint_for(info.policy, info.mode)
        .and_then(|e| e.user_identity_tokens)
        .unwrap_or_default();
    let opts = &inner.decoding;
    if token.is_null() {
        // a null token is an anonymous token
        return find_policy(&policies, "", UserTokenType::Anonymous)
            .map(|_| SessionIdentity::Anonymous)
            .ok_or(StatusCode::BAD_IDENTITY_TOKEN_INVALID);
    }
    let type_id = &token.type_id;
    if *type_id == AnonymousIdentityToken::binary_encoding_id() {
        let t: AnonymousIdentityToken = token
            .decode_inner(opts)
            .map_err(|_| StatusCode::BAD_IDENTITY_TOKEN_INVALID)?;
        find_policy(&policies, t.policy_id.as_str(), UserTokenType::Anonymous)
            .ok_or(StatusCode::BAD_IDENTITY_TOKEN_INVALID)?;
        return Ok(SessionIdentity::Anonymous);
    }
    if *type_id == UserNameIdentityToken::binary_encoding_id() {
        let t: UserNameIdentityToken = token
            .decode_inner(opts)
            .map_err(|_| StatusCode::BAD_IDENTITY_TOKEN_INVALID)?;
        let policy = find_policy(&policies, t.policy_id.as_str(), UserTokenType::UserName)
            .ok_or(StatusCode::BAD_IDENTITY_TOKEN_INVALID)?;
        let authenticator = inner
            .config
            .authenticator
            .clone()
            .ok_or(StatusCode::BAD_IDENTITY_TOKEN_INVALID)?;
        let sec = token_security_policy(policy, info.policy)?;
        let secret = t.password.as_bytes().to_vec();
        let password: Zeroizing<Vec<u8>> = if sec.is_none() {
            if info.mode != MessageSecurityMode::SignAndEncrypt && !inner.config.allow_plaintext_password {
                tracing::warn!("clear-text password refused on an unencrypted channel");
                return Err(StatusCode::BAD_IDENTITY_TOKEN_REJECTED);
            }
            if !t.encryption_algorithm.as_str().is_empty() {
                return Err(StatusCode::BAD_IDENTITY_TOKEN_INVALID);
            }
            Zeroizing::new(secret)
        } else {
            if t.encryption_algorithm.as_str() != sec.asymmetric_encryption_algorithm_uri() {
                return Err(StatusCode::BAD_IDENTITY_TOKEN_INVALID);
            }
            let key = inner
                .private_key
                .clone()
                .ok_or(StatusCode::BAD_IDENTITY_TOKEN_INVALID)?;
            let nonce = server_nonce.to_vec();
            let _permit = inner
                .auth_permits
                .acquire()
                .await
                .map_err(|_| StatusCode::BAD_INTERNAL_ERROR)?;
            blocking(move || decrypt_user_secret(sec, &key, &secret, &nonce))
                .await?
                .map_err(|_| StatusCode::BAD_IDENTITY_TOKEN_INVALID)?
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
            blocking(move || authenticator.authenticate(&name, &password)).await?
        };
        return match result {
            Ok(identity) => {
                inner.throttle.success(ip);
                Ok(SessionIdentity::UserName(identity))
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
        let cert = Certificate::from_der(t.certificate_data.as_bytes())
            .map_err(|_| StatusCode::BAD_IDENTITY_TOKEN_INVALID)?;
        let own = inner
            .certificate
            .as_ref()
            .ok_or(StatusCode::BAD_IDENTITY_TOKEN_INVALID)?;
        if user_token_signature.algorithm.as_str() != sec.asymmetric_signature_algorithm_uri() {
            return Err(StatusCode::BAD_USER_SIGNATURE_INVALID);
        }
        let mut data = own.as_der().to_vec();
        data.extend_from_slice(server_nonce);
        sec.asymmetric_verify(&cert, &data, user_token_signature.signature.as_bytes())
            .map_err(|_| StatusCode::BAD_USER_SIGNATURE_INVALID)?;
        let thumbprint = cert.thumbprint();
        let ip = info.remote_addr.map(|a| a.ip());
        return match blocking(move || authenticator.authenticate_certificate(&cert)).await? {
            Ok(identity) => Ok(SessionIdentity::Certificate(identity, thumbprint)),
            Err(status) => {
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
    let (activated, channel_id, nonce, previous) = {
        let st = session.state.lock();
        (
            st.activated,
            st.channel_id,
            st.server_nonce.clone(),
            st.identity.clone(),
        )
    };
    let rebind = channel_id != info.channel_id;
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
        let (Some(client_cert), Some(own)) = (&session.client_certificate, &inner.certificate) else {
            return security_rejected(inner, h, StatusCode::BAD_SECURITY_CHECKS_FAILED);
        };
        let sig = &r.client_signature;
        let mut data = own.as_der().to_vec();
        data.extend_from_slice(&nonce);
        if sig.algorithm.as_str() != info.policy.asymmetric_signature_algorithm_uri()
            || info
                .policy
                .asymmetric_verify(client_cert, &data, sig.signature.as_bytes())
                .is_err()
        {
            tracing::warn!(session = %session.session_id, "ActivateSession refused: bad client signature");
            return security_rejected(inner, h, StatusCode::BAD_APPLICATION_SIGNATURE_INVALID);
        }
    }
    let identity = match identify(
        inner,
        conn,
        &r.user_identity_token,
        &r.user_token_signature,
        &nonce,
    )
    .await
    {
        Ok(i) => i,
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
    if identity == SessionIdentity::Anonymous && !inner.config.allow_anonymous {
        return security_rejected(inner, h, StatusCode::BAD_IDENTITY_TOKEN_INVALID);
    }
    if rebind && previous.as_ref() != Some(&identity) {
        tracing::warn!(session = %session.session_id, "session transfer to another channel refused: other user");
        return security_rejected(inner, h, StatusCode::BAD_USER_ACCESS_DENIED);
    }
    let new_nonce = random_bytes(NONCE_LENGTH);
    let access = identity.access_context();
    {
        let mut st = session.state.lock();
        st.channel_id = info.channel_id;
        st.policy = info.policy;
        st.mode = info.mode;
        st.activated = true;
        st.identity = Some(identity.clone());
        st.server_nonce = new_nonce.clone();
        st.access = access.clone();
    }
    for sub in session.subscriptions.all() {
        sub.state.lock().access = access.clone();
    }
    session.touch();
    tracing::info!(
        session = %session.session_id,
        user = identity.user_name().unwrap_or("<anonymous>"),
        rebind,
        "session activated"
    );
    let n = r.client_software_certificates.as_ref().map_or(0, Vec::len);
    ActivateSessionResponse {
        response_header: ResponseHeader::new(h, StatusCode::GOOD),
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
    session
        .subscriptions
        .close(&inner.env, StatusCode::BAD_SESSION_CLOSED)
        .await;
    session.continuation_points.lock().clear();
    tracing::info!(session = %session.session_id, "session closed");
    CloseSessionResponse {
        response_header: ResponseHeader::new(h, StatusCode::GOOD),
    }
    .into()
}

/// Cancel: requests are not cancellable (they complete quickly); answers `cancelCount = 0`.
pub(crate) fn cancel(r: &CancelRequest) -> ServiceResponse {
    CancelResponse {
        response_header: ResponseHeader::new(&r.request_header, StatusCode::GOOD),
        cancel_count: 0,
    }
    .into()
}
