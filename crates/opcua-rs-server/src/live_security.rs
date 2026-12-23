//! The own certificates in use, which ApplyChanges can replace while the server runs, and the
//! enforcement of the new certificates and trust list on the open channels.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use opcua_rs_crypto::{Certificate, CertificateManager, CertificateUsage, TrustListContent, VerifyContext};
use opcua_rs_secure_channel::{ResponseSender, SecurityPolicy, ServerChannelConfig, TransportLimits};
use opcua_rs_types::{DecodingOptions, MemoryBudget, StatusCode};

use crate::config::ServerConfig;
use crate::endpoints;
use crate::identities::OwnIdentities;
use crate::server::ServerInner;

/// What a new secure channel is opened with. It is replaced as a whole (a new `Arc`) when the own
/// certificates or the trust list change; a channel keeps the one it was opened with.
#[derive(Debug)]
pub(crate) struct LiveSecurity {
    pub identities: OwnIdentities,
    pub channel: Arc<ServerChannelConfig>,
}

impl LiveSecurity {
    pub fn new(
        config: &ServerConfig,
        identities: OwnIdentities,
        pki: Option<&Arc<CertificateManager>>,
        decoding: &DecodingOptions,
        memory: Option<&Arc<MemoryBudget>>,
    ) -> Self {
        let l = &config.limits;
        let channel = Arc::new(ServerChannelConfig {
            limits: TransportLimits {
                max_message_size: l.max_request_size,
                ..TransportLimits::default()
            },
            decoding: DecodingOptions {
                memory_budget: memory.cloned(),
                ..decoding.clone()
            },
            certificate: identities.primary().map(|i| i.certificate.clone()),
            private_key: identities.primary().map(|i| i.key.clone()),
            additional_certificates: identities.additional(),
            certificate_manager: pki.cloned(),
            allowed: config.security.clone(),
            min_token_lifetime: config.min_token_lifetime,
            max_token_lifetime: config.max_token_lifetime,
            max_pending_requests: l.max_pending_requests_per_channel.max(1),
            hello_timeout: config.hello_timeout,
            session_bind_timeout: config.session_bind_timeout,
            idle_timeout: config.channel_idle_timeout,
        });
        Self { identities, channel }
    }
}

/// `true` when a client certificate is still accepted.
fn is_accepted(
    pki: &CertificateManager,
    content: &TrustListContent,
    certificate: &Certificate,
    policy: SecurityPolicy,
) -> bool {
    let ctx = VerifyContext {
        security_policy: Some(policy).filter(|p| !p.is_none()),
        usage: Some(CertificateUsage::Client),
        ..Default::default()
    };
    pki.verify_with(content, certificate, &ctx).is_ok()
}

impl ServerInner {
    /// The certificates and channel configuration in use now.
    pub fn live(&self) -> Arc<LiveSecurity> {
        self.live.read().clone()
    }

    /// Uses new own certificates (`None`: the same ones, after a change of the trust list) for the
    /// channels opened from now on, and in the endpoint descriptions.
    /// [`enforce_security`](Self::enforce_security) deals with the open channels.
    pub fn replace_security(&self, identities: Option<OwnIdentities>) {
        let identities = identities.unwrap_or_else(|| self.live().identities.clone());
        let live = Arc::new(LiveSecurity::new(
            &self.config,
            identities,
            self.pki.as_ref(),
            &self.decoding,
            self.memory.as_ref(),
        ));
        *self.live.write() = live.clone();
        let mut all = self.endpoints.write();
        if let Some(url) = all.first().map(|e| e.endpoint_url.as_str().to_owned()) {
            *all = endpoints::endpoint_descriptions(&self.config, &url, &live.identities);
        }
    }

    /// After `delay`, which lets the response to the current request go out: closes the channels
    /// opened with a certificate that is not used any more, and the channels and sessions of the
    /// clients that are not trusted any more (OPC 10000-12 §7.10.9). The sessions of the other
    /// clients are kept: they reconnect as after a network interruption.
    pub async fn enforce_security(self: Arc<Self>, own_certificates_changed: bool, delay: Duration) {
        tokio::select! {
            _ = self.shutdown.cancelled() => return,
            _ = tokio::time::sleep(delay) => {}
        }
        let senders: Vec<ResponseSender> = self.channels.lock().values().cloned().collect();
        let sessions = self.sessions.all();
        let inner = self.clone();
        let judged = tokio::task::spawn_blocking(move || {
            let trust = inner.pki.as_ref().and_then(|pki| match pki.trust_list() {
                Ok(content) => Some((pki, content)),
                Err(e) => {
                    tracing::error!(error = %e, "trust list not readable: closing every secure channel");
                    None
                }
            });
            // without readable trust list, nobody is trusted
            let accepted = |c: &Certificate, policy| {
                trust
                    .as_ref()
                    .is_some_and(|(pki, content)| is_accepted(pki, content, c, policy))
            };
            let live = inner.live();
            let mut close = Vec::new();
            for sender in senders {
                let info = sender.info();
                let trusted = info
                    .remote_certificate
                    .as_ref()
                    .is_none_or(|c| accepted(c, info.policy));
                // the clients of the None endpoints encrypt their passwords for the old certificate
                let same_own = !own_certificates_changed
                    || live
                        .identities
                        .for_policy(info.policy)
                        .zip(sender.local_certificate())
                        .is_some_and(|(i, own)| i.certificate == *own);
                if !trusted {
                    close.push((sender, StatusCode::BAD_SECURITY_CHECKS_FAILED));
                } else if !same_own {
                    close.push((sender, StatusCode::GOOD));
                }
            }
            let ended: Vec<_> = sessions
                .into_iter()
                .filter(|s| {
                    let policy = s.state.lock().policy;
                    s.client_certificate.as_ref().is_some_and(|c| {
                        // on a None channel the certificate is not authenticated
                        !policy.is_none() && !accepted(c, policy)
                    })
                })
                .collect();
            (close, ended)
        });
        let Ok((close, ended)) = judged.await else { return };
        let ended = ended.iter().filter(|session| {
            let removed = self.sessions.remove(&session.auth_token).is_some();
            if removed {
                self.metrics.sessions.fetch_sub(1, Ordering::Relaxed);
                self.metrics.session_aborts.fetch_add(1, Ordering::Relaxed);
                tracing::info!(session = %session.session_id, "session closed: client no longer trusted");
            }
            removed
        });
        let ended = ended.map(|session| self.session_closed(session, StatusCode::BAD_SESSION_CLOSED));
        futures::future::join_all(ended).await;
        tracing::info!(
            channels = close.len(),
            "channels closed after a change of certificates"
        );
        let closing = close.iter().map(|(sender, status)| sender.close(*status));
        futures::future::join_all(closing).await;
    }
}
