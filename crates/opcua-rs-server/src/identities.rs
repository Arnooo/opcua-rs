//! Own application identities (one certificate and key per key type: RSA, ECC P-256, ECC
//! P-384) and the ephemeral keys given to clients for the user tokens of the ECC policies.

use std::sync::Arc;

use opcua_rs_crypto::{
    Certificate, CertificateManager, EphemeralKey, KeyType, OwnCertificateParams, PrivateKey,
    sign_ephemeral_key,
};
use opcua_rs_secure_channel::SecurityPolicy;
use opcua_rs_types::additional_header::{EcdhKey, ecdh_key_header};
use opcua_rs_types::{ByteString, ExtensionObject, StatusCode, UaString, UserTokenType};

use crate::config::ServerConfig;
use crate::error::ServerError;

/// A certificate and its private key.
#[derive(Debug, Clone)]
pub(crate) struct Identity {
    pub certificate: Arc<Certificate>,
    pub key: Arc<PrivateKey>,
}

/// The own certificates of the server.
#[derive(Debug, Clone, Default)]
pub(crate) struct OwnIdentities {
    /// The first one is the primary identity (RSA unless every endpoint is ECC).
    all: Vec<Identity>,
}

impl OwnIdentities {
    /// The configured certificates, completed with those of the PKI for the key types needed
    /// by the endpoints.
    pub fn load(
        config: &ServerConfig,
        pki: Option<&CertificateManager>,
        params: &OwnCertificateParams,
    ) -> Result<Self, ServerError> {
        let configured = config
            .certificate
            .iter()
            .chain(&config.additional_certificates)
            .map(|(c, k)| Identity {
                certificate: c.clone(),
                key: k.clone(),
            });
        let mut identities = Self {
            all: configured.collect(),
        };
        for i in &identities.all {
            if !i.key.matches_certificate(&i.certificate) {
                return Err(ServerError::Config(
                    "private key does not match the certificate".into(),
                ));
            }
        }
        if let Some(pki) = pki {
            let policies = || config.security.iter().map(|(p, _)| *p);
            let mut needed: Vec<KeyType> = Vec::new();
            // the RSA certificate also protects the user tokens of the None endpoints
            if config.certificate.is_none() && !policies().all(|p| p.is_ecc()) {
                needed.push(KeyType::Rsa);
            }
            needed.extend(policies().filter_map(|p| match p.key_type() {
                Some(KeyType::Rsa) | None => None,
                ecc => ecc,
            }));
            for key_type in needed {
                if identities.all.iter().all(|i| i.key.key_type() != key_type) {
                    let (c, k) = pki.ensure_own_certificate_for(params, key_type)?;
                    identities.all.push(Identity {
                        certificate: Arc::new(c),
                        key: Arc::new(k),
                    });
                }
            }
        }
        for (policy, _) in config.security.iter().filter(|(p, _)| !p.is_none()) {
            if identities.for_policy(*policy).is_none() {
                return Err(ServerError::Config(format!(
                    "no certificate usable with {} (secure endpoints need a PKI folder or explicit certificates)",
                    policy.name()
                )));
            }
        }
        Ok(identities)
    }

    /// These identities with another one for its key type. `None` when an endpoint would be left
    /// without usable certificate.
    pub fn replaced(&self, config: &ServerConfig, new: Identity) -> Option<Self> {
        let mut all = self.all.clone();
        let old = all.iter_mut().find(|i| i.key.key_type() == new.key.key_type())?;
        *old = new;
        let identities = Self { all };
        config
            .security
            .iter()
            .all(|(p, _)| p.is_none() || identities.for_policy(*p).is_some())
            .then_some(identities)
    }

    /// The identity of a key type.
    pub fn of_type(&self, key_type: KeyType) -> Option<&Identity> {
        self.all.iter().find(|i| i.key.key_type() == key_type)
    }

    /// The key types, the primary one first.
    pub fn key_types(&self) -> Vec<KeyType> {
        self.all.iter().map(|i| i.key.key_type()).collect()
    }

    /// The identity presented by default (None endpoints).
    pub fn primary(&self) -> Option<&Identity> {
        self.all.first()
    }

    /// The identity of a secure policy.
    pub fn for_policy(&self, policy: SecurityPolicy) -> Option<&Identity> {
        if policy.is_none() {
            return None;
        }
        self.all.iter().find(|i| {
            policy.check_certificate(&i.certificate).is_ok() && policy.check_private_key(&i.key).is_ok()
        })
    }

    /// The identity presented on the endpoints of `policy`.
    pub fn for_channel(&self, policy: SecurityPolicy) -> Option<&Identity> {
        if policy.is_none() {
            self.primary()
        } else {
            self.for_policy(policy)
        }
    }

    /// The other identities, for the secure channel configuration.
    pub fn additional(&self) -> Vec<(Arc<Certificate>, Arc<PrivateKey>)> {
        self.all
            .iter()
            .skip(1)
            .map(|i| (i.certificate.clone(), i.key.clone()))
            .collect()
    }
}

/// The ephemeral key given to a client for the secret of its next user token.
#[derive(Debug)]
pub(crate) struct UserTokenKey {
    pub policy: SecurityPolicy,
    pub key: Arc<EphemeralKey>,
    /// A secret was read with it: replaced by the next successful ActivateSession.
    pub used: bool,
}

/// The policy requested with `ECDHPolicyUri`, when it is one with a key agreement (other
/// values are ignored, as node-opcua does).
fn requested_policy(uri: Option<&UaString>) -> Option<SecurityPolicy> {
    SecurityPolicy::from_uri(uri?.as_str()).filter(SecurityPolicy::is_ecc)
}

fn signed_key(policy: SecurityPolicy, identity: &Identity) -> Result<(UserTokenKey, EcdhKey), StatusCode> {
    let failed = |_| StatusCode::BAD_INTERNAL_ERROR;
    let curve = policy
        .ecc_curve()
        .ok_or(StatusCode::BAD_SECURITY_POLICY_REJECTED)?;
    let key = EphemeralKey::generate(curve).map_err(failed)?;
    let signature = sign_ephemeral_key(policy, &identity.key, &key).map_err(failed)?;
    let header = EcdhKey::Key {
        public_key: ByteString::from(key.public_key().to_vec()),
        signature: ByteString::from(signature),
    };
    Ok((
        UserTokenKey {
            policy,
            key: Arc::new(key),
            used: false,
        },
        header,
    ))
}

/// Ephemeral key of a CreateSession response (OPC 10000-6 §6.8.2): when the client asks for
/// one, or when the user name tokens of its endpoint need one. Only the policy of the channel
/// is served. Returns the key to keep in the session and the additional header.
pub(crate) fn key_for_create_session(
    channel_policy: SecurityPolicy,
    identity: Option<&Identity>,
    requested_uri: Option<&UaString>,
    token_types: &[UserTokenType],
) -> (Option<UserTokenKey>, ExtensionObject) {
    let implied = channel_policy.is_ecc() && token_types.contains(&UserTokenType::UserName);
    let policy = match requested_policy(requested_uri) {
        Some(p) => p,
        None if implied => channel_policy,
        None => return (None, ExtensionObject::null()),
    };
    if policy != channel_policy {
        let refused = EcdhKey::Refused(StatusCode::BAD_SECURITY_POLICY_REJECTED);
        return (None, ecdh_key_header(refused));
    }
    let made = identity
        .ok_or(StatusCode::BAD_SECURITY_POLICY_REJECTED)
        .and_then(|i| signed_key(policy, i));
    match made {
        Ok((key, header)) => (Some(key), ecdh_key_header(header)),
        Err(status) => (None, ecdh_key_header(EcdhKey::Refused(status))),
    }
}

/// Ephemeral key of a successful ActivateSession: a new one when the client asks for it or
/// when the previous one was used (a used key is never taken again). `slot` is the key of the
/// session.
pub(crate) fn renew_after_activation(
    slot: &mut Option<UserTokenKey>,
    channel_policy: SecurityPolicy,
    identity: Option<&Identity>,
    requested_uri: Option<&UaString>,
) -> ExtensionObject {
    let used = slot.as_ref().is_some_and(|k| k.used);
    if used || slot.as_ref().is_some_and(|k| k.policy != channel_policy) {
        *slot = None;
    }
    let wanted = requested_policy(requested_uri).or(used.then_some(channel_policy));
    let Some(policy) = wanted.filter(|p| *p == channel_policy && p.is_ecc()) else {
        return ExtensionObject::null();
    };
    match identity.map(|i| signed_key(policy, i)) {
        Some(Ok((key, header))) => {
            *slot = Some(key);
            ecdh_key_header(header)
        }
        _ => {
            tracing::warn!("no ephemeral key for the next user token");
            ExtensionObject::null()
        }
    }
}
