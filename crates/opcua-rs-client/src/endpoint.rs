//! Endpoint and user token policy selection.

use opcua_rs_secure_channel::{MessageSecurityMode, SecurityPolicy, security_mode_from_wire};
use opcua_rs_types::{EndpointDescription, UserTokenPolicy, UserTokenType};

use crate::config::SecurityChoice;
use crate::{ClientError, ClientResult};

/// Transport profile of OPC UA TCP binary (`opc.tcp`).
pub const UA_TCP_TRANSPORT_PROFILE: &str =
    "http://opcfoundation.org/UA-Profile/Transport/uatcp-uasc-uabinary";

/// Policy and mode of an endpoint when this client supports them.
pub fn endpoint_security(e: &EndpointDescription) -> Option<(SecurityPolicy, MessageSecurityMode)> {
    let policy = SecurityPolicy::from_uri(e.security_policy_uri.as_str())?;
    let mode = security_mode_from_wire(e.security_mode)?;
    (policy.is_none() == (mode == MessageSecurityMode::None)).then_some((policy, mode))
}

fn is_tcp(e: &EndpointDescription) -> bool {
    let profile = e.transport_profile_uri.as_str();
    (profile.is_empty() || profile == UA_TCP_TRANSPORT_PROFILE)
        && e.endpoint_url
            .as_str()
            .get(..10)
            .is_some_and(|s| s.eq_ignore_ascii_case("opc.tcp://"))
}

pub(crate) fn mode_rank(m: MessageSecurityMode) -> u8 {
    match m {
        MessageSecurityMode::None => 0,
        MessageSecurityMode::Sign => 1,
        MessageSecurityMode::SignAndEncrypt => 2,
    }
}

fn policy_rank(p: SecurityPolicy) -> u8 {
    match p {
        SecurityPolicy::None => 0,
        SecurityPolicy::Basic256Sha256 => 1,
        SecurityPolicy::Aes128Sha256RsaOaep => 2,
        SecurityPolicy::Aes256Sha256RsaPss => 3,
        // at equal security level the RSA policies are preferred (widest support)
        SecurityPolicy::EccNistP256 | SecurityPolicy::EccNistP384 => 0,
    }
}

/// Order of the endpoints with [`SecurityChoice::Auto`].
fn preference(e: &EndpointDescription, p: SecurityPolicy, m: MessageSecurityMode) -> (u8, u8, u8) {
    (e.security_level, mode_rank(m), policy_rank(p))
}

/// Checks the endpoint selected in the answer of GetEndpoints, which is not protected, against
/// the list received on the secure channel (CreateSession): it is offered and, with
/// [`SecurityChoice::Auto`], no better one was hidden.
pub(crate) fn is_confirmed(
    authentic: &[EndpointDescription],
    security: SecurityChoice,
    token_type: UserTokenType,
    selected: (SecurityPolicy, MessageSecurityMode),
) -> bool {
    let offered = authentic
        .iter()
        .filter(|e| endpoint_security(e) == Some(selected))
        .map(|e| preference(e, selected.0, selected.1))
        .max();
    let Some(offered) = offered else { return false };
    if security != SecurityChoice::Auto {
        return true;
    }
    match select_endpoint(authentic, security, token_type, true) {
        Ok(best) => endpoint_security(&best).is_some_and(|(p, m)| preference(&best, p, m) <= offered),
        // none for this user: ActivateSession will tell
        Err(_) => true,
    }
}

/// Finds the user token policy of `endpoint` usable for `token_type`. For user names, a
/// policy that encrypts the password (explicit non-`None` security policy, or the endpoint
/// policy when it is not `None`) is preferred.
pub fn select_user_token_policy(
    endpoint: &EndpointDescription,
    token_type: UserTokenType,
) -> Option<&UserTokenPolicy> {
    let policies = endpoint.user_identity_tokens.as_deref().unwrap_or_default();
    let candidates = policies.iter().filter(|p| p.token_type == token_type);
    if token_type == UserTokenType::UserName {
        let endpoint_policy = SecurityPolicy::from_uri(endpoint.security_policy_uri.as_str());
        let encrypting =
            |p: &&UserTokenPolicy| token_security_policy(p, endpoint_policy).is_some_and(|sp| !sp.is_none());
        if let Some(p) = candidates.clone().find(encrypting) {
            return Some(p);
        }
    }
    candidates.clone().find(|p| {
        token_security_policy(p, SecurityPolicy::from_uri(endpoint.security_policy_uri.as_str())).is_some()
    })
}

/// Security policy used to protect a user token: the token policy's own
/// `securityPolicyUri`, or the endpoint policy when empty. `None` when unknown.
pub fn token_security_policy(
    token_policy: &UserTokenPolicy,
    endpoint_policy: Option<SecurityPolicy>,
) -> Option<SecurityPolicy> {
    let uri = token_policy.security_policy_uri.as_str();
    if uri.is_empty() {
        endpoint_policy
    } else {
        SecurityPolicy::from_uri(uri)
    }
}

/// Selects the endpoint to connect to (node-opcua `OPCUAClient` endpoint matching).
///
/// Only `opc.tcp` endpoints with a supported policy are considered, and only those offering
/// a user token policy for `token_type`. With [`SecurityChoice::Fixed`], the policy and
/// mode must match; with [`SecurityChoice::Auto`], the endpoint with the highest
/// `securityLevel` wins, then the strongest mode, then the strongest policy. Endpoints without
/// security are only eligible without a client certificate (`has_certificate == false`), and
/// they are then the only ones: the list comes from an unprotected GetEndpoints.
pub fn select_endpoint(
    endpoints: &[EndpointDescription],
    security: SecurityChoice,
    token_type: UserTokenType,
    has_certificate: bool,
) -> ClientResult<EndpointDescription> {
    let supported: Vec<(&EndpointDescription, SecurityPolicy, MessageSecurityMode)> = endpoints
        .iter()
        .filter(|e| is_tcp(e))
        .filter_map(|e| endpoint_security(e).map(|(p, m)| (e, p, m)))
        .collect();
    let matching: Vec<_> = supported
        .iter()
        .filter(|(_, p, m)| match security {
            SecurityChoice::Fixed(fp, fm) => *p == fp && *m == fm,
            SecurityChoice::Auto => has_certificate != p.is_none(),
        })
        .collect();
    if matching.is_empty() {
        let offered: Vec<String> = supported
            .iter()
            .map(|(_, p, m)| format!("{}/{m:?}", p.name()))
            .collect();
        return Err(ClientError::Config(format!(
            "no endpoint matches the requested security {security:?} (offered: {})",
            offered.join(", ")
        )));
    }
    let with_token: Vec<_> = matching
        .iter()
        .filter(|(e, _, _)| select_user_token_policy(e, token_type).is_some())
        .collect();
    let best = with_token
        .iter()
        .max_by_key(|(e, p, m)| preference(e, *p, *m))
        .ok_or_else(|| {
            ClientError::Config(format!(
                "no matching endpoint offers a {token_type:?} user token policy"
            ))
        })?;
    Ok(best.0.clone())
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
    use opcua_rs_secure_channel::security_mode_to_wire;

    fn token(t: UserTokenType, policy: &str) -> UserTokenPolicy {
        UserTokenPolicy {
            policy_id: format!("{t:?}").into(),
            token_type: t,
            security_policy_uri: policy.into(),
            ..Default::default()
        }
    }

    fn ep(
        policy: SecurityPolicy,
        mode: MessageSecurityMode,
        level: u8,
        tokens: Vec<UserTokenPolicy>,
    ) -> EndpointDescription {
        EndpointDescription {
            endpoint_url: "opc.tcp://host:4840/UA".into(),
            security_mode: security_mode_to_wire(mode),
            security_policy_uri: policy.uri().into(),
            user_identity_tokens: Some(tokens),
            transport_profile_uri: UA_TCP_TRANSPORT_PROFILE.into(),
            security_level: level,
            ..Default::default()
        }
    }

    fn sample() -> Vec<EndpointDescription> {
        let anon = || token(UserTokenType::Anonymous, "");
        vec![
            ep(
                SecurityPolicy::None,
                MessageSecurityMode::None,
                0,
                vec![
                    anon(),
                    token(UserTokenType::UserName, SecurityPolicy::Basic256Sha256.uri()),
                ],
            ),
            ep(
                SecurityPolicy::Basic256Sha256,
                MessageSecurityMode::Sign,
                2,
                vec![anon()],
            ),
            ep(
                SecurityPolicy::Basic256Sha256,
                MessageSecurityMode::SignAndEncrypt,
                3,
                vec![anon(), token(UserTokenType::UserName, "")],
            ),
            ep(
                SecurityPolicy::Aes256Sha256RsaPss,
                MessageSecurityMode::SignAndEncrypt,
                3,
                vec![anon(), token(UserTokenType::Certificate, "")],
            ),
        ]
    }

    #[test]
    fn fixed_security() {
        let e = select_endpoint(
            &sample(),
            SecurityChoice::Fixed(
                SecurityPolicy::Basic256Sha256,
                MessageSecurityMode::SignAndEncrypt,
            ),
            UserTokenType::Anonymous,
            true,
        )
        .unwrap();
        assert_eq!(
            endpoint_security(&e),
            Some((
                SecurityPolicy::Basic256Sha256,
                MessageSecurityMode::SignAndEncrypt
            ))
        );
        let none = select_endpoint(
            &sample(),
            SecurityChoice::Fixed(SecurityPolicy::None, MessageSecurityMode::None),
            UserTokenType::UserName,
            false,
        )
        .unwrap();
        assert_eq!(none.security_policy_uri.as_str(), SecurityPolicy::None.uri());
    }

    #[test]
    fn fixed_security_not_offered() {
        let err = select_endpoint(
            &sample(),
            SecurityChoice::Fixed(
                SecurityPolicy::Aes128Sha256RsaOaep,
                MessageSecurityMode::SignAndEncrypt,
            ),
            UserTokenType::Anonymous,
            true,
        )
        .unwrap_err();
        assert!(matches!(err, ClientError::Config(_)));
    }

    #[test]
    fn token_type_filters_endpoints() {
        // only the Basic256Sha256 Sign endpoint is excluded for user names
        let err = select_endpoint(
            &sample(),
            SecurityChoice::Fixed(SecurityPolicy::Basic256Sha256, MessageSecurityMode::Sign),
            UserTokenType::UserName,
            true,
        )
        .unwrap_err();
        assert!(matches!(err, ClientError::Config(_)));
        let e = select_endpoint(&sample(), SecurityChoice::Auto, UserTokenType::Certificate, true).unwrap();
        assert_eq!(
            e.security_policy_uri.as_str(),
            SecurityPolicy::Aes256Sha256RsaPss.uri()
        );
    }

    #[test]
    fn auto_picks_most_secure() {
        let e = select_endpoint(&sample(), SecurityChoice::Auto, UserTokenType::Anonymous, true).unwrap();
        // same level 3: same mode, strongest policy wins
        assert_eq!(
            e.security_policy_uri.as_str(),
            SecurityPolicy::Aes256Sha256RsaPss.uri()
        );
        let e = select_endpoint(&sample(), SecurityChoice::Auto, UserTokenType::UserName, true).unwrap();
        assert_eq!(
            e.security_policy_uri.as_str(),
            SecurityPolicy::Basic256Sha256.uri()
        );
        // never None with a certificate, whatever the levels
        let mut lies = sample();
        lies[0].security_level = 255;
        let e = select_endpoint(&lies, SecurityChoice::Auto, UserTokenType::Anonymous, true).unwrap();
        assert_ne!(e.security_policy_uri.as_str(), SecurityPolicy::None.uri());
        lies.truncate(1);
        assert!(select_endpoint(&lies, SecurityChoice::Auto, UserTokenType::Anonymous, true).is_err());
        // without certificate: None only
        let e = select_endpoint(&sample(), SecurityChoice::Auto, UserTokenType::Anonymous, false).unwrap();
        assert_eq!(e.security_policy_uri.as_str(), SecurityPolicy::None.uri());
    }

    #[test]
    fn unsupported_endpoints_ignored() {
        let mut eps = sample();
        for e in &mut eps {
            e.security_level = 0;
        }
        let mut https = ep(
            SecurityPolicy::Aes256Sha256RsaPss,
            MessageSecurityMode::SignAndEncrypt,
            255,
            vec![token(UserTokenType::Anonymous, "")],
        );
        https.endpoint_url = "https://host/".into();
        https.transport_profile_uri = "http://opcfoundation.org/UA-Profile/Transport/https-uabinary".into();
        let mut unknown = ep(
            SecurityPolicy::Basic256Sha256,
            MessageSecurityMode::SignAndEncrypt,
            255,
            vec![],
        );
        unknown.security_policy_uri = "http://opcfoundation.org/UA/SecurityPolicy#Basic128Rsa15".into();
        unknown.user_identity_tokens = Some(vec![token(UserTokenType::Anonymous, "")]);
        let mut inconsistent = ep(
            SecurityPolicy::None,
            MessageSecurityMode::SignAndEncrypt,
            255,
            vec![token(UserTokenType::Anonymous, "")],
        );
        inconsistent.security_level = 255;
        eps.extend([https, unknown, inconsistent]);
        let e = select_endpoint(&eps, SecurityChoice::Auto, UserTokenType::Anonymous, true).unwrap();
        assert_eq!(
            e.security_policy_uri.as_str(),
            SecurityPolicy::Aes256Sha256RsaPss.uri()
        );
        assert_eq!(e.endpoint_url.as_str(), "opc.tcp://host:4840/UA");
    }

    #[test]
    fn user_token_policy_prefers_encryption() {
        let mut e = ep(
            SecurityPolicy::None,
            MessageSecurityMode::None,
            0,
            vec![
                token(UserTokenType::UserName, ""),
                token(UserTokenType::UserName, SecurityPolicy::Basic256Sha256.uri()),
            ],
        );
        let p = select_user_token_policy(&e, UserTokenType::UserName).unwrap();
        assert_eq!(
            p.security_policy_uri.as_str(),
            SecurityPolicy::Basic256Sha256.uri()
        );
        e.user_identity_tokens = Some(vec![token(UserTokenType::UserName, "")]);
        let p = select_user_token_policy(&e, UserTokenType::UserName).unwrap();
        assert_eq!(
            token_security_policy(p, Some(SecurityPolicy::None)),
            Some(SecurityPolicy::None)
        );
        assert!(select_user_token_policy(&e, UserTokenType::Certificate).is_none());
    }
}
