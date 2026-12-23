//! Endpoint descriptions and user token policies (node-opcua `OPCUAServerEndPoint`).

use opcua_rs_secure_channel::{MessageSecurityMode, SecurityPolicy, security_mode_to_wire};
use opcua_rs_types::{
    ApplicationDescription, ApplicationType, ByteString, EndpointDescription, LocalizedText, UaString,
    UserTokenPolicy, UserTokenType,
};

use crate::config::ServerConfig;
use crate::identities::OwnIdentities;

/// Transport profile of OPC UA TCP binary.
pub const TRANSPORT_PROFILE_URI: &str = "http://opcfoundation.org/UA-Profile/Transport/uatcp-uasc-uabinary";

/// Policy id of the anonymous token policy.
pub const ANONYMOUS_POLICY_ID: &str = "anonymous";

fn policy_strength(p: SecurityPolicy) -> u8 {
    match p {
        SecurityPolicy::None => 0,
        SecurityPolicy::Basic256Sha256 => 3,
        SecurityPolicy::Aes128Sha256RsaOaep => 2,
        SecurityPolicy::Aes256Sha256RsaPss => 4,
        // below the RSA policies, which every client supports
        SecurityPolicy::EccNistP256 | SecurityPolicy::EccNistP384 => 1,
    }
}

/// SecurityLevel of an endpoint: SignAndEncrypt > Sign > None, then policy strength.
pub fn security_level(policy: SecurityPolicy, mode: MessageSecurityMode) -> u8 {
    let m = match mode {
        MessageSecurityMode::None => 0,
        MessageSecurityMode::Sign => 1,
        MessageSecurityMode::SignAndEncrypt => 2,
    };
    if m == 0 {
        0
    } else {
        m * 10 + policy_strength(policy)
    }
}

/// The application description of the server.
pub fn application_description(config: &ServerConfig, discovery_url: &str) -> ApplicationDescription {
    ApplicationDescription {
        application_uri: config.application_uri.as_str().into(),
        product_uri: config.product_uri.as_str().into(),
        application_name: LocalizedText::new("en", &config.application_name),
        application_type: ApplicationType::Server,
        gateway_server_uri: UaString::null(),
        discovery_profile_uri: UaString::null(),
        discovery_urls: Some(vec![UaString::from(discovery_url)]),
    }
}

/// The secure policy used to protect user secrets on endpoints without security: the
/// strongest configured RSA policy (the ECC ones need the key exchange of an ECC channel),
/// `None` if there is none.
fn token_security_policy(config: &ServerConfig) -> SecurityPolicy {
    config
        .security
        .iter()
        .map(|(p, _)| *p)
        .filter(|p| !p.is_none() && !p.is_ecc())
        .max_by_key(|p| match p {
            // Basic256Sha256 is the most widely supported policy for user tokens
            SecurityPolicy::Basic256Sha256 => 10,
            other => policy_strength(*other),
        })
        .unwrap_or(SecurityPolicy::None)
}

/// User token policies of an endpoint.
pub fn user_token_policies(config: &ServerConfig, endpoint_policy: SecurityPolicy) -> Vec<UserTokenPolicy> {
    let mut v = Vec::new();
    if config.allow_anonymous {
        v.push(UserTokenPolicy {
            policy_id: ANONYMOUS_POLICY_ID.into(),
            token_type: UserTokenType::Anonymous,
            ..Default::default()
        });
    }
    let token_policy = if endpoint_policy.is_none() {
        token_security_policy(config)
    } else {
        endpoint_policy
    };
    if config.authenticator.is_some() && (!token_policy.is_none() || config.allow_plaintext_password) {
        v.push(UserTokenPolicy {
            policy_id: format!("username_{}", token_policy.name()).as_str().into(),
            token_type: UserTokenType::UserName,
            security_policy_uri: token_policy.uri().into(),
            ..Default::default()
        });
    }
    if config.x509_authenticator.is_some() && !token_policy.is_none() {
        v.push(UserTokenPolicy {
            policy_id: format!("certificate_{}", token_policy.name()).as_str().into(),
            token_type: UserTokenType::Certificate,
            security_policy_uri: token_policy.uri().into(),
            ..Default::default()
        });
    }
    v
}

/// All endpoint descriptions (one per configured policy and mode).
pub fn endpoint_descriptions(
    config: &ServerConfig,
    url: &str,
    identities: &OwnIdentities,
) -> Vec<EndpointDescription> {
    let server = application_description(config, url);
    config
        .security
        .iter()
        .map(|&(policy, mode)| EndpointDescription {
            endpoint_url: url.into(),
            server: server.clone(),
            server_certificate: identities
                .for_channel(policy)
                .map_or_else(ByteString::null, |i| ByteString::from(i.certificate.to_der())),
            security_mode: security_mode_to_wire(mode),
            security_policy_uri: policy.uri().into(),
            user_identity_tokens: Some(user_token_policies(config, policy)),
            transport_profile_uri: TRANSPORT_PROFILE_URI.into(),
            security_level: security_level(policy, mode),
        })
        .collect()
}
