//! User identity tokens and session signatures (ActivateSession).

use opcua_rs_crypto::{Certificate, PrivateKey, encrypt_ecc_user_secret, encrypt_user_secret};
use opcua_rs_secure_channel::{MessageSecurityMode, SecurityPolicy};
use opcua_rs_types::{
    AnonymousIdentityToken, ByteString, EndpointDescription, ExtensionObject, SignatureData, StatusCode,
    UaString, UserNameIdentityToken, UserTokenType, X509IdentityToken,
};

use crate::config::IdentityToken;
use crate::endpoint::{select_user_token_policy, token_security_policy};
use crate::{ClientError, ClientResult};

/// Minimum length of a server nonce used to encrypt or sign a user token.
pub const MIN_SERVER_NONCE: usize = 32;

/// Concatenation `certificate || nonce` signed in CreateSession / ActivateSession.
fn signed_data(certificate: &[u8], nonce: &[u8]) -> Vec<u8> {
    let mut data = Vec::with_capacity(certificate.len() + nonce.len());
    data.extend_from_slice(certificate);
    data.extend_from_slice(nonce);
    data
}

/// The algorithm of a SignatureData, null for the ECC policies.
fn signature_algorithm(policy: SecurityPolicy) -> UaString {
    match policy.signature_data_algorithm() {
        "" => UaString::null(),
        uri => uri.into(),
    }
}

/// Client signature of ActivateSession: `sign(serverCertificate || serverNonce)` with the
/// client key. Empty for policy `None`.
pub fn client_signature(
    policy: SecurityPolicy,
    key: Option<&PrivateKey>,
    server_certificate: &[u8],
    server_nonce: &[u8],
) -> ClientResult<SignatureData> {
    if policy.is_none() {
        return Ok(SignatureData::default());
    }
    let key = key.ok_or_else(|| ClientError::Config("a client private key is required".into()))?;
    let signature = policy.asymmetric_sign(key, &signed_data(server_certificate, server_nonce))?;
    Ok(SignatureData {
        algorithm: signature_algorithm(policy),
        signature: ByteString::from(signature),
    })
}

/// Verifies the server signature of CreateSession: `sign(clientCertificate || clientNonce)`
/// with the server key. Nothing to verify for policy `None`.
pub fn verify_server_signature(
    policy: SecurityPolicy,
    server_certificate: &Certificate,
    client_certificate: &[u8],
    client_nonce: &[u8],
    signature: &SignatureData,
) -> ClientResult<()> {
    if policy.is_none() {
        return Ok(());
    }
    if !policy.accepts_signature_algorithm(signature.algorithm.as_str()) {
        return Err(ClientError::Status(StatusCode::BAD_SECURITY_CHECKS_FAILED));
    }
    policy
        .asymmetric_verify(
            server_certificate,
            &signed_data(client_certificate, client_nonce),
            signature.signature.as_bytes(),
        )
        .map_err(|_| ClientError::Status(StatusCode::BAD_SECURITY_CHECKS_FAILED))
}

/// Inputs of the identity token construction.
#[derive(Debug, Clone, Copy)]
pub struct TokenContext<'a> {
    /// The endpoint the session is connected to (user token policies, policy).
    pub endpoint: &'a EndpointDescription,
    /// Mode of the secure channel.
    pub channel_mode: MessageSecurityMode,
    /// Server certificate (from the endpoint / CreateSession).
    pub server_certificate: Option<&'a Certificate>,
    /// Last server nonce (CreateSession or previous ActivateSession).
    pub server_nonce: &'a [u8],
    /// Client application key of the channel policy (signs the passwords of the ECC policies).
    pub client_key: Option<&'a PrivateKey>,
    /// Ephemeral public key given by the server for the next user token (ECC policies),
    /// signature verified.
    pub server_ephemeral_key: Option<&'a [u8]>,
    /// Allow a password in clear.
    pub allow_insecure_password: bool,
}

/// Builds the `userIdentityToken` and `userTokenSignature` of ActivateSession for
/// `identity`, as required by the matching user token policy of the endpoint:
///
/// * Anonymous: `AnonymousIdentityToken`.
/// * UserName: the password is encrypted with [`encrypt_user_secret`] when the token
///   security policy (or the endpoint policy) is not `None`. A password that would travel
///   in clear (token policy `None` and channel not SignAndEncrypt) is refused with
///   [`ClientError::Config`] unless `allow_insecure_password`.
///   With an ECC policy it is an `EccEncryptedSecret` for the ephemeral key of the server,
///   signed with the client application key; without that key the password is not sent.
/// * X509: `X509IdentityToken` + signature of `serverCertificate || serverNonce` with the
///   user key (token policy, else endpoint policy, else Basic256Sha256).
pub fn build_identity_token(
    identity: &IdentityToken,
    ctx: &TokenContext<'_>,
) -> ClientResult<(ExtensionObject, SignatureData)> {
    let token_type = identity.token_type();
    let token_policy = select_user_token_policy(ctx.endpoint, token_type)
        .ok_or(ClientError::Status(StatusCode::BAD_IDENTITY_TOKEN_REJECTED))?;
    let endpoint_policy = SecurityPolicy::from_uri(ctx.endpoint.security_policy_uri.as_str());
    let policy_id = token_policy.policy_id.clone();
    match identity {
        IdentityToken::Anonymous => Ok((
            ExtensionObject::from_message(&AnonymousIdentityToken { policy_id }),
            SignatureData::default(),
        )),
        IdentityToken::UserName { user, password } => {
            let policy = token_security_policy(token_policy, endpoint_policy)
                .ok_or(ClientError::Status(StatusCode::BAD_SECURITY_POLICY_REJECTED))?;
            let (password, encryption_algorithm) = if policy.is_none() {
                if ctx.channel_mode != MessageSecurityMode::SignAndEncrypt && !ctx.allow_insecure_password {
                    return Err(ClientError::Config(
                        "the password would be sent in clear (user token policy None over a \
                         non-encrypted channel); use a secure endpoint or allow_insecure_password()"
                            .into(),
                    ));
                }
                (ByteString::from(password.as_bytes().to_vec()), UaString::null())
            } else if policy.is_ecc() {
                let (Some(server_key), Some(client_key)) = (ctx.server_ephemeral_key, ctx.client_key) else {
                    return Err(ClientError::Config(format!(
                        "the server gave no ephemeral key for {}: the password cannot be protected and is not sent",
                        policy.name()
                    )));
                };
                if ctx.server_nonce.len() < MIN_SERVER_NONCE {
                    return Err(ClientError::Status(StatusCode::BAD_NONCE_INVALID));
                }
                let blob = encrypt_ecc_user_secret(
                    policy,
                    client_key,
                    None,
                    server_key,
                    password.as_bytes(),
                    ctx.server_nonce,
                )?;
                (ByteString::from(blob), UaString::null())
            } else {
                let cert = ctx
                    .server_certificate
                    .ok_or(ClientError::Status(StatusCode::BAD_CERTIFICATE_INVALID))?;
                if ctx.server_nonce.len() < MIN_SERVER_NONCE {
                    return Err(ClientError::Status(StatusCode::BAD_NONCE_INVALID));
                }
                let blob = encrypt_user_secret(policy, cert, password.as_bytes(), ctx.server_nonce)?;
                (
                    ByteString::from(blob),
                    UaString::from(policy.asymmetric_encryption_algorithm_uri()),
                )
            };
            Ok((
                ExtensionObject::from_message(&UserNameIdentityToken {
                    policy_id,
                    user_name: user.as_str().into(),
                    password,
                    encryption_algorithm,
                }),
                SignatureData::default(),
            ))
        }
        IdentityToken::X509 { cert, key } => {
            let policy = token_security_policy(token_policy, endpoint_policy)
                .filter(|p| !p.is_none())
                .or(endpoint_policy.filter(|p| !p.is_none()))
                .unwrap_or(SecurityPolicy::Basic256Sha256);
            let server_cert = ctx
                .server_certificate
                .ok_or(ClientError::Status(StatusCode::BAD_CERTIFICATE_INVALID))?;
            if ctx.server_nonce.len() < MIN_SERVER_NONCE {
                return Err(ClientError::Status(StatusCode::BAD_NONCE_INVALID));
            }
            let signature =
                policy.asymmetric_sign(key, &signed_data(server_cert.as_der(), ctx.server_nonce))?;
            Ok((
                ExtensionObject::from_message(&X509IdentityToken {
                    policy_id,
                    certificate_data: ByteString::from(cert.to_der()),
                }),
                SignatureData {
                    algorithm: signature_algorithm(policy),
                    signature: ByteString::from(signature),
                },
            ))
        }
    }
}

/// `true` when `token_type` is offered by the endpoint.
pub fn endpoint_accepts(endpoint: &EndpointDescription, token_type: UserTokenType) -> bool {
    select_user_token_policy(endpoint, token_type).is_some()
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )]
    use std::sync::{Arc, OnceLock};

    use opcua_rs_crypto::{OwnCertificateParams, create_self_signed_certificate, decrypt_user_secret};
    use opcua_rs_secure_channel::security_mode_to_wire;
    use opcua_rs_types::{DecodingOptions, UserTokenPolicy};

    use super::*;

    fn server_pair() -> &'static (Certificate, PrivateKey) {
        static PAIR: OnceLock<(Certificate, PrivateKey)> = OnceLock::new();
        PAIR.get_or_init(|| {
            create_self_signed_certificate(&OwnCertificateParams::new("urn:test:server", "test server"))
                .unwrap()
        })
    }

    fn endpoint(
        policy: SecurityPolicy,
        mode: MessageSecurityMode,
        token_policy: &str,
    ) -> EndpointDescription {
        EndpointDescription {
            endpoint_url: "opc.tcp://localhost:4840".into(),
            security_mode: security_mode_to_wire(mode),
            security_policy_uri: policy.uri().into(),
            server_certificate: ByteString::from(server_pair().0.to_der()),
            user_identity_tokens: Some(vec![
                UserTokenPolicy {
                    policy_id: "anon".into(),
                    token_type: UserTokenType::Anonymous,
                    ..Default::default()
                },
                UserTokenPolicy {
                    policy_id: "user".into(),
                    token_type: UserTokenType::UserName,
                    security_policy_uri: token_policy.into(),
                    ..Default::default()
                },
                UserTokenPolicy {
                    policy_id: "x509".into(),
                    token_type: UserTokenType::Certificate,
                    security_policy_uri: token_policy.into(),
                    ..Default::default()
                },
            ]),
            ..Default::default()
        }
    }

    fn ctx<'a>(e: &'a EndpointDescription, mode: MessageSecurityMode, nonce: &'a [u8]) -> TokenContext<'a> {
        TokenContext {
            endpoint: e,
            channel_mode: mode,
            server_certificate: Some(&server_pair().0),
            server_nonce: nonce,
            client_key: None,
            server_ephemeral_key: None,
            allow_insecure_password: false,
        }
    }

    #[test]
    fn anonymous() {
        let e = endpoint(SecurityPolicy::None, MessageSecurityMode::None, "");
        let (token, sig) = build_identity_token(
            &IdentityToken::Anonymous,
            &ctx(&e, MessageSecurityMode::None, &[]),
        )
        .unwrap();
        let t: &AnonymousIdentityToken = token.inner_as().unwrap();
        assert_eq!(t.policy_id.as_str(), "anon");
        assert!(sig.signature.is_null());
    }

    #[test]
    fn encrypted_password_round_trip() {
        let nonce = opcua_rs_crypto::random_bytes(32);
        for policy in [SecurityPolicy::Basic256Sha256, SecurityPolicy::Aes256Sha256RsaPss] {
            // over a None channel, with the token policy giving the encryption
            let e = endpoint(SecurityPolicy::None, MessageSecurityMode::None, policy.uri());
            let identity = IdentityToken::user_name("user1", "password1");
            let (token, _) =
                build_identity_token(&identity, &ctx(&e, MessageSecurityMode::None, &nonce)).unwrap();
            let t: UserNameIdentityToken = token.decode_inner(&DecodingOptions::default()).unwrap();
            assert_eq!(t.user_name.as_str(), "user1");
            assert_eq!(t.policy_id.as_str(), "user");
            assert_eq!(
                t.encryption_algorithm.as_str(),
                policy.asymmetric_encryption_algorithm_uri()
            );
            assert_ne!(t.password.as_bytes(), b"password1");
            let plain = decrypt_user_secret(policy, &server_pair().1, t.password.as_bytes(), &nonce).unwrap();
            assert_eq!(plain.as_slice(), b"password1");
            // a different nonce does not decrypt
            assert!(
                decrypt_user_secret(policy, &server_pair().1, t.password.as_bytes(), &[7u8; 32]).is_err()
            );
        }
    }

    #[test]
    fn password_uses_endpoint_policy_when_token_policy_empty() {
        let nonce = opcua_rs_crypto::random_bytes(32);
        let e = endpoint(
            SecurityPolicy::Basic256Sha256,
            MessageSecurityMode::SignAndEncrypt,
            "",
        );
        let (token, _) = build_identity_token(
            &IdentityToken::user_name("u", "p"),
            &ctx(&e, MessageSecurityMode::SignAndEncrypt, &nonce),
        )
        .unwrap();
        let t: &UserNameIdentityToken = token.inner_as().unwrap();
        let plain = decrypt_user_secret(
            SecurityPolicy::Basic256Sha256,
            &server_pair().1,
            t.password.as_bytes(),
            &nonce,
        )
        .unwrap();
        assert_eq!(plain.as_slice(), b"p");
    }

    #[test]
    fn clear_password_refused() {
        let e = endpoint(SecurityPolicy::None, MessageSecurityMode::None, "");
        let identity = IdentityToken::user_name("u", "p");
        let err = build_identity_token(&identity, &ctx(&e, MessageSecurityMode::None, &[])).unwrap_err();
        assert!(matches!(err, ClientError::Config(_)));
        // explicitly allowed
        let mut c = ctx(&e, MessageSecurityMode::None, &[]);
        c.allow_insecure_password = true;
        let (token, _) = build_identity_token(&identity, &c).unwrap();
        let t: &UserNameIdentityToken = token.inner_as().unwrap();
        assert_eq!(t.password.as_bytes(), b"p");
        assert!(t.encryption_algorithm.is_null());
        // token policy None over an encrypted channel: allowed (the channel encrypts it)
        let e = endpoint(
            SecurityPolicy::Basic256Sha256,
            MessageSecurityMode::SignAndEncrypt,
            SecurityPolicy::None.uri(),
        );
        assert!(build_identity_token(&identity, &ctx(&e, MessageSecurityMode::SignAndEncrypt, &[])).is_ok());
        // ... but not over a signed-only channel
        assert!(build_identity_token(&identity, &ctx(&e, MessageSecurityMode::Sign, &[])).is_err());
    }

    #[test]
    fn short_nonce_refused() {
        let e = endpoint(
            SecurityPolicy::None,
            MessageSecurityMode::None,
            SecurityPolicy::Basic256Sha256.uri(),
        );
        let err = build_identity_token(
            &IdentityToken::user_name("u", "p"),
            &ctx(&e, MessageSecurityMode::None, &[1; 16]),
        )
        .unwrap_err();
        assert_eq!(err.status_code(), StatusCode::BAD_NONCE_INVALID);
    }

    #[test]
    fn x509_token_signature() {
        let (user_cert, user_key) =
            create_self_signed_certificate(&OwnCertificateParams::new("urn:test:user", "user")).unwrap();
        let nonce = opcua_rs_crypto::random_bytes(32);
        let e = endpoint(
            SecurityPolicy::Aes256Sha256RsaPss,
            MessageSecurityMode::SignAndEncrypt,
            "",
        );
        let identity = IdentityToken::X509 {
            cert: Arc::new(user_cert.clone()),
            key: Arc::new(user_key),
        };
        let (token, sig) =
            build_identity_token(&identity, &ctx(&e, MessageSecurityMode::SignAndEncrypt, &nonce)).unwrap();
        let t: &X509IdentityToken = token.inner_as().unwrap();
        assert_eq!(t.certificate_data.as_bytes(), user_cert.as_der());
        assert_eq!(
            sig.algorithm.as_str(),
            SecurityPolicy::Aes256Sha256RsaPss.asymmetric_signature_algorithm_uri()
        );
        let data = signed_data(server_pair().0.as_der(), &nonce);
        SecurityPolicy::Aes256Sha256RsaPss
            .asymmetric_verify(&user_cert, &data, sig.signature.as_bytes())
            .unwrap();
    }

    #[test]
    fn session_signatures() {
        let (server_cert, server_key) = server_pair();
        let client_cert = b"client certificate";
        let nonce = [5u8; 32];
        let policy = SecurityPolicy::Basic256Sha256;
        let sig = client_signature(policy, Some(server_key), client_cert, &nonce).unwrap();
        verify_server_signature(policy, server_cert, client_cert, &nonce, &sig).unwrap();
        assert!(verify_server_signature(policy, server_cert, client_cert, &[6u8; 32], &sig).is_err());
        let mut wrong_alg = sig.clone();
        wrong_alg.algorithm = SecurityPolicy::Aes256Sha256RsaPss
            .asymmetric_signature_algorithm_uri()
            .into();
        assert!(verify_server_signature(policy, server_cert, client_cert, &nonce, &wrong_alg).is_err());
        assert!(
            client_signature(SecurityPolicy::None, None, client_cert, &nonce)
                .unwrap()
                .signature
                .is_null()
        );
    }
}
