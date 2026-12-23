//! Minimal OPC UA server built directly on the secure channel layer: answers GetEndpoints,
//! FindServers and Read (echo), everything else with `BadServiceUnsupported`. No sessions.
//!
//! ```text
//! cargo run -p opcua-rs-secure-channel --example echo_server -- [port] [pki-dir] [--accept-any]
//! ```
//!
//! `--accept-any` trusts every client certificate (development / interoperability tests
//! only). Security policies: None, the three RSA policies and ECC_nistP256 / ECC_nistP384 in
//! Sign and SignAndEncrypt. The PKI holds one own certificate per key type (RSA in
//! `own/certs`, ECC in `own/ecc-nistP256` and `own/ecc-nistP384`); each endpoint announces
//! the certificate of its policy.

use std::error::Error;
use std::sync::Arc;

use opcua_rs_crypto::{CertificateManager, OwnCertificateParams, PkiOptions};
use opcua_rs_secure_channel::*;
use opcua_rs_secure_channel::{MessageSecurityMode, SecurityPolicy};
use opcua_rs_types::{
    ApplicationDescription, ApplicationType, ByteString, DataValue, EndpointDescription, FindServersResponse,
    GetEndpointsResponse, LocalizedText, ReadResponse, ResponseHeader, UaString, UserTokenPolicy,
    UserTokenType, Variant,
};

const APPLICATION_URI: &str = "urn:opcua-rs:echo-server";

fn allowed() -> Vec<(SecurityPolicy, MessageSecurityMode)> {
    let mut v = vec![(SecurityPolicy::None, MessageSecurityMode::None)];
    for p in [
        SecurityPolicy::Basic256Sha256,
        SecurityPolicy::Aes128Sha256RsaOaep,
        SecurityPolicy::Aes256Sha256RsaPss,
        SecurityPolicy::EccNistP256,
        SecurityPolicy::EccNistP384,
    ] {
        v.push((p, MessageSecurityMode::Sign));
        v.push((p, MessageSecurityMode::SignAndEncrypt));
    }
    v
}

fn application(url: &str) -> ApplicationDescription {
    ApplicationDescription {
        application_uri: APPLICATION_URI.into(),
        product_uri: "urn:opcua-rs".into(),
        application_name: LocalizedText::new("en", "opcua-rs echo server"),
        application_type: ApplicationType::Server,
        discovery_urls: Some(vec![UaString::from(url)]),
        ..Default::default()
    }
}

fn endpoints(url: &str, config: &ServerChannelConfig) -> Vec<EndpointDescription> {
    allowed()
        .into_iter()
        .map(|(policy, mode)| EndpointDescription {
            endpoint_url: url.into(),
            server: application(url),
            server_certificate: config
                .identity_for(policy)
                .or(config.identity_for(SecurityPolicy::Basic256Sha256))
                .map_or_else(ByteString::null, |(c, _)| ByteString::from(c.to_der())),
            security_mode: security_mode_to_wire(mode),
            security_policy_uri: policy.uri().into(),
            user_identity_tokens: Some(vec![UserTokenPolicy {
                policy_id: "anonymous".into(),
                token_type: UserTokenType::Anonymous,
                ..Default::default()
            }]),
            transport_profile_uri: "http://opcfoundation.org/UA-Profile/Transport/uatcp-uasc-uabinary".into(),
            security_level: match mode {
                MessageSecurityMode::None => 0,
                MessageSecurityMode::Sign => 1,
                MessageSecurityMode::SignAndEncrypt => 2,
            },
        })
        .collect()
}

fn respond(request: &ServiceRequest, url: &str, config: &ServerChannelConfig) -> ServiceResponse {
    let header = request.request_header();
    match request {
        ServiceRequest::GetEndpoints(_) => GetEndpointsResponse {
            response_header: ResponseHeader::new(header, StatusCode::GOOD),
            endpoints: Some(endpoints(url, config)),
        }
        .into(),
        ServiceRequest::FindServers(_) => FindServersResponse {
            response_header: ResponseHeader::new(header, StatusCode::GOOD),
            servers: Some(vec![application(url)]),
        }
        .into(),
        ServiceRequest::Read(r) => ReadResponse {
            response_header: ResponseHeader::new(header, StatusCode::GOOD),
            results: Some(
                r.nodes_to_read
                    .iter()
                    .flatten()
                    .map(|n| DataValue::new(Variant::from(n.node_id.to_string())))
                    .collect(),
            ),
            diagnostic_infos: None,
        }
        .into(),
        _ => ServiceResponse::fault(header, StatusCode::BAD_SERVICE_UNSUPPORTED),
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let positional: Vec<&String> = args.iter().filter(|a| !a.starts_with("--")).collect();
    let port: u16 = positional.first().map(|p| p.parse()).transpose()?.unwrap_or(4841);
    let pki_dir = positional
        .get(1)
        .map_or("./pki-echo-server".to_owned(), |s| (*s).clone());
    let accept_any = args.iter().any(|a| a == "--accept-any");

    let pki = Arc::new(CertificateManager::new(
        &pki_dir,
        PkiOptions {
            auto_accept_unknown: accept_any,
            ..Default::default()
        },
    )?);
    let mut params = OwnCertificateParams::new(APPLICATION_URI, "opcua-rs echo server");
    params.dns_names = vec!["localhost".into()];
    params.ip_addresses = vec!["127.0.0.1".parse()?];
    let policies: Vec<SecurityPolicy> = allowed().into_iter().map(|(p, _)| p).collect();
    let mut identities = pki
        .ensure_own_certificates(&params, &policies)?
        .into_iter()
        .map(|(c, k)| (Arc::new(c), Arc::new(k)));
    let (cert, key) = identities.next().ok_or("no own certificate")?;
    let url = format!("opc.tcp://localhost:{port}");

    let config = Arc::new(ServerChannelConfig {
        certificate: Some(cert),
        private_key: Some(key),
        additional_certificates: identities.collect(),
        certificate_manager: Some(pki),
        allowed: allowed(),
        // no sessions here: channels must not be closed for lack of a bound session
        session_bind_timeout: None,
        ..Default::default()
    });
    let listener = tokio::net::TcpListener::bind(("0.0.0.0", port)).await?;
    println!("listening on {url}");
    loop {
        let (stream, peer) = listener.accept().await?;
        let (config, url) = (config.clone(), url.clone());
        tokio::spawn(async move {
            let channel = match accept(stream, config.clone()).await {
                Ok(c) => c,
                Err(e) => {
                    println!("{peer}: rejected: {e}");
                    return;
                }
            };
            let info = channel.info();
            println!(
                "{peer}: channel {} opened ({} {:?})",
                info.channel_id, info.policy, info.mode
            );
            let (mut requests, responses) = channel.split();
            while let Some(item) = requests.recv().await {
                match item {
                    Ok(req) => {
                        println!("{peer}: {}", req.request.type_name());
                        let response = respond(&req.request, &url, &config);
                        if responses.send(req.request_id, response).await.is_err() {
                            break;
                        }
                    }
                    Err(e) => {
                        println!("{peer}: channel error: {e}");
                        break;
                    }
                }
            }
            println!("{peer}: channel closed");
        });
    }
}
