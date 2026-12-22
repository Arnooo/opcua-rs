//! Minimal OPC UA server built directly on the secure channel layer: answers GetEndpoints,
//! FindServers and Read (echo), everything else with `BadServiceUnsupported`. No sessions.
//!
//! ```text
//! cargo run -p opcua-rs-secure-channel --example echo_server -- [port] [pki-dir] [--accept-any]
//! ```
//!
//! `--accept-any` trusts every client certificate (development / interoperability tests
//! only). Security policies: None, and the three RSA policies in Sign and SignAndEncrypt.

use std::error::Error;
use std::sync::Arc;

use opcua_rs_crypto::{Certificate, CertificateManager, OwnCertificateParams, PkiOptions};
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

fn endpoints(url: &str, cert: &Certificate) -> Vec<EndpointDescription> {
    allowed()
        .into_iter()
        .map(|(policy, mode)| EndpointDescription {
            endpoint_url: url.into(),
            server: application(url),
            server_certificate: ByteString::from(cert.to_der()),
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

fn respond(request: &ServiceRequest, url: &str, cert: &Certificate) -> ServiceResponse {
    let header = request.request_header();
    match request {
        ServiceRequest::GetEndpoints(_) => GetEndpointsResponse {
            response_header: ResponseHeader::new(header, StatusCode::GOOD),
            endpoints: Some(endpoints(url, cert)),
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
    let (cert, key) = pki.ensure_own_certificate(&params)?;
    let cert = Arc::new(cert);
    let url = format!("opc.tcp://localhost:{port}");

    let config = Arc::new(ServerChannelConfig {
        certificate: Some(cert.clone()),
        private_key: Some(Arc::new(key)),
        certificate_manager: Some(pki),
        allowed: allowed(),
        ..Default::default()
    });
    let listener = tokio::net::TcpListener::bind(("0.0.0.0", port)).await?;
    println!("listening on {url}");
    loop {
        let (stream, peer) = listener.accept().await?;
        let (config, cert, url) = (config.clone(), cert.clone(), url.clone());
        tokio::spawn(async move {
            let channel = match accept(stream, config).await {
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
                        let response = respond(&req.request, &url, &cert);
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
