//! Client built on the secure channel layer: fetches the endpoints over an unsecured
//! channel, then opens a channel with the requested policy / mode (pinning the server
//! certificate announced in the endpoint) and calls GetEndpoints and FindServers.
//!
//! ```text
//! cargo run -p opcua-rs-secure-channel --example interop_client -- <url> <policy> <mode>
//! # e.g. opc.tcp://localhost:26543 Basic256Sha256 SignAndEncrypt
//! #      opc.tcp://localhost:26543 ECC_nistP256 Sign
//! # with a 4th argument N: token lifetime of 4 s, GetEndpoints every 200 ms for N seconds
//! ```

use std::error::Error;
use std::sync::Arc;
use std::time::Duration;

use opcua_rs_crypto::{Certificate, KeyType, OwnCertificateParams, create_self_signed_certificate_for};
use opcua_rs_secure_channel::*;
use opcua_rs_secure_channel::{MessageSecurityMode, SecurityPolicy};
use opcua_rs_types::{FindServersRequest, GetEndpointsRequest, NodeId, RequestHeader};

async fn get_endpoints(
    channel: &ClientChannel,
    url: &str,
    handle: u32,
) -> Result<ServiceResponse, ChannelError> {
    channel
        .send_checked(
            GetEndpointsRequest {
                request_header: RequestHeader::new(NodeId::NULL, handle, 10_000),
                endpoint_url: url.into(),
                ..Default::default()
            }
            .into(),
        )
        .await
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let url = args
        .first()
        .cloned()
        .unwrap_or_else(|| "opc.tcp://localhost:26543".into());
    let policy = SecurityPolicy::from_uri(&format!(
        "http://opcfoundation.org/UA/SecurityPolicy#{}",
        args.get(1).map_or("None", String::as_str)
    ))
    .ok_or("unknown policy")?;
    let mode = match args.get(2).map_or("None", String::as_str) {
        "None" => MessageSecurityMode::None,
        "Sign" => MessageSecurityMode::Sign,
        "SignAndEncrypt" => MessageSecurityMode::SignAndEncrypt,
        _ => return Err("unknown mode".into()),
    };

    // 1. discovery over an unsecured channel
    let discovery =
        ClientChannel::connect(ClientChannelConfig::new(url.clone(), ChannelSecurity::none())).await?;
    let ServiceResponse::GetEndpoints(eps) = get_endpoints(&discovery, &url, 1).await? else {
        return Err("unexpected response".into());
    };
    discovery.close().await;
    let endpoints = eps.endpoints.unwrap_or_default();
    println!("discovery: {} endpoints", endpoints.len());
    for e in &endpoints {
        println!(
            "  {} {:?} {}",
            e.endpoint_url, e.security_mode, e.security_policy_uri
        );
    }
    let endpoint = endpoints
        .iter()
        .find(|e| {
            e.security_policy_uri == policy.uri() && security_mode_from_wire(e.security_mode) == Some(mode)
        })
        .ok_or("no matching endpoint")?;

    // 2. the requested channel
    let security = if policy.is_none() {
        ChannelSecurity::none()
    } else {
        let mut p = OwnCertificateParams::new("urn:opcua-rs:interop-client", "opcua-rs interop client");
        p.dns_names = vec!["localhost".into()];
        // an RSA certificate for the RSA policies, one on the policy curve for ECC
        let (cert, key) = create_self_signed_certificate_for(&p, policy.key_type().unwrap_or(KeyType::Rsa))?;
        ChannelSecurity::new(policy, mode, Arc::new(cert), Arc::new(key))
    };
    let mut config = ClientChannelConfig::new(url.clone(), security);
    if !policy.is_none() {
        config.server_certificate = Some(Certificate::from_der(endpoint.server_certificate.as_bytes())?);
    }
    let renew_test: Option<u64> = args.get(3).map(|s| s.parse()).transpose()?;
    config.requested_lifetime = Duration::from_secs(if renew_test.is_some() { 4 } else { 600 });
    let channel = ClientChannel::connect(config).await?;
    let info = channel.info();
    println!(
        "channel {} opened: {} {:?}",
        info.channel_id, info.policy, info.mode
    );
    let ServiceResponse::GetEndpoints(eps) = get_endpoints(&channel, &url, 2).await? else {
        return Err("unexpected response".into());
    };
    println!("GetEndpoints: {} endpoints", eps.endpoints.map_or(0, |v| v.len()));
    let resp = channel
        .send_checked(
            FindServersRequest {
                request_header: RequestHeader::new(NodeId::NULL, 3, 10_000),
                endpoint_url: url.as_str().into(),
                ..Default::default()
            }
            .into(),
        )
        .await?;
    let ServiceResponse::FindServers(servers) = resp else {
        return Err("unexpected response".into());
    };
    for s in servers.servers.unwrap_or_default() {
        println!("FindServers: {} ({})", s.application_uri, s.application_name.text);
    }
    if let Some(secs) = renew_test {
        let start = std::time::Instant::now();
        let mut n = 0u32;
        while start.elapsed() < Duration::from_secs(secs) {
            get_endpoints(&channel, &url, 10 + n).await?;
            n += 1;
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        println!("{n} GetEndpoints over {secs} s with 4 s tokens");
    }
    channel.close().await;
    println!("OK");
    Ok(())
}
