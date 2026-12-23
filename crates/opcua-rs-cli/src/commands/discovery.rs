//! `discover`, `endpoints`.

use opcua_rs_client::Certificate;
use opcua_rs_client::endpoint::endpoint_security;

use crate::args::{Global, UrlArgs};
use crate::connect::discovery_client;
use crate::error::CliError;
use crate::output::{Json, Output};

pub(crate) async fn discover(global: &Global, args: &UrlArgs, out: &mut Output) -> Result<(), CliError> {
    let servers = discovery_client(global)?.find_servers(&args.url, &[]).await?;
    for s in servers {
        let urls = s.discovery_urls.unwrap_or_default();
        if out.is_json() {
            out.json(&Json::Object(vec![
                ("applicationName", Json::text(&s.application_name)),
                ("applicationUri", Json::text(&s.application_uri)),
                ("productUri", Json::text(&s.product_uri)),
                ("applicationType", Json::Str(format!("{:?}", s.application_type))),
                (
                    "discoveryUrls",
                    Json::Array(urls.iter().map(Json::text).collect()),
                ),
            ]))?;
            continue;
        }
        out.line(format!("{} ({:?})", s.application_name, s.application_type))?;
        out.line(format!("  application: {}", s.application_uri))?;
        for u in urls {
            out.line(format!("  url:         {u}"))?;
        }
    }
    Ok(())
}

pub(crate) async fn endpoints(global: &Global, args: &UrlArgs, out: &mut Output) -> Result<(), CliError> {
    let endpoints = discovery_client(global)?.get_endpoints(&args.url).await?;
    let mut rows = Vec::new();
    for e in &endpoints {
        let (policy, mode) = match endpoint_security(e) {
            Some((p, m)) => (p.name().to_owned(), format!("{m:?}")),
            // unknown or deprecated policy: the end of its URI
            None => (
                e.security_policy_uri
                    .as_str()
                    .rsplit('#')
                    .next()
                    .unwrap_or_default()
                    .to_owned(),
                format!("{:?}", e.security_mode),
            ),
        };
        let users: Vec<String> = e
            .user_identity_tokens
            .iter()
            .flatten()
            .map(|t| format!("{:?}", t.token_type))
            .collect();
        let thumbprint = Certificate::from_der(e.server_certificate.as_bytes())
            .ok()
            .map(|c| c.thumbprint_hex());
        if out.is_json() {
            out.json(&Json::Object(vec![
                ("url", Json::text(&e.endpoint_url)),
                ("policy", Json::Str(policy)),
                ("mode", Json::Str(mode)),
                ("level", Json::Int(i64::from(e.security_level))),
                (
                    "userTokens",
                    Json::Array(users.into_iter().map(Json::Str).collect()),
                ),
                ("certificate", thumbprint.map_or(Json::Null, Json::Str)),
                ("applicationUri", Json::text(&e.server.application_uri)),
            ]))?;
        } else {
            rows.push(vec![
                policy,
                mode,
                e.security_level.to_string(),
                users.join(","),
                e.endpoint_url.to_string(),
                thumbprint.unwrap_or_default(),
            ]);
        }
    }
    if !out.is_json() {
        out.table(&["POLICY", "MODE", "LEVEL", "USERS", "URL", "CERTIFICATE"], &rows)?;
    }
    Ok(())
}
