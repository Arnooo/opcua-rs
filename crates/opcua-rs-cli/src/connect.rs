//! Connection: PKI folder, security, identity, and the arguments naming nodes.

use std::io::{IsTerminal, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use opcua_rs_client::{
    Certificate, CertificateManager, Client, ClientBuilder, ClientError, IdentityToken, MessageSecurityMode,
    NodeId, PrivateKey, ReconnectPolicy, SecurityPolicy, Session, StatusCode, Zeroizing,
};
use opcua_rs_crypto::PkiOptions;

use crate::args::{Global, Mode};
use crate::error::CliError;
use crate::output::sanitize;
use crate::value;

const APPLICATION_NAME: &str = "opcua-rs command line";

/// The PKI folder: `--pki`, else in the configuration folder of the user.
pub(crate) fn pki_dir(global: &Global) -> Result<PathBuf, CliError> {
    if let Some(dir) = &global.pki {
        return Ok(dir.clone());
    }
    let var = |name| {
        std::env::var_os(name)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    };
    var("XDG_CONFIG_HOME")
        .or_else(|| var("HOME").map(|h| h.join(".config")))
        .or_else(|| var("APPDATA"))
        .map(|d| d.join("opcua-rs").join("pki"))
        .ok_or_else(|| CliError::usage("no home folder: give the PKI folder with --pki"))
}

pub(crate) fn open_pki(global: &Global) -> Result<CertificateManager, CliError> {
    let dir = pki_dir(global)?;
    CertificateManager::new(&dir, PkiOptions::default())
        .map_err(|e| CliError::usage(format!("PKI folder {}: {e}", dir.display())))
}

/// The application URI of the own certificate when there is one, else one for this machine.
pub(crate) fn application_uri(pki: &CertificateManager) -> String {
    std::fs::read(pki.own_certificate_path())
        .ok()
        .and_then(|der| Certificate::from_der(&der).ok())
        .and_then(|c| c.application_uri().map(str::to_owned))
        .unwrap_or_else(|| format!("urn:{}:opcua-rs-cli", host_name()))
}

pub(crate) fn host_name() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .ok()
        .or_else(|| std::env::var("HOSTNAME").ok())
        .or_else(|| std::env::var("COMPUTERNAME").ok())
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "localhost".into())
}

fn builder(global: &Global) -> ClientBuilder {
    let timeout = Duration::from_secs(global.timeout);
    Client::builder()
        .application_name(APPLICATION_NAME)
        .session_name("opcua-rs command line")
        .request_timeout(timeout)
        .connect_timeout(timeout)
        .verify_server_host_name(!global.any_host_name)
        .reconnect(ReconnectPolicy::disabled())
}

/// A client for the discovery services, which need no certificate.
pub(crate) fn discovery_client(global: &Global) -> Result<Client, CliError> {
    Ok(builder(global).build()?)
}

fn policy(name: &str) -> Result<Option<SecurityPolicy>, CliError> {
    if name.eq_ignore_ascii_case("auto") {
        return Ok(None);
    }
    SecurityPolicy::ALL
        .into_iter()
        .find(|p| p.name().eq_ignore_ascii_case(name) || p.uri() == name)
        .map(Some)
        .ok_or_else(|| {
            let names: Vec<&str> = SecurityPolicy::ALL.iter().map(SecurityPolicy::name).collect();
            CliError::usage(format!(
                "unknown security policy {name:?} (auto, {})",
                names.join(", ")
            ))
        })
}

fn environment(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

fn read_line(prompt: &str) -> Result<String, CliError> {
    let failed = |e: std::io::Error| CliError::usage(format!("cannot ask for the user name: {e}"));
    let mut err = std::io::stderr();
    write!(err, "{prompt}")
        .and_then(|()| err.flush())
        .map_err(failed)?;
    let mut line = String::new();
    std::io::stdin().read_line(&mut line).map_err(failed)?;
    Ok(line.trim().to_owned())
}

/// The identity: from the environment, completed by prompts. Never from the arguments.
fn identity(global: &Global) -> Result<IdentityToken, CliError> {
    if let Some(cert) = environment("OPCUA_RS_USER_CERT") {
        let key = environment("OPCUA_RS_USER_KEY")
            .ok_or_else(|| CliError::usage("OPCUA_RS_USER_CERT needs OPCUA_RS_USER_KEY"))?;
        let read = |path: &str| {
            std::fs::read(path)
                .map(Zeroizing::new)
                .map_err(|e| CliError::usage(format!("{path}: {e}")))
        };
        let key = PrivateKey::from_pem(&read(&key)?)
            .map_err(|e| CliError::usage(format!("user private key: {e}")))?;
        return Ok(IdentityToken::X509 {
            cert: Arc::new(certificate_from(&read(&cert)?)?),
            key: Arc::new(key),
        });
    }
    let user = match environment("OPCUA_RS_USER") {
        Some(u) => u,
        None if global.login => read_line("User name: ")?,
        None => return Ok(IdentityToken::Anonymous),
    };
    let password = match environment("OPCUA_RS_PASSWORD") {
        Some(p) => Zeroizing::new(p),
        None if global.login || std::io::stdin().is_terminal() => {
            let prompt = format!("Password of {}: ", sanitize(&user));
            Zeroizing::new(
                rpassword::prompt_password(prompt)
                    .map_err(|e| CliError::usage(format!("cannot ask for the password: {e}")))?,
            )
        }
        None => {
            return Err(CliError::usage(
                "OPCUA_RS_USER needs OPCUA_RS_PASSWORD (or --login to be asked for it)",
            ));
        }
    };
    Ok(IdentityToken::UserName { user, password })
}

/// A certificate, DER or PEM.
pub(crate) fn certificate_from(bytes: &[u8]) -> Result<Certificate, CliError> {
    Certificate::from_der(bytes)
        .or_else(|_| Certificate::from_pem(bytes))
        .map_err(|e| CliError::usage(format!("invalid certificate: {e}")))
}

/// Connects and creates a session.
pub(crate) async fn connect(global: &Global, url: &str) -> Result<Session, CliError> {
    let policy = policy(&global.policy)?;
    let identity = identity(global)?;
    let pki = open_pki(global)?;
    let builder = builder(global)
        .application_uri(application_uri(&pki))
        .pki_dir(pki.root())
        .identity(identity);
    let builder = match policy {
        None => builder.security_auto(),
        Some(SecurityPolicy::None) => builder.security(SecurityPolicy::None, MessageSecurityMode::None),
        Some(p) => builder.security(
            p,
            match global.mode {
                Mode::Sign => MessageSecurityMode::Sign,
                Mode::SignAndEncrypt => MessageSecurityMode::SignAndEncrypt,
            },
        ),
    };
    let client = builder.build()?;
    match client.connect(url).await {
        Ok(s) => Ok(s),
        Err(e) => Err(explain(e, &client, global, url).await),
    }
}

/// Adds what the user can do to a connection error.
async fn explain(e: ClientError, client: &Client, global: &Global, url: &str) -> CliError {
    let code = e.status_code().code();
    // refused by the server, not here
    if matches!(e, ClientError::Channel(_))
        && (code == StatusCode::BAD_CERTIFICATE_UNTRUSTED || code == StatusCode::BAD_SECURITY_CHECKS_FAILED)
    {
        let own = client
            .certificate_manager()
            .map(|m| m.own_certificate_path().display().to_string());
        return CliError::Untrusted(format!(
            "error: {e}\nThe server refuses the connection, probably because it does not trust the certificate \
             of this client: {}.\nIts administrator can trust it, usually in the rejected certificates of the server.",
            own.unwrap_or_default()
        ));
    }
    if code == StatusCode::BAD_CERTIFICATE_UNTRUSTED {
        return CliError::Untrusted(untrusted(client, global, url).await);
    }
    if code == StatusCode::BAD_CERTIFICATE_HOST_NAME_INVALID {
        return CliError::Untrusted(format!(
            "error: {e}: the certificate of the server is not made for the host name of the URL.\n\
             Use the name it was made for, or --any-host-name if you know that the server is the right one."
        ));
    }
    if matches!(e, ClientError::Config(_)) {
        return CliError::Usage(format!(
            "{e}\n\"opcua-rs endpoints <URL>\" lists what the server offers (this answer is not protected: \
             someone on the network can hide endpoints); --policy None accepts a connection that \
             anyone on the network can read and change."
        ));
    }
    e.into()
}

async fn untrusted(client: &Client, global: &Global, url: &str) -> String {
    let mut text =
        String::from("error: the certificate of the server is not trusted; no session was opened.\n");
    let rejected = client
        .certificate_manager()
        .and_then(|m| m.rejected_certificates().ok())
        .unwrap_or_default();
    let offered = client.get_endpoints(url).await.unwrap_or_default();
    let mut names: Vec<String> = Vec::new();
    for c in &rejected {
        if offered
            .iter()
            .any(|e| e.server_certificate.as_bytes() == c.as_der())
        {
            text.push_str(&format!(
                "  subject:    {}\n  thumbprint: {}\n",
                sanitize(c.subject()),
                c.thumbprint_hex()
            ));
            names.push(c.thumbprint_hex());
        }
    }
    let thumbprint = match names.as_slice() {
        [one] => one.as_str(),
        _ => "<thumbprint>",
    };
    let pki = match &global.pki {
        Some(dir) => format!(" --pki {}", dir.display()),
        None => String::new(),
    };
    text.push_str(&format!(
        "Compare the thumbprint with the one given by the administrator of the server. If it is the same:\n  \
         opcua-rs pki trust {thumbprint}{pki}"
    ));
    text
}

/// A node named on the command line: NodeId, standard name, browse path or alias.
pub(crate) async fn resolve(session: &Session, text: &str) -> Result<NodeId, CliError> {
    if let Some(alias) = text.strip_prefix("alias:") {
        let nodes = session.resolve_alias(alias).await?;
        return match nodes.as_slice() {
            [one] => Ok(one.clone()),
            _ => Err(CliError::usage(format!(
                "{} nodes have the alias {alias:?}",
                nodes.len()
            ))),
        };
    }
    if text.starts_with('/') {
        return session.translate_browse_path(text).await.map_err(|e| {
            if e.status_code().code() == StatusCode::BAD_NO_MATCH {
                CliError::usage(format!(
                    "no node at {text:?} (names need their namespace: \"/Objects/2:Pump\")"
                ))
            } else {
                e.into()
            }
        });
    }
    NodeId::resolve(text).map_err(|e| CliError::usage(format!("node {text:?}: {e}")))
}

/// Resolves several nodes.
pub(crate) async fn resolve_all(session: &Session, texts: &[String]) -> Result<Vec<NodeId>, CliError> {
    let mut out = Vec::with_capacity(texts.len());
    for t in texts {
        out.push(resolve(session, t).await?);
    }
    Ok(out)
}

/// Text of a value; the custom structures are decoded with the types of the server.
pub(crate) async fn format_value(session: &Session, dv: &opcua_rs_types::DataValue) -> String {
    use opcua_rs_types::{ExtensionObjectBody, Variant};
    if let Some(v @ Variant::ExtensionObject(eo)) = &dv.value
        && matches!(eo.body, ExtensionObjectBody::Binary(_))
        && let Ok(d) = session.decode_variant(v).await
    {
        return format!("{d:?}");
    }
    value::format_data_value(dv)
}
