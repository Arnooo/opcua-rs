//! `opcua-rs pki`: certificates of the client.

use opcua_rs_client::{Certificate, CertificateManager};
use opcua_rs_crypto::{EccCurve, KeyType, OwnCertificateParams};
use opcua_rs_types::DateTime;

use crate::args::{Global, PkiArgs, PkiCommand};
use crate::connect::{application_uri, certificate_from, host_name, open_pki};
use crate::error::CliError;
use crate::output::{Json, Output};

fn crypto(e: opcua_rs_crypto::CryptoError) -> CliError {
    CliError::usage(e.to_string())
}

pub(crate) fn run(global: &Global, args: &PkiArgs, out: &mut Output) -> Result<(), CliError> {
    let pki = open_pki(global)?;
    match &args.command {
        PkiCommand::Create { application_uri, ecc } => {
            create(&pki, application_uri.as_deref(), ecc.as_deref(), out)
        }
        PkiCommand::List => list(&pki, out),
        PkiCommand::Trust { certificate } => {
            let c = find(&pki, certificate, true)?;
            pki.trust(&c).map_err(crypto)?;
            show(out, "trusted", &c)
        }
        PkiCommand::Reject { certificate } => {
            let c = find(&pki, certificate, false)?;
            pki.reject(&c).map_err(crypto)?;
            show(out, "rejected", &c)
        }
    }
}

fn create(
    pki: &CertificateManager,
    uri: Option<&str>,
    ecc: Option<&str>,
    out: &mut Output,
) -> Result<(), CliError> {
    let existing = application_uri(pki);
    let host = host_name();
    let mut params = OwnCertificateParams::new(uri.unwrap_or(&existing), "opcua-rs command line");
    params.dns_names = if host == "localhost" {
        vec![host]
    } else {
        vec![host, "localhost".into()]
    };
    let mut kinds = vec![KeyType::Rsa];
    if let Some(name) = ecc {
        let curve = [EccCurve::NistP256, EccCurve::NistP384]
            .into_iter()
            .find(|c| c.name().eq_ignore_ascii_case(name))
            .ok_or_else(|| CliError::usage(format!("unknown curve {name:?} (nistP256, nistP384)")))?;
        kinds.push(KeyType::Ecc(curve));
    }
    for kind in kinds {
        let (c, _) = pki.ensure_own_certificate_for(&params, kind).map_err(crypto)?;
        if let Some(uri) = uri.filter(|u| c.application_uri() != Some(u)) {
            return Err(CliError::usage(format!(
                "{} already holds a certificate for {:?}, not for {uri:?}: move it away first",
                pki.own_certificate_path_for(kind).display(),
                c.application_uri().unwrap_or_default()
            )));
        }
        show(out, "own", &c)?;
        if !out.is_json() {
            out.line(format!(
                "  file:        {}",
                pki.own_certificate_path_for(kind).display()
            ))?;
        }
    }
    Ok(())
}

fn list(pki: &CertificateManager, out: &mut Output) -> Result<(), CliError> {
    for kind in [
        KeyType::Rsa,
        KeyType::Ecc(EccCurve::NistP256),
        KeyType::Ecc(EccCurve::NistP384),
    ] {
        if let Ok(der) = std::fs::read(pki.own_certificate_path_for(kind)) {
            show(out, "own", &certificate_from(&der)?)?;
        }
    }
    for c in pki.trusted_certificates() {
        show(out, "trusted", &c)?;
    }
    for c in pki.rejected_certificates().map_err(crypto)? {
        show(out, "rejected", &c)?;
    }
    Ok(())
}

fn show(out: &mut Output, status: &str, c: &Certificate) -> Result<(), CliError> {
    let from = DateTime::from(c.not_before());
    let to = DateTime::from(c.not_after());
    if out.is_json() {
        return out.json(&Json::Object(vec![
            ("status", Json::text(status)),
            ("thumbprint", Json::Str(c.thumbprint_hex())),
            ("subject", Json::text(c.subject())),
            (
                "applicationUri",
                c.application_uri().map_or(Json::Null, Json::text),
            ),
            ("notBefore", Json::text(from)),
            ("notAfter", Json::text(to)),
        ]));
    }
    out.line(format!("{status:<9}{}", c.thumbprint_hex()))?;
    out.line(format!("  subject:     {}", c.subject()))?;
    if let Some(uri) = c.application_uri() {
        out.line(format!("  application: {uri}"))?;
    }
    out.line(format!("  valid:       {from} to {to}"))
}

/// The certificate with this thumbprint (or its beginning), else the one in this file.
fn find(pki: &CertificateManager, text: &str, in_rejected: bool) -> Result<Certificate, CliError> {
    let hex = text.replace([':', ' '], "").to_ascii_lowercase();
    if hex.len() >= 8 && hex.len() <= 40 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        let all = if in_rejected {
            pki.rejected_certificates().map_err(crypto)?
        } else {
            pki.trusted_certificates()
        };
        let mut found = all
            .into_iter()
            .filter(|c| c.thumbprint_hex().to_ascii_lowercase().starts_with(&hex));
        match (found.next(), found.next()) {
            (Some(c), None) => return Ok(c),
            (Some(_), Some(_)) => {
                return Err(CliError::usage(format!("several certificates start with {hex}")));
            }
            (None, _) => {}
        }
    }
    if std::path::Path::new(text).is_file() {
        let bytes = std::fs::read(text).map_err(|e| CliError::usage(format!("{text}: {e}")))?;
        return certificate_from(&bytes);
    }
    let folder = if in_rejected { "rejected" } else { "trusted" };
    Err(CliError::usage(format!(
        "no {folder} certificate {text:?} (\"opcua-rs pki list\" shows them; at least 8 characters)"
    )))
}
