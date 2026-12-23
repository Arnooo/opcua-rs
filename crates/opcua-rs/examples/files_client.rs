//! Reads and writes a file of a server, then replaces the trust list and the certificate of the
//! server (push management).
//!
//! ```text
//! FILES_PASSWORD=... cargo run -p opcua-rs --example files_client -- <url> <folder>
//! ```
//!
//! `<folder>` holds the PKI of the client (created) and a test CA, `ca.pem` and `ca.key`; the
//! `openssl` command signs the certificate request of the server with it. Used by
//! `tests/interop/scenarios/files` against a node-opcua server: one line per check, exit code 1 on
//! failure.

use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use opcua_rs::client::{ClientFile, FileMode, PushCertificateManagement, TrustListFile};
use opcua_rs::crypto::{Certificate, KeyType, OwnCertificateParams, create_self_signed_certificate_for};
use opcua_rs::prelude::*;
use opcua_rs::types::{ObjectTypeId, StatusCode};

type Checked<T> = Result<T, Box<dyn Error>>;

struct Checks {
    ok: bool,
}

impl Checks {
    fn check(&mut self, name: &str, ok: bool, details: impl std::fmt::Display) {
        println!("{} {name} -- {details}", if ok { "PASS" } else { "FAIL" });
        self.ok &= ok;
    }
}

/// Signs a PKCS #10 request with the test CA.
fn sign(folder: &Path, request: &[u8]) -> Checked<Certificate> {
    let (csr, crt) = (folder.join("server.csr"), folder.join("server.crt"));
    fs::write(&csr, request)?;
    let status = Command::new("openssl")
        .args(["x509", "-req", "-inform", "DER", "-outform", "DER", "-days", "30"])
        .args(["-copy_extensions", "copyall", "-CAcreateserial"])
        .arg("-in")
        .arg(&csr)
        .arg("-CA")
        .arg(folder.join("ca.pem"))
        .arg("-CAkey")
        .arg(folder.join("ca.key"))
        .arg("-out")
        .arg(&crt)
        .status()?;
    if !status.success() {
        return Err("openssl failed".into());
    }
    Ok(Certificate::from_der(&fs::read(crt)?)?)
}

async fn connect(url: &str, folder: &Path, user: &str, mode: MessageSecurityMode) -> Checked<Session> {
    let client = Client::builder()
        .application_name("opcua-rs files client")
        .application_uri("urn:localhost:opcua-rs:files-client")
        .pki_dir(folder.join("client-pki"))
        .trust_server_certificate_on_first_use(true)
        .verify_server_host_name(false)
        .security(SecurityPolicy::Basic256Sha256, mode)
        .identity(IdentityToken::user_name(user, std::env::var("FILES_PASSWORD")?))
        .build()?;
    let ca = Certificate::from_pem(&fs::read(folder.join("ca.pem"))?)?;
    let pki = client.certificate_manager().ok_or("no PKI")?;
    pki.trust(&ca)?;
    if !folder.join("client-pki/ca-crl-added").exists() {
        pki.add_revocation_list(&fs::read(folder.join("ca.crl"))?, true)?;
        fs::write(folder.join("client-pki/ca-crl-added"), "")?;
    }
    Ok(client.connect(url).await?)
}

async fn files(session: &Session, checks: &mut Checks) -> Checked<()> {
    let ns = session.read_namespace_array().await?;
    let ns = ns
        .iter()
        .position(|u| u == "urn:opcua-rs:files")
        .ok_or("namespace")?;
    let node = NodeId::string(u16::try_from(ns)?, "Recipe");
    let mut file = ClientFile::new(session, node).await?;
    let data: Vec<u8> = (0..300_000u32).map(|i| i.to_le_bytes()[0]).collect();
    file.write_all(&data).await?;
    checks.check(
        "file: size",
        file.size().await? == 300_000,
        "300 000 bytes written",
    );
    checks.check(
        "file: read back",
        file.read_all(1 << 20).await? == data,
        "in chunks",
    );
    file.open(FileMode::Read).await?;
    file.set_position(299_990).await?;
    let end = file.read(100).await?;
    checks.check(
        "file: SetPosition, Read",
        data.ends_with(&end) && end.len() == 10,
        end.len(),
    );
    checks.check("file: GetPosition", file.position().await? == 300_000, "end");
    let refused = file.write(b"x").await;
    checks.check(
        "file: Write refused when open for reading",
        refused.is_err(),
        format!("{refused:?}"),
    );
    file.close().await?;
    file.open(FileMode::WriteAppend).await?;
    file.write(b"end").await?;
    file.close().await?;
    checks.check("file: append", file.size().await? == 300_003, "3 bytes");
    Ok(())
}

async fn push(url: &str, folder: &Path, session: Session, checks: &mut Checks) -> Checked<()> {
    let rsa: NodeId = ObjectTypeId::RsaSha256ApplicationCertificateType.into();
    let management = PushCertificateManagement::new(&session);
    let types = management.certificate_types().await?;
    checks.check(
        "push: CertificateTypes",
        types.contains(&rsa),
        format!("{types:?}"),
    );
    let formats = management.supported_private_key_formats().await?;
    checks.check(
        "push: SupportedPrivateKeyFormats",
        formats.iter().any(|f| f == "PEM"),
        format!("{formats:?}"),
    );
    let rejected = management.rejected_list().await;
    checks.check(
        "push: GetRejectedList",
        rejected.is_ok(),
        format!("{:?}", rejected.map(|l| l.len())),
    );

    // trust list
    let mut list = management.trust_list().await?;
    let mut content = list.read(TrustListFile::ALL).await?;
    let trusted = content.trusted_certificates.clone().unwrap_or_default();
    checks.check(
        "push: read the trust list",
        !trusted.is_empty(),
        format!("{} trusted", trusted.len()),
    );
    let ca = Certificate::from_pem(&fs::read(folder.join("ca.pem"))?)?;
    content.specified_lists = 12;
    content
        .issuer_certificates
        .get_or_insert_default()
        .push(ca.to_der().into());
    content
        .issuer_crls
        .get_or_insert_default()
        .push(fs::read(folder.join("ca.crl"))?.into());
    if list.write(&content).await? {
        management.apply_changes().await?;
    }
    let content = list.read(TrustListFile::ALL).await?;
    let has_ca = content
        .issuer_certificates
        .iter()
        .flatten()
        .any(|c| c.as_bytes() == ca.as_der());
    checks.check("push: add an issuer", has_ca, "CloseAndUpdate");
    let kept = content.trusted_certificates.unwrap_or_default().len() == trusted.len();
    checks.check("push: the other lists are kept", kept, "SpecifiedLists");

    // one certificate
    let params = OwnCertificateParams::new("urn:other", "other application");
    let (other, _) = create_self_signed_certificate_for(&params, KeyType::Rsa)?;
    list.add_certificate(&other).await?;
    let read = async |list: &mut TrustListFile| -> Checked<bool> {
        let content = list.read(1).await?;
        Ok(content
            .trusted_certificates
            .iter()
            .flatten()
            .any(|c| c.as_bytes() == other.as_der()))
    };
    checks.check(
        "push: AddCertificate",
        read(&mut list).await?,
        other.thumbprint_hex(),
    );
    list.remove_certificate(&other.thumbprint(), true).await?;
    checks.check(
        "push: RemoveCertificate",
        !read(&mut list).await?,
        other.thumbprint_hex(),
    );

    // new key and certificate
    let request = management.create_signing_request(&rsa, "", true).await?;
    let new = sign(folder, &request)?;
    let apply = management
        .update_certificate(&rsa, &new, std::slice::from_ref(&ca), None)
        .await?;
    checks.check("push: UpdateCertificate", apply, "ApplyChangesRequired");
    management.apply_changes().await?;
    let used = |s: &Session| {
        s.endpoint()
            .is_some_and(|e| e.server_certificate.as_bytes().starts_with(new.as_der()))
    };
    let mut reconnected = false;
    for _ in 0..150 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        if used(&session) && session.server_status().await.is_ok() {
            reconnected = true;
            break;
        }
    }
    checks.check(
        "push: reconnected with the new certificate",
        reconnected,
        new.thumbprint_hex(),
    );
    let _ = session.close().await;

    let mode = MessageSecurityMode::SignAndEncrypt;
    let session = connect(url, folder, "operator", mode).await?;
    checks.check(
        "push: new session with the new certificate",
        used(&session),
        new.subject(),
    );
    let denied = PushCertificateManagement::new(&session).apply_changes().await;
    let is = |r: &Result<(), ClientError>, s| matches!(r, Err(e) if e.status_code() == s);
    let ok = is(&denied, StatusCode::BAD_USER_ACCESS_DENIED);
    checks.check("push: refused without SecurityAdmin", ok, format!("{denied:?}"));
    session.close().await?;
    let session = connect(url, folder, "admin", MessageSecurityMode::Sign).await?;
    let denied = PushCertificateManagement::new(&session).apply_changes().await;
    let ok = is(&denied, StatusCode::BAD_SECURITY_MODE_INSUFFICIENT)
        || is(&denied, StatusCode::BAD_USER_ACCESS_DENIED);
    checks.check("push: refused without encryption", ok, format!("{denied:?}"));
    session.close().await?;
    Ok(())
}

#[tokio::main]
async fn main() -> Checked<()> {
    let mut args = std::env::args().skip(1);
    let (Some(url), Some(folder)) = (args.next(), args.next().map(PathBuf::from)) else {
        return Err("usage: files_client <url> <folder>".into());
    };
    let mut checks = Checks { ok: true };
    let session = connect(&url, &folder, "admin", MessageSecurityMode::SignAndEncrypt).await?;
    files(&session, &mut checks).await?;
    push(&url, &folder, session, &mut checks).await?;
    if !checks.ok {
        std::process::exit(1);
    }
    Ok(())
}
