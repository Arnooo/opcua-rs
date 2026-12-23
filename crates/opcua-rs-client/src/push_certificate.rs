//! Push certificate management of a server: [`PushCertificateManagement`] and [`TrustListFile`]
//! (OPC 10000-12 §7, port of node-opcua `ClientPushCertificateManagement`).

use opcua_rs_crypto::{Certificate, PrivateKey, random_bytes};
use opcua_rs_secure_channel::MessageSecurityMode;
use opcua_rs_types::{
    ArrayValues, BinaryEncode, ByteString, DecodingOptions, MethodId, NodeId, ObjectId, StatusCode,
    TrustListDataType, UaString, VariableId, Variant, decode_from_slice,
};

use crate::error::{ClientError, ClientResult};
use crate::file::{ClientFile, FileMode, call, children, mandatory, unexpected};
use crate::session::Session;

const SERVER_CONFIGURATION: NodeId = ObjectId::ServerConfiguration.node_id();
/// Largest trust list read from a server.
const MAX_TRUST_LIST: usize = 16 * 1024 * 1024;

/// Manages the certificate and the trust list of a server that implements push management. The
/// session needs the SecurityAdmin role and a SignAndEncrypt channel.
///
/// ```no_run
/// # async fn example(session: &opcua_rs_client::Session, sign: impl Fn(&[u8]) -> opcua_rs_client::Certificate) -> opcua_rs_client::ClientResult<()> {
/// use opcua_rs_client::PushCertificateManagement;
/// use opcua_rs_types::ObjectTypeId;
///
/// let push = PushCertificateManagement::new(session);
/// let rsa = ObjectTypeId::RsaSha256ApplicationCertificateType.into();
/// let request = push.create_signing_request(&rsa, "", true).await?; // PKCS #10, new key
/// let certificate = sign(&request);                                 // by a CA of its trust list
/// if push.update_certificate(&rsa, &certificate, &[], None).await? {
///     push.apply_changes().await?;                                  // the server then closes the channels
/// }
/// # Ok(()) }
/// ```
#[derive(Debug, Clone)]
pub struct PushCertificateManagement {
    session: Session,
    group: NodeId,
}

impl PushCertificateManagement {
    /// For the DefaultApplicationGroup of the server.
    pub fn new(session: &Session) -> Self {
        Self::for_group(
            session,
            ObjectId::ServerConfiguration_CertificateGroups_DefaultApplicationGroup.into(),
        )
    }

    /// For another certificate group.
    pub fn for_group(session: &Session, group: NodeId) -> Self {
        Self {
            session: session.clone(),
            group,
        }
    }

    async fn call(&self, method: MethodId, inputs: Vec<Variant>) -> ClientResult<Vec<Variant>> {
        call(&self.session, &SERVER_CONFIGURATION, &method.into(), inputs).await
    }

    /// CreateSigningRequest: a PKCS #10 request (DER) for the certificate of type
    /// `certificate_type`. `subject` is like `CN=MyServer/O=ACME`; empty, the subject of the
    /// current certificate. With `new_key` the server generates a private key, used once the
    /// matching certificate is given to [`update_certificate`](Self::update_certificate).
    pub async fn create_signing_request(
        &self,
        certificate_type: &NodeId,
        subject: &str,
        new_key: bool,
    ) -> ClientResult<Vec<u8>> {
        let nonce = if new_key { random_bytes(32) } else { Vec::new() };
        let inputs = vec![
            self.group.clone().into(),
            certificate_type.clone().into(),
            subject.into(),
            new_key.into(),
            ByteString::from(nonce).into(),
        ];
        let mut out = self
            .call(MethodId::ServerConfiguration_CreateSigningRequest, inputs)
            .await?;
        match (out.pop(), out.is_empty()) {
            (Some(Variant::ByteString(b)), true) => Ok(b.into_inner().unwrap_or_default()),
            _ => unexpected(),
        }
    }

    /// UpdateCertificate. Without `key`, the server must hold the private key already (the current
    /// one, or the one of a signing request). Returns ApplyChangesRequired.
    ///
    /// A private key is only sent over a SignAndEncrypt channel (`BadSecurityModeInsufficient`).
    pub async fn update_certificate(
        &self,
        certificate_type: &NodeId,
        certificate: &Certificate,
        issuers: &[Certificate],
        key: Option<&PrivateKey>,
    ) -> ClientResult<bool> {
        let encrypted = self
            .session
            .security()
            .is_some_and(|(_, mode)| mode == MessageSecurityMode::SignAndEncrypt);
        if key.is_some() && !encrypted {
            return Err(ClientError::Status(StatusCode::BAD_SECURITY_MODE_INSUFFICIENT));
        }
        let issuers: Vec<ByteString> = issuers.iter().map(|c| c.to_der().into()).collect();
        let (format, key) = match key {
            Some(k) => ("PEM", k.to_pem().as_bytes().to_vec()),
            None => ("", Vec::new()),
        };
        let inputs = vec![
            self.group.clone().into(),
            certificate_type.clone().into(),
            ByteString::from(certificate.to_der()).into(),
            issuers.into(),
            format.into(),
            ByteString::from(key).into(),
        ];
        let out = self
            .call(MethodId::ServerConfiguration_UpdateCertificate, inputs)
            .await?;
        apply_required(&out)
    }

    /// ApplyChanges. The server then closes the channels opened with the previous certificate, or by
    /// clients that it does not trust any more: the session reconnects if this client trusts the new
    /// server certificate.
    pub async fn apply_changes(&self) -> ClientResult<()> {
        self.call(MethodId::ServerConfiguration_ApplyChanges, vec![])
            .await
            .map(|_| ())
    }

    /// CancelChanges: discards the changes not applied yet.
    pub async fn cancel_changes(&self) -> ClientResult<()> {
        self.call(MethodId::ServerConfiguration_CancelChanges, vec![])
            .await
            .map(|_| ())
    }

    /// GetRejectedList: the certificates (DER) that the server refused.
    pub async fn rejected_list(&self) -> ClientResult<Vec<Vec<u8>>> {
        let mut out = self
            .call(MethodId::ServerConfiguration_GetRejectedList, vec![])
            .await?;
        byte_strings(out.pop())
    }

    /// GetCertificates: the certificates in use, with their types. Not available on every server.
    pub async fn certificates(&self) -> ClientResult<Vec<(NodeId, Vec<u8>)>> {
        let mut out = self
            .call(
                MethodId::ServerConfiguration_GetCertificates,
                vec![self.group.clone().into()],
            )
            .await?;
        let certificates = byte_strings(out.pop())?;
        let types = node_ids(out.pop())?;
        if types.len() != certificates.len() {
            return unexpected();
        }
        Ok(types.into_iter().zip(certificates).collect())
    }

    /// The certificate types of the group.
    pub async fn certificate_types(&self) -> ClientResult<Vec<NodeId>> {
        let [id] = children(&self.session, &self.group, ["CertificateTypes"]).await?;
        node_ids(self.read(&mandatory(id)?).await?)
    }

    /// SupportedPrivateKeyFormats (`PEM`, `PFX`).
    pub async fn supported_private_key_formats(&self) -> ClientResult<Vec<String>> {
        let id = VariableId::ServerConfiguration_SupportedPrivateKeyFormats;
        let formats: Vec<UaString> = match self.read(&id.into()).await? {
            Some(Variant::Array(a)) => match a.values {
                ArrayValues::String(s) => s,
                _ => return unexpected(),
            },
            None | Some(Variant::Empty) => Vec::new(),
            _ => return unexpected(),
        };
        Ok(formats.iter().map(|s| s.as_str().to_owned()).collect())
    }

    async fn read(&self, id: &NodeId) -> ClientResult<Option<Variant>> {
        let dv = self.session.read_value(id).await?;
        if dv.status().is_bad() {
            return Err(ClientError::Status(dv.status()));
        }
        Ok(dv.value)
    }

    /// The trust list of the group.
    pub async fn trust_list(&self) -> ClientResult<TrustListFile> {
        let [id] = children(&self.session, &self.group, ["TrustList"]).await?;
        TrustListFile::new(&self.session, mandatory(id)?).await
    }
}

fn apply_required(out: &[Variant]) -> ClientResult<bool> {
    match out {
        [Variant::Boolean(required)] => Ok(*required),
        _ => unexpected(),
    }
}

fn byte_strings(v: Option<Variant>) -> ClientResult<Vec<Vec<u8>>> {
    match v {
        // node-opcua and others send an empty list as a null value
        None | Some(Variant::Empty) => Ok(Vec::new()),
        Some(Variant::Array(a)) => match a.values {
            ArrayValues::ByteString(list) => Ok(list
                .into_iter()
                .map(|b| b.into_inner().unwrap_or_default())
                .collect()),
            _ => unexpected(),
        },
        _ => unexpected(),
    }
}

fn node_ids(v: Option<Variant>) -> ClientResult<Vec<NodeId>> {
    match v {
        None | Some(Variant::Empty) => Ok(Vec::new()),
        Some(Variant::Array(a)) => match a.values {
            ArrayValues::NodeId(list) => Ok(list),
            _ => unexpected(),
        },
        _ => unexpected(),
    }
}

/// A TrustListType object (node-opcua `TrustListClient`).
#[derive(Debug)]
pub struct TrustListFile {
    file: ClientFile,
    open_with_masks: NodeId,
    close_and_update: NodeId,
    add_certificate: NodeId,
    remove_certificate: NodeId,
}

impl TrustListFile {
    /// Every list, for [`read`](Self::read) and `TrustListDataType::specified_lists`; the bits are
    /// 1: trusted certificates, 2: their CRLs, 4: issuer certificates, 8: their CRLs.
    pub const ALL: u32 = 15;

    /// Finds the methods of the TrustListType object `object`.
    pub async fn new(session: &Session, object: NodeId) -> ClientResult<Self> {
        let names = [
            "OpenWithMasks",
            "CloseAndUpdate",
            "AddCertificate",
            "RemoveCertificate",
        ];
        let [masks, update, add, remove] = children(session, &object, names).await?;
        Ok(Self {
            file: ClientFile::new(session, object).await?,
            open_with_masks: mandatory(masks)?,
            close_and_update: mandatory(update)?,
            add_certificate: mandatory(add)?,
            remove_certificate: mandatory(remove)?,
        })
    }

    /// Reads the lists selected by `masks`.
    pub async fn read(&mut self, masks: u32) -> ClientResult<TrustListDataType> {
        let method = self.open_with_masks.clone();
        self.file.open_with(&method, masks.into()).await?;
        let content = self.file.read_to_end(MAX_TRUST_LIST).await;
        let closed = self.file.close().await;
        let content = content?;
        closed?;
        Ok(decode_from_slice(&content, &DecodingOptions::default())?)
    }

    /// Replaces the lists selected by `list.specified_lists` (the others are kept) and returns
    /// ApplyChangesRequired: when `true`, nothing is used before
    /// [`apply_changes`](PushCertificateManagement::apply_changes).
    pub async fn write(&mut self, list: &TrustListDataType) -> ClientResult<bool> {
        let mut content = Vec::new();
        list.encode(&mut content)?;
        self.file.open(FileMode::WriteEraseExisting).await?;
        if let Err(e) = self.file.write(&content).await {
            let _ = self.file.close().await;
            return Err(e);
        }
        let method = self.close_and_update.clone();
        apply_required(&self.file.close_with(&method).await?)
    }

    async fn call(&self, method: &NodeId, inputs: Vec<Variant>) -> ClientResult<()> {
        call(self.file.session(), self.file.node_id(), method, inputs)
            .await
            .map(|_| ())
    }

    /// AddCertificate: trusts a certificate, at once. The certificate of a CA goes with its CRL:
    /// use [`write`](Self::write).
    pub async fn add_certificate(&self, certificate: &Certificate) -> ClientResult<()> {
        let der = ByteString::from(certificate.to_der());
        self.call(&self.add_certificate, vec![der.into(), true.into()])
            .await
    }

    /// RemoveCertificate, from the trusted (or issuer) certificates, at once.
    pub async fn remove_certificate(&self, thumbprint: &[u8; 20], trusted: bool) -> ClientResult<()> {
        let hex: String = thumbprint.iter().map(|b| format!("{b:02X}")).collect();
        self.call(
            &self.remove_certificate,
            vec![hex.as_str().into(), trusted.into()],
        )
        .await
    }
}
