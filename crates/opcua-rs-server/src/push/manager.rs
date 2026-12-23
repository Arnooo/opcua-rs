//! The transaction and the changes of the push certificate management.

use std::sync::{Arc, Weak};
use std::time::Instant;

use opcua_rs_address_space::{EventFields, MethodContext, SessionListener, SessionScope, WellKnownRole};
use opcua_rs_crypto::zeroize::Zeroizing;
use opcua_rs_crypto::{
    Certificate, CertificateManager, CertificateRequestParams, CertificateUsage, CryptoError, KeyType,
    PrivateKey, RequestSubject, TrustListContent, VerifyContext, create_certificate_request,
};
use opcua_rs_types::{
    ArrayValues, BinaryEncode, ByteString, DataValue, DateTime, MethodId, NodeId, ObjectTypeId, StatusCode,
    Variant,
};
use parking_lot::{Mutex, MutexGuard};

use super::trust_list::{ALL, apply_update, encoded_size, to_wire};
use super::{APPLICATION_GROUP, PushCertificateOptions, SERVER_CONFIGURATION, TRUST_LIST, certificate_type};
use crate::files::{
    FileAccess, FileBackend as _, FileRules, FileState, FileStream, MemoryFile, OpenMode, child,
};
use crate::identities::Identity;
use crate::server::ServerInner;
use crate::session::Session;

/// The only private key format: PKCS #8 (also PKCS #1 and SEC1), PEM encoded, not encrypted: the
/// channel is.
pub(super) const PEM: &str = "PEM";
/// Entropy required from the client with a new private key (§7.10.10).
const MIN_NONCE: usize = 32;
/// The snapshot of the trust list given to a reader: larger, it is refused.
const MAX_SNAPSHOT: usize = 64 * 1024 * 1024;
/// Certificates returned by GetRejectedList, in bytes.
const MAX_REJECTED_BYTES: usize = 512 * 1024;

struct Transaction {
    owner: SessionScope,
    last_used: Instant,
    trust_list: Option<TrustListContent>,
    /// One per key type.
    certificates: Vec<Identity>,
}

pub(super) struct PushManager {
    inner: Weak<ServerInner>,
    pki: Arc<CertificateManager>,
    pub options: PushCertificateOptions,
    /// The handles of the trust list.
    pub file: Arc<FileState>,
    /// Held while changes are made. Taken before the handles of the file, never with the lock of the
    /// address space.
    transaction: Mutex<Option<Transaction>>,
    myself: Weak<PushManager>,
}

impl SessionListener for PushManager {
    fn session_ended(&self, _: &SessionScope) {
        // the transaction of an ended session is not valid any more: `transaction()` checks it.
        // Here its keys are freed at once, unless an operation is running
        if let Some(mut t) = self.transaction.try_lock() {
            self.expire(&mut t);
        }
    }
}

fn status(e: &CryptoError) -> StatusCode {
    StatusCode::from_name(e.status_code_name()).unwrap_or(StatusCode::BAD_SECURITY_CHECKS_FAILED)
}

/// Logs why a certificate or a trust list is refused.
fn refused(what: &'static str) -> impl Fn(CryptoError) -> StatusCode {
    move |e| {
        tracing::warn!(error = %e, "{what} refused");
        status(&e)
    }
}

fn der_list(v: Option<&Variant>) -> Option<Vec<ByteString>> {
    match v? {
        Variant::Empty => Some(Vec::new()),
        Variant::Array(a) => match &a.values {
            ArrayValues::ByteString(list) => Some(list.clone()),
            _ => None,
        },
        _ => None,
    }
}

impl PushManager {
    pub fn new(
        inner: &Arc<ServerInner>,
        pki: Arc<CertificateManager>,
        options: PushCertificateOptions,
    ) -> Arc<Self> {
        let admin = FileAccess::Roles(vec![WellKnownRole::SecurityAdmin.node_id()]);
        let file = FileState::new(FileRules {
            writable: true,
            read_access: admin.clone(),
            write_access: admin,
            require_encryption: true,
            max_file_size: options.max_trust_list_size.into(),
            max_byte_string_length: options.max_trust_list_size.max(1),
            max_open_handles: 8,
            activity_timeout: Some(options.activity_timeout),
        });
        Arc::new_cyclic(|myself| Self {
            inner: Arc::downgrade(inner),
            pki,
            options,
            file,
            transaction: Mutex::new(None),
            myself: myself.clone(),
        })
    }

    fn server(&self) -> Result<Arc<ServerInner>, StatusCode> {
        self.inner.upgrade().ok_or(StatusCode::BAD_SHUTDOWN)
    }

    fn expire(&self, t: &mut Option<Transaction>) {
        if t.as_ref()
            .is_some_and(|t| t.owner.is_ended() || t.last_used.elapsed() > self.options.transaction_timeout)
        {
            tracing::info!("push management transaction cancelled");
            *t = None;
        }
    }

    /// The current transaction, `None` when it ended.
    fn transaction(&self) -> MutexGuard<'_, Option<Transaction>> {
        let mut t = self.transaction.lock();
        self.expire(&mut t);
        t
    }

    /// The session of the caller; `BadTransactionPending` when another one has a transaction.
    fn owner(ctx: &MethodContext, t: &mut Option<Transaction>) -> Result<SessionScope, StatusCode> {
        let scope = ctx.session.clone().ok_or(StatusCode::BAD_SESSION_ID_INVALID)?;
        if let Some(t) = t {
            if t.owner != scope {
                return Err(StatusCode::BAD_TRANSACTION_PENDING);
            }
            t.last_used = Instant::now();
        }
        Ok(scope)
    }

    /// Continues the transaction of the caller, or starts one.
    fn stage<'a>(
        &self,
        scope: SessionScope,
        t: &'a mut Option<Transaction>,
    ) -> Result<&'a mut Transaction, StatusCode> {
        if t.is_none() {
            let myself: Weak<dyn SessionListener> = self.myself.clone();
            if !scope.listen(&myself) {
                return Err(StatusCode::BAD_SESSION_CLOSED);
            }
        }
        Ok(t.get_or_insert_with(|| Transaction {
            owner: scope,
            last_used: Instant::now(),
            trust_list: None,
            certificates: Vec::new(),
        }))
    }

    fn current_trust_list(&self) -> Result<TrustListContent, StatusCode> {
        self.pki.trust_list().map_err(|e| {
            tracing::error!(error = %e, "trust list not readable");
            StatusCode::BAD_INTERNAL_ERROR
        })
    }

    // ----------------------------------------------------------------- TrustList

    /// Open: Read, or Write and EraseExisting (§7.8.2.2).
    pub fn open(&self, ctx: &MethodContext, mode: u8) -> Result<u32, StatusCode> {
        match mode {
            1 => self.open_for_reading(ctx, ALL),
            6 => {
                let mut t = self.transaction();
                let scope = Self::owner(ctx, &mut t)?;
                let mode = OpenMode {
                    read: false,
                    write: true,
                    erase_existing: true,
                    append: false,
                };
                let buffer = || {
                    MemoryFile::default()
                        .open(mode)
                        .map_err(|_| StatusCode::BAD_INTERNAL_ERROR)
                };
                let handle = self.file.open(ctx, mode, buffer)?;
                self.stage(scope, &mut t)?;
                Ok(handle)
            }
            _ => Err(StatusCode::BAD_NOT_SUPPORTED),
        }
    }

    /// OpenWithMasks: a snapshot of the trust list in use, without the pending changes.
    pub fn open_for_reading(&self, ctx: &MethodContext, masks: u32) -> Result<u32, StatusCode> {
        if masks & !ALL != 0 {
            return Err(StatusCode::BAD_INVALID_ARGUMENT);
        }
        let mode = OpenMode {
            read: true,
            write: false,
            erase_existing: false,
            append: false,
        };
        self.file.open(ctx, mode, || {
            let content = self.current_trust_list()?;
            if encoded_size(&content) > MAX_SNAPSHOT {
                return Err(StatusCode::BAD_RESPONSE_TOO_LARGE);
            }
            let mut bytes = Vec::new();
            to_wire(&content, masks)
                .encode(&mut bytes)
                .map_err(|_| StatusCode::BAD_ENCODING_ERROR)?;
            Ok(Box::new(MemoryFile::new(bytes)) as Box<dyn FileStream>)
        })
    }

    /// CloseAndUpdate: the file is closed whatever the result.
    pub fn close_and_update(&self, ctx: &MethodContext, handle: u32) -> Result<(), StatusCode> {
        let mut t = self.transaction();
        let scope = Self::owner(ctx, &mut t)?;
        let mut taken = self.file.take(ctx, handle)?;
        if !taken.mode.write {
            return Err(StatusCode::BAD_INVALID_STATE);
        }
        let bytes = read_all(&mut *taken.stream).map_err(|_| StatusCode::BAD_UNEXPECTED_ERROR)?;
        let base = match t.as_ref().and_then(|t| t.trust_list.clone()) {
            Some(staged) => staged,
            None => self.current_trust_list()?,
        };
        let new = apply_update(&base, &bytes, self.options.max_trust_list_size)?;
        self.pki
            .check_trust_list(&new)
            .map_err(refused("uploaded trust list"))?;
        self.stage(scope, &mut t)?.trust_list = Some(new);
        Ok(())
    }

    /// The trust list can be changed at once: no transaction, not even of the caller, and not
    /// open for writing.
    fn check_free(&self, t: &Option<Transaction>) -> Result<(), StatusCode> {
        if self.file.is_open_for_writing() {
            Err(StatusCode::BAD_INVALID_STATE)
        } else if t.is_some() {
            Err(StatusCode::BAD_TRANSACTION_PENDING)
        } else {
            Ok(())
        }
    }

    pub fn add_certificate(&self, ctx: &MethodContext, der: &[u8], trusted: bool) -> Result<(), StatusCode> {
        let t = self.transaction();
        self.check_free(&t)?;
        if !trusted {
            // issuers come with their CRLs: with CloseAndUpdate (§7.8.2.6)
            return Err(StatusCode::BAD_CERTIFICATE_INVALID);
        }
        // the issuers that some clients add after the certificate must be in the list already
        let certificate = Certificate::chain_from_der(der)
            .ok()
            .and_then(|chain| chain.into_iter().next())
            .ok_or(StatusCode::BAD_CERTIFICATE_INVALID)?;
        let mut content = self.current_trust_list()?;
        if !content.trusted_certificates.contains(&certificate) {
            content.trusted_certificates.push(certificate);
        }
        if encoded_size(&content) > usize::try_from(self.options.max_trust_list_size).unwrap_or(usize::MAX) {
            return Err(StatusCode::BAD_REQUEST_TOO_LARGE);
        }
        self.pki
            .check_trust_list(&content)
            .map_err(refused("trusted certificate"))?;
        self.replace_at_once(ctx, t, &content, "AddCertificate")
    }

    pub fn remove_certificate(
        &self,
        ctx: &MethodContext,
        thumbprint: &str,
        trusted: bool,
    ) -> Result<(), StatusCode> {
        let t = self.transaction();
        self.check_free(&t)?;
        let thumbprint = parse_thumbprint(thumbprint).ok_or(StatusCode::BAD_INVALID_ARGUMENT)?;
        let content = self
            .pki
            .trust_list_without(&self.current_trust_list()?, &thumbprint, trusted)
            .map_err(|e| match e {
                CryptoError::InvalidArgument(_) => StatusCode::BAD_INVALID_ARGUMENT,
                e => status(&e),
            })?;
        self.check_lockout(ctx, &content)?;
        self.replace_at_once(ctx, t, &content, "RemoveCertificate")
    }

    fn replace_at_once(
        &self,
        ctx: &MethodContext,
        lock: MutexGuard<'_, Option<Transaction>>,
        content: &TrustListContent,
        method: &'static str,
    ) -> Result<(), StatusCode> {
        let server = self.server()?;
        self.write_trust_list(content)?;
        server.replace_security(None);
        drop(lock);
        self.enforce(&server, false);
        self.trust_list_updated(&server, ctx, method);
        Ok(())
    }

    fn write_trust_list(&self, content: &TrustListContent) -> Result<(), StatusCode> {
        self.pki.replace_trust_list(content).map_err(|e| {
            tracing::error!(error = %e, "trust list not written");
            StatusCode::BAD_INTERNAL_ERROR
        })
    }

    /// The client certificate of the calling session must be accepted by the new trust list.
    fn check_lockout(&self, ctx: &MethodContext, content: &TrustListContent) -> Result<(), StatusCode> {
        if !self.options.prevent_lockout || self.pki.options().auto_accept_unknown {
            return Ok(());
        }
        let session = self.session(ctx)?;
        let certificate = session
            .client_certificate
            .as_ref()
            .ok_or(StatusCode::BAD_SECURITY_CHECKS_FAILED)?;
        let verify = VerifyContext {
            security_policy: Some(session.state.lock().policy),
            usage: Some(CertificateUsage::Client),
            ..Default::default()
        };
        self.pki.verify_with(content, certificate, &verify).map_err(|e| {
            tracing::warn!(error = %e, "trust list refused: the client applying it would be locked out");
            StatusCode::BAD_CERTIFICATE_UNTRUSTED
        })
    }

    fn session(&self, ctx: &MethodContext) -> Result<Arc<Session>, StatusCode> {
        let scope = ctx.session.as_ref().ok_or(StatusCode::BAD_SESSION_ID_INVALID)?;
        self.server()?
            .sessions
            .all()
            .into_iter()
            .find(|s| s.session_id == *scope.session_id())
            .ok_or(StatusCode::BAD_SESSION_ID_INVALID)
    }

    // ----------------------------------------------------------------- certificates

    /// The key type of a certificate group and certificate type.
    fn key_type(
        server: &ServerInner,
        group: Option<&Variant>,
        ty: Option<&Variant>,
    ) -> Result<KeyType, StatusCode> {
        const INVALID: StatusCode = StatusCode::BAD_INVALID_ARGUMENT;
        let (Some(Variant::NodeId(group)), Some(Variant::NodeId(ty))) = (group, ty) else {
            return Err(INVALID);
        };
        if !group.is_null() && **group != APPLICATION_GROUP {
            return Err(INVALID);
        }
        server
            .live()
            .identities
            .key_types()
            .into_iter()
            .find(|k| certificate_type(*k) == **ty)
            .ok_or(INVALID)
    }

    pub fn create_signing_request(
        &self,
        ctx: &MethodContext,
        args: Vec<Variant>,
    ) -> Result<Vec<Variant>, StatusCode> {
        const INVALID: StatusCode = StatusCode::BAD_INVALID_ARGUMENT;
        let server = self.server()?;
        let key_type = Self::key_type(&server, args.first(), args.get(1))?;
        let (
            Some(Variant::String(subject)),
            Some(Variant::Boolean(regenerate)),
            Some(Variant::ByteString(nonce)),
        ) = (args.get(2), args.get(3), args.get(4))
        else {
            return Err(INVALID);
        };
        // the nonce is only checked: the keys come from the random generator of the system
        if *regenerate && nonce.as_bytes().len() < MIN_NONCE {
            return Err(INVALID);
        }
        let mut t = self.transaction();
        Self::owner(ctx, &mut t)?;
        let live = server.live();
        let current = live.identities.of_type(key_type).ok_or(INVALID)?;
        let new_key = if *regenerate {
            let bits = match current.key.key_bits() {
                bits @ (3072 | 4096) => bits,
                _ => 2048,
            };
            let key = PrivateKey::generate_for(key_type, bits).map_err(|e| status(&e))?;
            Some(key)
        } else {
            None
        };
        let params = CertificateRequestParams {
            subject: match subject.as_str() {
                "" => RequestSubject::Of(&current.certificate),
                name => RequestSubject::Name(name),
            },
            application_uri: &server.config.application_uri,
            dns_names: current.certificate.dns_names(),
            ip_addresses: current.certificate.ip_addresses(),
        };
        let request = create_certificate_request(&params, new_key.as_ref().unwrap_or(&current.key)).map_err(
            |e| match e {
                CryptoError::InvalidArgument(_) => INVALID,
                e => status(&e),
            },
        )?;
        if let Some(key) = &new_key {
            self.pki.store_pending_key(key).map_err(|e| {
                tracing::error!(error = %e, "private key not stored");
                StatusCode::BAD_INTERNAL_ERROR
            })?;
        }
        tracing::info!(%key_type, regenerate, "certificate signing request created");
        Ok(vec![ByteString::from(request).into()])
    }

    pub fn update_certificate(&self, ctx: &MethodContext, args: Vec<Variant>) -> Result<(), StatusCode> {
        const INVALID: StatusCode = StatusCode::BAD_INVALID_ARGUMENT;
        let server = self.server()?;
        let mut args = args;
        // wiped when dropped, whatever happens
        let given_key = match args.get_mut(5).map(std::mem::take) {
            Some(Variant::ByteString(b)) => Zeroizing::new(b.into_inner().unwrap_or_default()),
            _ => return Err(INVALID),
        };
        let key_type = Self::key_type(&server, args.first(), args.get(1))?;
        let (Some(Variant::ByteString(der)), Some(_), Some(Variant::String(format))) =
            (args.get(2), der_list(args.get(3)), args.get(4))
        else {
            return Err(INVALID);
        };
        // the issuer certificates are ignored: they must be in the trust list (§7.10.5)
        let certificate = Certificate::chain_from_der(der.as_bytes())
            .ok()
            .and_then(|chain| chain.into_iter().next())
            .ok_or(StatusCode::BAD_CERTIFICATE_INVALID)?;
        if certificate.key_type() != Some(key_type) {
            return Err(StatusCode::BAD_CERTIFICATE_INVALID);
        }
        let given_key = match (format.as_str(), given_key.is_empty()) {
            ("", true) => None,
            (PEM, false) => Some(Arc::new(
                PrivateKey::from_pem(&given_key).map_err(refused("private key"))?,
            )),
            ("" | PEM, _) => return Err(INVALID),
            _ => return Err(StatusCode::BAD_NOT_SUPPORTED),
        };
        let mut t = self.transaction();
        let scope = Self::owner(ctx, &mut t)?;
        let live = server.live();
        let key = match given_key {
            Some(k) => Some(k).filter(|k| k.matches_certificate(&certificate)),
            None => self.known_key(
                &live.identities.of_type(key_type).cloned(),
                &certificate,
                key_type,
            ),
        };
        let Some(key) = key else {
            tracing::warn!("certificate refused: no matching private key");
            return Err(StatusCode::BAD_SECURITY_CHECKS_FAILED);
        };
        let staged = t.as_ref().and_then(|t| t.trust_list.clone());
        let trust_list = match staged {
            Some(staged) => staged,
            None => self.current_trust_list()?,
        };
        self.check_own_certificate(&server, &trust_list, &certificate)?;
        let identity = Identity {
            certificate: Arc::new(certificate),
            key,
        };
        // every endpoint must keep a usable certificate
        live.identities
            .replaced(&server.config, identity.clone())
            .ok_or(StatusCode::BAD_CERTIFICATE_POLICY_CHECK_FAILED)?;
        let t = self.stage(scope, &mut t)?;
        t.certificates.retain(|i| i.key.key_type() != key_type);
        t.certificates.push(identity);
        Ok(())
    }

    /// The key of the last signing request, or the current one, when it is the one of
    /// `certificate`.
    fn known_key(
        &self,
        current: &Option<Identity>,
        certificate: &Certificate,
        key_type: KeyType,
    ) -> Option<Arc<PrivateKey>> {
        let pending = self.pki.pending_key(key_type).unwrap_or_else(|e| {
            tracing::warn!(error = %e, "pending private key not readable");
            None
        });
        pending
            .map(Arc::new)
            .into_iter()
            .chain(current.as_ref().map(|i| i.key.clone()))
            .find(|k| k.matches_certificate(certificate))
    }

    /// Checks a certificate of this server: application URI, use, chain up to certificates of the
    /// trust list, validity period (which may be ignored according to the specification, but nobody
    /// could connect to the server any more).
    fn check_own_certificate(
        &self,
        server: &ServerInner,
        trust_list: &TrustListContent,
        certificate: &Certificate,
    ) -> Result<(), StatusCode> {
        // the server does not have to trust its CA, only to know it
        let mut content = trust_list.clone();
        content.trusted_certificates.push(certificate.clone());
        // with each policy that will use it: key size, key usage
        let mut policies: Vec<_> = server.config.security.iter().map(|(p, _)| Some(*p)).collect();
        policies.retain(|p| p.and_then(|p| p.key_type()) == certificate.key_type());
        if policies.is_empty() {
            // the RSA certificate of the None endpoints: the other checks still apply
            policies.push(None);
        }
        for security_policy in policies {
            let verify = VerifyContext {
                security_policy,
                application_uri: Some(server.config.application_uri.clone()),
                usage: Some(CertificateUsage::Server),
                ..Default::default()
            };
            match self.pki.verify_with(&content, certificate, &verify) {
                Ok(()) => {}
                Err(
                    e @ (CryptoError::CertificateRevocationUnknown
                    | CryptoError::CertificateIssuerRevocationUnknown),
                ) => {
                    tracing::warn!(error = %e, "revocation of the new server certificate not checked");
                }
                Err(e) => {
                    tracing::warn!(error = %e, "server certificate refused");
                    return Err(match e {
                        CryptoError::CertificateChainIncomplete => StatusCode::BAD_SECURITY_CHECKS_FAILED,
                        e => status(&e),
                    });
                }
            }
        }
        Ok(())
    }

    // ----------------------------------------------------------------- transaction

    pub fn cancel_changes(&self, ctx: &MethodContext) -> Result<(), StatusCode> {
        let mut t = self.transaction();
        self.owned(ctx, &t)?;
        *t = None;
        Ok(())
    }

    /// The caller must have a transaction.
    fn owned(&self, ctx: &MethodContext, t: &Option<Transaction>) -> Result<(), StatusCode> {
        match t {
            None => Err(StatusCode::BAD_NOTHING_TO_DO),
            Some(t) if ctx.session.as_ref() != Some(&t.owner) => Err(StatusCode::BAD_SESSION_ID_INVALID),
            Some(_) => Ok(()),
        }
    }

    /// ApplyChanges: everything is checked again, written, then used. On error nothing is changed
    /// and the transaction is discarded (§7.10.2).
    pub fn apply_changes(&self, ctx: &MethodContext) -> Result<(), StatusCode> {
        let server = self.server()?;
        let mut t = self.transaction();
        self.owned(ctx, &t)?;
        if self.file.is_open_for_writing() {
            return Err(StatusCode::BAD_INVALID_STATE);
        }
        let Some(changes) = t.take() else {
            return Err(StatusCode::BAD_NOTHING_TO_DO);
        };
        if changes.trust_list.is_none() && changes.certificates.is_empty() {
            return Ok(());
        }
        if let Some(new) = &changes.trust_list {
            self.check_lockout(ctx, new)?;
        }
        let previous = self.current_trust_list()?;
        let trust_list = changes.trust_list.as_ref().unwrap_or(&previous);
        let live = server.live();
        let mut identities = live.identities.clone();
        for new in &changes.certificates {
            // the trust list may have been changed after UpdateCertificate
            self.check_own_certificate(&server, trust_list, &new.certificate)?;
            identities = identities
                .replaced(&server.config, new.clone())
                .ok_or(StatusCode::BAD_CERTIFICATE_POLICY_CHECK_FAILED)?;
        }
        if let Some(new) = &changes.trust_list {
            self.write_trust_list(new)?;
        }
        if let Err(e) = self.install_certificates(&live.identities, &changes.certificates) {
            tracing::error!(error = %e, "own certificate not written: changes undone");
            if changes.trust_list.is_some()
                && let Err(e) = self.pki.replace_trust_list(&previous)
            {
                tracing::error!(error = %e, "previous trust list not restored");
            }
            return Err(StatusCode::BAD_INTERNAL_ERROR);
        }
        let certificates_changed = !changes.certificates.is_empty();
        server.replace_security(certificates_changed.then_some(identities));
        drop(t);
        tracing::info!(
            trust_list = changes.trust_list.is_some(),
            certificates = changes.certificates.len(),
            user = ctx.user_name.as_deref().unwrap_or("<none>"),
            "security configuration changed by a client"
        );
        self.enforce(&server, certificates_changed);
        for new in &changes.certificates {
            self.certificate_updated(&server, ctx, new.key.key_type());
        }
        if changes.trust_list.is_some() {
            self.trust_list_updated(&server, ctx, "ApplyChanges");
        }
        Ok(())
    }

    /// Writes the new certificates; on error, writes the previous ones back.
    fn install_certificates(
        &self,
        previous: &crate::identities::OwnIdentities,
        new: &[Identity],
    ) -> Result<(), CryptoError> {
        for (n, identity) in new.iter().enumerate() {
            if let Err(e) = self
                .pki
                .install_own_certificate(&identity.certificate, &identity.key)
            {
                for changed in new.iter().take(n.saturating_add(1)) {
                    if let Some(old) = previous.of_type(changed.key.key_type())
                        && let Err(e) = self.pki.install_own_certificate(&old.certificate, &old.key)
                    {
                        tracing::error!(error = %e, "previous certificate not restored");
                    }
                }
                return Err(e);
            }
        }
        for identity in new {
            // used, or made for a certificate that was replaced
            if let Err(e) = self.pki.clear_pending_key(identity.key.key_type()) {
                tracing::warn!(error = %e, "pending private key not deleted");
            }
        }
        Ok(())
    }

    /// Closes the channels concerned, after the response.
    fn enforce(&self, server: &Arc<ServerInner>, own_certificates_changed: bool) {
        // the handlers run on the blocking pool of the runtime
        match tokio::runtime::Handle::try_current() {
            Ok(rt) => {
                rt.spawn(
                    server
                        .clone()
                        .enforce_security(own_certificates_changed, self.options.apply_delay),
                );
            }
            Err(_) => tracing::error!("no async runtime: the open channels keep the previous certificates"),
        }
    }

    // ----------------------------------------------------------------- lists

    pub fn rejected_list(&self, ctx: &MethodContext) -> Result<Vec<ByteString>, StatusCode> {
        // the response must fit in what the client accepts (0: no limit)
        let limit = match self.session(ctx)?.client.max_response_message_size {
            0 => MAX_REJECTED_BYTES,
            n => usize::try_from(n / 2).map_or(MAX_REJECTED_BYTES, |n| n.min(MAX_REJECTED_BYTES)),
        };
        let list = self.pki.latest_rejected(limit).map_err(|e| {
            tracing::error!(error = %e, "rejected certificates not readable");
            StatusCode::BAD_INTERNAL_ERROR
        })?;
        Ok(list.iter().map(|c| ByteString::from(c.to_der())).collect())
    }

    /// GetCertificates: the certificates in use.
    pub fn certificates(&self, args: Vec<Variant>) -> Result<Vec<Variant>, StatusCode> {
        match args.as_slice() {
            [Variant::NodeId(group)] if group.is_null() || **group == APPLICATION_GROUP => {}
            _ => return Err(StatusCode::BAD_INVALID_ARGUMENT),
        }
        let live = self.server()?.live();
        let (types, certificates): (Vec<NodeId>, Vec<ByteString>) = live
            .identities
            .key_types()
            .into_iter()
            .filter_map(|k| {
                let i = live.identities.of_type(k)?;
                Some((certificate_type(k), ByteString::from(i.certificate.to_der())))
            })
            .unzip();
        Ok(vec![types.into(), certificates.into()])
    }

    // ----------------------------------------------------------------- notifications

    fn trust_list_updated(&self, server: &ServerInner, ctx: &MethodContext, method: &'static str) {
        {
            let mut space = server.address_space.write();
            if let Some(id) = child(&space, &TRUST_LIST, "LastUpdateTime") {
                space.set_value(&id, DataValue::new(DateTime::now()));
            }
        }
        let fields = audit_fields(server, ctx, &format!("Method/{method}")).set("TrustListId", TRUST_LIST);
        raise(
            server,
            &TRUST_LIST,
            ObjectTypeId::TrustListUpdatedAuditEventType,
            fields,
        );
    }

    fn certificate_updated(&self, server: &ServerInner, ctx: &MethodContext, key_type: KeyType) {
        let method: NodeId = MethodId::ServerConfiguration_ApplyChanges.into();
        let fields = audit_fields(server, ctx, "Method/ApplyChanges")
            .set("MethodId", method)
            .set("CertificateGroup", APPLICATION_GROUP)
            .set("CertificateType", certificate_type(key_type));
        raise(
            server,
            &SERVER_CONFIGURATION,
            ObjectTypeId::CertificateUpdatedAuditEventType,
            fields,
        );
    }
}

fn audit_fields(server: &ServerInner, ctx: &MethodContext, source_name: &str) -> EventFields {
    EventFields::new()
        .message(format!("{source_name}: Good").as_str())
        .source_name(source_name)
        .severity(500)
        .set("ActionTimeStamp", DateTime::now())
        .set("Status", true)
        .set("ServerId", server.config.application_uri.as_str())
        .set("ClientUserId", ctx.user_name.clone())
}

fn raise(server: &ServerInner, source: &NodeId, ty: ObjectTypeId, fields: EventFields) {
    if !server.config.audit_events {
        return;
    }
    let space = server.address_space.read();
    if let Err(e) = space.raise_event(source, &ty.node_id(), fields) {
        tracing::warn!(error = %e, "audit event not raised");
    }
}

fn read_all(stream: &mut dyn FileStream) -> std::io::Result<Vec<u8>> {
    let mut data = vec![0u8; usize::try_from(stream.size()?).unwrap_or(0)];
    let n = stream.read_at(0, &mut data)?;
    data.truncate(n);
    Ok(data)
}

/// 40 hexadecimal digits.
fn parse_thumbprint(s: &str) -> Option<[u8; 20]> {
    if s.len() != 40 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 20];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(s.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    Some(out)
}
