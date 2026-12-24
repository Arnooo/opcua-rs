//! Audit events (Part 5 §6.4): sessions, writes and method calls, when
//! [`ServerBuilder::audit_events`](crate::ServerBuilder::audit_events) is enabled.
//!
//! The events are raised after the service, with its result, from the `Server` object (session
//! events), the variable written or the object called. Only SecurityAdmin receives them, over SignAndEncrypt. User
//! identity tokens are never included.

use opcua_rs_address_space::{AccessContext, AddressSpace, EventFields};
use opcua_rs_types::{
    AttributeId, BinaryEncode, ByteString, CallMethodRequest, DataValue, DateTime, MethodId, NodeId,
    ObjectId, ObjectTypeId, QualifiedName, RequestHeader, ServiceRequest, ServiceResponse, StatusCode,
    TimestampsToReturn, UaString, Variant, WriteValue,
};

use crate::server::{Connection, ServerInner};

const SERVER: NodeId = ObjectId::Server.node_id();

/// What is kept of an audited request.
enum Action {
    CreateSession {
        certificate: ByteString,
        thumbprint: String,
    },
    ActivateSession,
    CloseSession,
    /// The writes and the previous values.
    Write(Vec<(WriteValue, Variant)>),
    Call(Vec<CallMethodRequest>),
}

/// An audited request being processed.
pub(crate) struct Audit {
    action: Action,
    client_audit_entry_id: UaString,
    channel_id: u32,
    session_id: NodeId,
    user: Option<String>,
    token: NodeId,
}

impl Audit {
    /// To call before the service. `None` when the request is not audited.
    pub fn begin(inner: &ServerInner, conn: &Connection, request: &ServiceRequest) -> Option<Audit> {
        if !inner.config.audit_events {
            return None;
        }
        let header: &RequestHeader = request.request_header();
        let limits = &inner.config.limits;
        // no event per operation for the requests refused as a whole: without session, anybody
        // could flood the auditors
        let refused = |n: usize, max: usize| {
            (max > 0 && n > max)
                || inner
                    .sessions
                    .find_for_request(&header.authentication_token, conn.info.channel_id)
                    .is_err()
        };
        let action = match request {
            ServiceRequest::CreateSession(r) => Action::CreateSession {
                certificate: if r.client_certificate.as_bytes().len() > MAX_AUDITED_VALUE {
                    ByteString::null()
                } else {
                    r.client_certificate.clone()
                },
                thumbprint: opcua_rs_crypto::Certificate::from_der(r.client_certificate.as_bytes())
                    .map(|c| c.thumbprint_hex())
                    .unwrap_or_default(),
            },
            ServiceRequest::ActivateSession(_) => Action::ActivateSession,
            ServiceRequest::CloseSession(_) => Action::CloseSession,
            ServiceRequest::Write(r) => {
                let nodes = r.nodes_to_write.as_deref().unwrap_or(&[]);
                if refused(nodes.len(), limits.max_nodes_per_write) {
                    return None;
                }
                let space = inner.address_space.read();
                Action::Write(
                    nodes
                        .iter()
                        .map(|w| (auditable_write(w), bounded(current_value(&space, w))))
                        .collect(),
                )
            }
            ServiceRequest::Call(r) => {
                let methods = r.methods_to_call.as_deref().unwrap_or(&[]);
                if refused(methods.len(), limits.max_nodes_per_method_call) {
                    return None;
                }
                Action::Call(methods.iter().map(auditable_call).collect())
            }
            _ => return None,
        };
        let session = inner.sessions.get(&header.authentication_token);
        Some(Audit {
            action,
            client_audit_entry_id: if header.audit_entry_id.as_str().len() > MAX_AUDITED_BYTES {
                UaString::null()
            } else {
                header.audit_entry_id.clone()
            },
            channel_id: conn.info.channel_id,
            session_id: session.as_ref().map(|s| s.session_id.clone()).unwrap_or_default(),
            user: session.and_then(|s| s.access().user_name),
            token: header.authentication_token.clone(),
        })
    }

    fn fields(&self, source_name: &str, status: StatusCode) -> EventFields {
        let good = !status.is_bad();
        EventFields::new()
            .message(format!("{source_name}: {status}").as_str())
            .source_name(source_name)
            .severity(if good { 100 } else { 500 })
            .set("ActionTimeStamp", DateTime::now())
            .set("Status", good)
            .set("ClientAuditEntryId", self.client_audit_entry_id.clone())
            .set("ClientUserId", self.user.clone())
    }

    /// To call with the response of the service: raises the events.
    pub fn finish(mut self, inner: &ServerInner, response: &ServiceResponse) {
        let result = response.service_result();
        if matches!(self.action, Action::ActivateSession) {
            // the user is known once the session is activated
            self.user = inner.sessions.get(&self.token).and_then(|s| s.access().user_name);
        }
        let server_uri = inner.config.application_uri.as_str();
        let raise = |space: &AddressSpace, source: &NodeId, ty: ObjectTypeId, fields: EventFields| {
            let source = if space.contains(source) { source } else { &SERVER };
            let fields = fields.set("ServerId", server_uri);
            if let Err(e) = space.raise_event(source, &ty.node_id(), fields) {
                tracing::debug!(error = %e, "audit event not raised");
            }
        };
        let space = inner.address_space.read();
        let channel = self.channel_id.to_string();
        match &self.action {
            Action::CreateSession {
                certificate,
                thumbprint,
            } => {
                let mut f = self
                    .fields("Session/CreateSession", result)
                    .set("SecureChannelId", channel)
                    .set("ClientCertificate", certificate.clone())
                    .set("ClientCertificateThumbprint", thumbprint.as_str());
                if let ServiceResponse::CreateSession(r) = response {
                    f = f
                        .set("SessionId", r.session_id.clone())
                        .set("RevisedSessionTimeout", r.revised_session_timeout);
                }
                raise(&space, &SERVER, ObjectTypeId::AuditCreateSessionEventType, f);
            }
            Action::ActivateSession => {
                let f = self
                    .fields("Session/ActivateSession", result)
                    .set("SecureChannelId", channel)
                    .set("SessionId", self.session_id.clone());
                raise(&space, &SERVER, ObjectTypeId::AuditActivateSessionEventType, f);
            }
            Action::CloseSession => {
                let f = self
                    .fields("Session/CloseSession", result)
                    .set("SessionId", self.session_id.clone());
                raise(&space, &SERVER, ObjectTypeId::AuditSessionEventType, f);
            }
            Action::Write(writes) => {
                let results = match response {
                    ServiceResponse::Write(r) => r.results.as_deref().unwrap_or(&[]),
                    _ => &[],
                };
                for (i, (w, old)) in writes.iter().enumerate() {
                    let status = results.get(i).copied().unwrap_or(result);
                    let f = self
                        .fields("Attribute/Write", status)
                        .set("AttributeId", w.attribute_id)
                        .set("IndexRange", w.index_range.clone())
                        .set("OldValue", old.clone())
                        .set("NewValue", w.value.value.clone().unwrap_or_default());
                    raise(&space, &w.node_id, ObjectTypeId::AuditWriteUpdateEventType, f);
                }
            }
            Action::Call(calls) => {
                let results = match response {
                    ServiceResponse::Call(r) => r.results.as_deref().unwrap_or(&[]),
                    _ => &[],
                };
                for (i, m) in calls.iter().enumerate() {
                    let status = results.get(i).map_or(result, |r| r.status_code);
                    let f = self
                        .fields("Attribute/Call", status)
                        .set("MethodId", m.method_id.clone())
                        .set("StatusCodeId", status)
                        .set("InputArguments", m.input_arguments.clone().unwrap_or_default());
                    raise(&space, &m.object_id, ObjectTypeId::AuditUpdateMethodEventType, f);
                }
            }
        }
    }
}

/// ByteString arguments above this size (chunks of files) are not kept in the events.
const MAX_AUDITED_BYTES: usize = 4096;
/// Encoded size of the values kept in the events, larger ones are left null: the events wait in
/// queues and in the event history.
const MAX_AUDITED_VALUE: usize = 64 * 1024;

fn bounded(v: Variant) -> Variant {
    if v.byte_len() > MAX_AUDITED_VALUE {
        Variant::Empty
    } else {
        v
    }
}

fn auditable_write(w: &WriteValue) -> WriteValue {
    let value = w.value.value.as_ref();
    let large = value.is_some_and(|v| v.byte_len() > MAX_AUDITED_VALUE);
    WriteValue {
        node_id: w.node_id.clone(),
        attribute_id: w.attribute_id,
        index_range: w.index_range.clone(),
        value: DataValue {
            value: value.filter(|_| !large).cloned(),
            ..Default::default()
        },
    }
}

/// The request without the private key of UpdateCertificate, which must not reach the events, and
/// without the content of files.
fn auditable_call(m: &CallMethodRequest) -> CallMethodRequest {
    let is_update = m.method_id == MethodId::ServerConfiguration_UpdateCertificate
        || m.method_id == MethodId::ServerConfigurationType_UpdateCertificate;
    let keep = |(i, v): (usize, &Variant)| match v {
        Variant::ByteString(b) if b.as_bytes().len() > MAX_AUDITED_BYTES => ByteString::null().into(),
        // certificate and issuers come before the private key format
        _ if is_update && i > 4 => Variant::Empty,
        _ if v.byte_len() > MAX_AUDITED_VALUE => Variant::Empty,
        _ => v.clone(),
    };
    CallMethodRequest {
        object_id: m.object_id.clone(),
        method_id: m.method_id.clone(),
        input_arguments: m
            .input_arguments
            .as_ref()
            .map(|args| args.iter().enumerate().map(keep).collect()),
    }
}

fn current_value(space: &AddressSpace, w: &WriteValue) -> Variant {
    let Ok(attribute) = AttributeId::try_from(w.attribute_id) else {
        return Variant::Empty;
    };
    space
        .read(
            &w.node_id,
            attribute,
            None,
            &QualifiedName::null(),
            TimestampsToReturn::Neither,
            0.0,
            &AccessContext::admin(),
        )
        .value
        .unwrap_or_default()
}
