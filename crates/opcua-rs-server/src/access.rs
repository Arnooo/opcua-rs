//! Access context of the sessions: roles (identity mapping of the RoleSet, configuration,
//! authenticator) and protection of the secure channel, refreshed when either changes.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use opcua_rs_address_space::{
    AccessContext, AddressSpace, AddressSpaceError, ChannelProtection, IdentityCriteria, RoleClaims,
    WellKnownRole,
};
use opcua_rs_secure_channel::{ChannelInfo, MessageSecurityMode, security_mode_to_wire};
use opcua_rs_types::NodeId;
use parking_lot::RwLock;

use crate::auth::SessionIdentity;
use crate::config::ServerConfig;
use crate::server::ServerInner;
use crate::session::Session;

/// Protection given by a security mode.
pub(crate) fn protection(mode: MessageSecurityMode) -> ChannelProtection {
    ChannelProtection {
        signed: mode != MessageSecurityMode::None,
        encrypted: mode == MessageSecurityMode::SignAndEncrypt,
    }
}

/// `true` when `new` protects less than `old`.
pub(crate) fn is_weaker(new: Option<ChannelProtection>, old: Option<ChannelProtection>) -> bool {
    let get = |p: Option<ChannelProtection>| p.map_or((true, true), |p| (p.signed, p.encrypted));
    let ((ns, ne), (os, oe)) = (get(new), get(old));
    (os && !ns) || (oe && !ne)
}

/// What the server knows about a session for the role mapping. Only authenticated facts are
/// used: the application URI comes from the verified certificate of a secure channel (never
/// from the ClientDescription), the endpoint is the one of the server for the policy and mode
/// of the channel (never the URL sent by the client).
pub(crate) fn role_claims(
    inner: &ServerInner,
    identity: &SessionIdentity,
    subject: Option<String>,
    info: &ChannelInfo,
) -> RoleClaims {
    let mut identities = match identity {
        SessionIdentity::Anonymous => vec![IdentityCriteria::Anonymous],
        SessionIdentity::UserName(u) => vec![
            IdentityCriteria::AuthenticatedUser,
            IdentityCriteria::UserName(u.name.clone()),
        ],
        SessionIdentity::Certificate(u, thumbprint) => {
            let hex: String = thumbprint.iter().map(|b| format!("{b:02x}")).collect();
            vec![
                IdentityCriteria::AuthenticatedUser,
                IdentityCriteria::UserName(u.name.clone()),
                IdentityCriteria::Thumbprint(hex),
            ]
        }
    };
    identities.extend(subject.map(IdentityCriteria::X509Subject));
    let application_uri = info
        .remote_certificate
        .as_ref()
        .filter(|_| !info.policy.is_none())
        .and_then(|c| c.application_uri())
        .map(str::to_owned);
    if let Some(uri) = &application_uri {
        identities.push(IdentityCriteria::Application(uri.clone()));
        // with auto_accept_unknown nobody decided to trust the client
        if !inner.config.pki_options.auto_accept_unknown {
            identities.push(IdentityCriteria::TrustedApplication);
        }
    }
    RoleClaims {
        identities,
        application_uri,
        endpoint_url: inner
            .endpoint_for(info.policy, info.mode)
            .map(|e| e.endpoint_url.as_str().to_owned()),
        security_mode: Some(security_mode_to_wire(info.mode)),
        security_policy_uri: Some(info.policy.uri().to_owned()),
    }
}

/// The access context of a session.
pub(crate) fn access_context(
    space: &AddressSpace,
    identity: &SessionIdentity,
    claims: &RoleClaims,
    extra_roles: &[NodeId],
    mode: MessageSecurityMode,
) -> AccessContext {
    let mut roles = space.roles_for_session(claims);
    let mut add = |r: NodeId| {
        if !roles.contains(&r) {
            roles.push(r);
        }
    };
    extra_roles.iter().cloned().for_each(&mut add);
    let ctx = identity.access_context();
    if ctx.user_is_admin {
        add(WellKnownRole::SecurityAdmin.node_id());
        add(WellKnownRole::ConfigureAdmin.node_id());
    }
    ctx.with_roles(roles).with_channel(protection(mode))
}

/// Resolves the roles of the open sessions again after a change of the role configuration
/// (AddIdentity, RemoveIdentity, RemoveRole...): a revoked role stops applying to the current
/// sessions and their subscriptions. Cheap when nothing changed.
pub(crate) fn refresh_roles(inner: &ServerInner) {
    let changed: Vec<(Arc<Session>, AccessContext)> = {
        let space = inner.address_space.read();
        let revision = space.role_revision();
        if inner.role_revision.swap(revision, Ordering::AcqRel) == revision {
            return;
        }
        inner
            .sessions
            .all()
            .into_iter()
            .filter_map(|session| {
                let ctx = {
                    let mut st = session.state.lock();
                    let identity = st.identity.as_ref().filter(|_| st.activated)?;
                    let ctx = access_context(&space, identity, &st.role_claims, &st.extra_roles, st.mode);
                    if ctx == st.access {
                        return None;
                    }
                    st.access = ctx.clone();
                    ctx
                };
                Some((session, ctx))
            })
            .collect()
    };
    for (session, ctx) in changed {
        tracing::info!(session = %session.session_id, "session roles changed");
        for sub in session.subscriptions.all() {
            sub.set_access(&inner.env, ctx.clone(), false);
        }
    }
}

/// Applies the role configuration to a new address space.
pub(crate) fn configure(
    space: &Arc<RwLock<AddressSpace>>,
    config: &ServerConfig,
) -> Result<(), AddressSpaceError> {
    {
        let mut s = space.write();
        for (role, criteria) in &config.role_mappings {
            s.add_role_identity(role, criteria.to_rule())?;
        }
        if config.enforce_standard_role_permissions {
            s.set_enforce_standard_role_permissions(true);
            // the standard RolePermissions list Anonymous alone for what every session may do
            // (Part 18 §4.3: the default mapping of Anonymous includes authenticated users)
            s.add_role_identity(
                &WellKnownRole::Anonymous.node_id(),
                IdentityCriteria::AuthenticatedUser.to_rule(),
            )?;
        }
    }
    if config.role_management {
        AddressSpace::bind_role_methods(space)?;
    }
    Ok(())
}
