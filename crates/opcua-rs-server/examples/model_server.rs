//! Interoperability server for the information model features: ECC endpoints, node
//! management, roles, diagnostics, custom structures. Used by
//! `tests/interop/scenarios/model/run.mjs`; not a configuration to copy (it accepts every
//! client certificate and its passwords come from the environment).
//!
//! ```text
//! MODEL_PASSWORD=... cargo run -p opcua-rs-server --example model_server -- <port> <pki folder>
//! ```
//!
//! Users `user1` (no particular role), `operator` (Operator), `engineer` (ConfigureAdmin) and
//! `admin` (administrator), all with `MODEL_PASSWORD`. Namespace `urn:opcua-rs:model`:
//! `s=OperatorOnly`, `s=EncryptedOnly` (Double), `s=Origin` (custom structure `Point`).

use std::error::Error;

use opcua_rs_address_space::{VariableOptions, VariableValue, load_nodeset_xml};
use opcua_rs_server::{
    IdentityCriteria, MessageSecurityMode, PkiOptions, SecurityPolicy, Server, UserStore, WellKnownRole,
    hash_password,
};
use opcua_rs_types::{
    AccessLevelType, AccessRestrictionType, DataTypeId, DataValue, NodeId, ObjectId, PermissionType,
    RolePermissionType,
};

const NODESET: &str = r#"<UANodeSet xmlns="http://opcfoundation.org/UA/2011/03/UANodeSet.xsd">
  <NamespaceUris><Uri>urn:opcua-rs:model</Uri></NamespaceUris>
  <UADataType NodeId="ns=1;i=1" BrowseName="1:Point">
    <DisplayName>Point</DisplayName>
    <References>
      <Reference ReferenceType="i=45" IsForward="false">i=22</Reference>
      <Reference ReferenceType="i=38">ns=1;i=2</Reference>
    </References>
    <Definition Name="1:Point">
      <Field Name="X" DataType="i=11"/><Field Name="Y" DataType="i=11"/><Field Name="Label" DataType="i=12"/>
    </Definition>
  </UADataType>
  <UAObject NodeId="ns=1;i=2" BrowseName="Default Binary" SymbolicName="DefaultBinary">
    <DisplayName>Default Binary</DisplayName>
    <References>
      <Reference ReferenceType="i=38" IsForward="false">ns=1;i=1</Reference>
      <Reference ReferenceType="i=40">i=76</Reference>
    </References>
  </UAObject>
  <UAVariable NodeId="ns=1;s=Origin" BrowseName="1:Origin" DataType="ns=1;i=1" AccessLevel="3" UserAccessLevel="3">
    <DisplayName>Origin</DisplayName>
    <References>
      <Reference ReferenceType="i=35" IsForward="false">i=85</Reference>
      <Reference ReferenceType="i=40">i=63</Reference>
    </References>
  </UAVariable>
</UANodeSet>"#;

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();
    let mut args = std::env::args().skip(1);
    let port: u16 = args.next().ok_or("missing port")?.parse()?;
    let pki = args.next().ok_or("missing PKI folder")?;
    let password = hash_password(&std::env::var("MODEL_PASSWORD")?)?;
    let mut users = UserStore::new();
    for name in ["user1", "operator", "engineer", "admin"] {
        users.add_user_hash(name, password.clone(), name == "admin");
    }
    let role = |r: WellKnownRole, user: &str| (r, IdentityCriteria::UserName(user.into()));
    let (operator, engineer) = (
        role(WellKnownRole::Operator, "operator"),
        role(WellKnownRole::ConfigureAdmin, "engineer"),
    );
    let sign = MessageSecurityMode::Sign;
    let encrypt = MessageSecurityMode::SignAndEncrypt;
    let server = Server::builder()
        .application_name("opcua-rs model server")
        .application_uri("urn:opcua-rs:model-server")
        .endpoint_url(format!("opc.tcp://127.0.0.1:{port}/UA/Model"))
        .advertised_host("localhost")
        .security(SecurityPolicy::None, MessageSecurityMode::None)
        .security(SecurityPolicy::Basic256Sha256, encrypt)
        .security(SecurityPolicy::EccNistP256, sign)
        .security(SecurityPolicy::EccNistP256, encrypt)
        .pki_dir(pki)
        .pki_options(PkiOptions {
            auto_accept_unknown: true,
            ..Default::default()
        })
        .allow_anonymous(true)
        .users(users)
        .role_mapping(operator.0, operator.1)
        .role_mapping(engineer.0, engineer.1)
        .role_management(true)
        .session_diagnostics_objects(true)
        .node_management(true)
        .build()?;
    {
        let mut space = server.address_space().write();
        load_nodeset_xml(&mut space, NODESET)?;
        let ns = space.namespace_index("urn:opcua-rs:model").ok_or("namespace")?;
        for name in ["OperatorOnly", "EncryptedOnly"] {
            space.namespace(ns).add_variable(VariableOptions {
                node_id: Some(NodeId::string(ns, name)),
                browse_name: name.into(),
                organized_by: Some(ObjectId::ObjectsFolder.into()),
                data_type: DataTypeId::Double.into(),
                access_level: AccessLevelType::CURRENT_READ | AccessLevelType::CURRENT_WRITE,
                value: VariableValue::Static(DataValue::new_now(1.5f64)),
                ..Default::default()
            })?;
        }
        space.set_role_permissions(
            &NodeId::string(ns, "OperatorOnly"),
            Some(vec![RolePermissionType {
                role_id: WellKnownRole::Operator.node_id(),
                permissions: PermissionType::BROWSE
                    | PermissionType::READ
                    | PermissionType::WRITE
                    | PermissionType::READ_ROLE_PERMISSIONS,
            }]),
        )?;
        space.set_access_restrictions(
            &NodeId::string(ns, "EncryptedOnly"),
            Some(AccessRestrictionType::SIGNING_REQUIRED | AccessRestrictionType::ENCRYPTION_REQUIRED),
        )?;
    }
    let handle = server.start().await?;
    println!("READY {}", handle.endpoint_url());
    tokio::signal::ctrl_c().await?;
    handle.shutdown().await;
    Ok(())
}
