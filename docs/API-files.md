# Files and push certificate management

Ports of node-opcua-file-transfer (OPC 10000-20 FileType) and node-opcua-server-configuration
(OPC 10000-12 §7). Server side: `opcua_rs_server::files` and `opcua_rs_server::push`; client side:
`ClientFile`, `PushCertificateManagement` and `TrustListFile` of `opcua_rs_client`.
Examples: `crates/opcua-rs/examples/files_server.rs` and `files_client.rs`.

## Files served by the server

```rust
use opcua_rs_server::files::{FileOptions, FileAccess, LocalFile, MemoryFile, install_file};

let file = install_file(&mut space, FileOptions {
    browse_name: QualifiedName::new(ns, "Recipe"),
    organized_by: Some(ObjectId::ObjectsFolder.into()),
    mime_type: Some("application/json".into()),
    writable: true,
    ..Default::default()
}, LocalFile::new("/var/lib/my-server/recipe.json"))?;

let mut updates = file.updates();          // tokio watch: a client closed the file after writing it
file.refresh();                            // the application changed the content: read size and time again
```

`bind_file` does the same on a FileType object loaded from a nodeset. The content is a
`FileBackend`: `LocalFile`, `MemoryFile`, or an implementation of the application.

**The application chooses the path.** Nothing sent by a client is ever part of a path; there is no
FileDirectoryType nor TemporaryFileTransferType (see Limitations).

| `FileOptions` | default | |
|---|---|---|
| `writable` | `false` | else Open for writing: `BadNotWritable` |
| `read_access` | `Authenticated` | `Everyone`, `Authenticated` or `Roles(..)`: `BadUserAccessDenied` |
| `write_access` | ConfigureAdmin, SecurityAdmin | also decides `UserWritable`, computed for each user |
| `require_encryption` | `false` | `BadSecurityModeInsufficient` |
| `max_file_size` | 16 MiB | Write past it: `BadRequestTooLarge`, nothing written |
| `max_byte_string_length` | 1 MiB | a larger Read is shortened (`MaxByteStringLength`) |
| `max_open_handles` | 16 | all sessions together: `BadResourceUnavailable` |
| `activity_timeout` | 5 min | a handle that is not used is closed |

The RolePermissions and AccessRestrictions of the object and its methods apply too, and the access is
checked again at each Read and Write: a revoked role stops a transfer.

### Rules (OPC 10000-20 §4.2)

* Open: `1` read, `2` write, `3` both, `+4` erase the content, `+8` start at the end. Other bits,
  neither read nor write, or erase / append without write: `BadInvalidArgument`.
* Many readers, or one writer: `BadNotReadable`, `BadNotWritable`. A refused Open erases nothing.
* A handle belongs to **the session and the user** that opened it. It is closed when the session
  ends, when another user activates the session, or when the session moves to a less protected
  channel. Used from another session: `BadInvalidArgument`, as for a handle that does not exist.
* Read or Write not allowed by the mode: `BadInvalidState`. Read needs a positive length and returns
  nothing at the end; SetPosition past the end goes to the end.
* `LocalFile` writes in place, as node-opcua: an interrupted upload leaves a partial file. Close
  calls `fsync`. Only regular files are opened.
* The methods run on the blocking thread pool, without the address space lock. `Size` and
  `LastModifiedTime` come from memory: call `refresh` after changing the content.

### Lifetime of what a method opens

`MethodContext::session` gives a `SessionScope` to the method handlers of the application: register a
`SessionListener` to release what a client opened when its session or its user changes.

## Client: `ClientFile`

```rust
let mut file = ClientFile::new(&session, node_id).await?;
let content = file.read_all(1024 * 1024).await?;   // BadResponseTooLarge above the limit
file.write_all(b"...").await?;                      // erases, writes in chunks, closes
file.open(FileMode::WriteAppend).await?;            // Read, Write, ReadWrite, WriteEraseExisting, WriteAppend
file.write(b"more").await?;                         // read, position, set_position, size
file.close().await?;
```

## Push certificate management

```rust
Server::builder()
    .pki_dir("./pki")                                                // required: own certificates there
    .security(SecurityPolicy::Basic256Sha256, MessageSecurityMode::SignAndEncrypt)  // required
    .role_mapping(WellKnownRole::SecurityAdmin, IdentityCriteria::UserName("gds".into()))
    .audit_events(true)
    .push_certificate_management(PushCertificateOptions::default())  // default: off
```

| node-opcua | opcua-rs |
|---|---|
| `installPushCertificateManagementOnServer(server)` | `.push_certificate_management(options)` |
| `new ClientPushCertificateManagement(session)` | `PushCertificateManagement::new(&session)` |
| `createSigningRequest(group, type, subject, regenerate, nonce)` | `create_signing_request(&type, subject, new_key)` (nonce generated) |
| `updateCertificate(group, type, certificate, issuers, format, key)` | `update_certificate(&type, &certificate, &issuers, key)` |
| `applyChanges()`, `getRejectedList()`, `getCertificates()` | `apply_changes()`, `rejected_list()`, `certificates()` |
| `getApplicationGroup().getTrustList()` | `trust_list()` → `TrustListFile` |
| `readTrustedCertificateListWithMasks`, `writeTrustedCertificateList` | `read(masks)`, `write(&list)` |
| `addCertificate`, `removeCertificate` | `add_certificate`, `remove_certificate` |

Every method checks, at each call: SignAndEncrypt channel (`BadSecurityModeInsufficient`), then
SecurityAdmin role (`BadUserAccessDenied`).

* **Transactions.** Opening the trust list for writing, CloseAndUpdate and UpdateCertificate start or
  continue the transaction of the session, and return ApplyChangesRequired = true. The other
  sessions get `BadTransactionPending` until ApplyChanges, CancelChanges, the end of the session, a
  change of its user, or `transaction_timeout` (10 min) without call. AddCertificate and
  RemoveCertificate are applied at once, and refused during a transaction.
* **TrustList.** Open with Read, or Write + EraseExisting only (`BadNotSupported`); readers get a
  snapshot of the list in use. CloseAndUpdate replaces the lists selected by `SpecifiedLists` and
  keeps the others. Each certificate must verify up to a self-signed one present in the list,
  issuers must be CAs, CRLs must parse. At most `max_trust_list_size` (1 MiB) in total:
  `BadRequestTooLarge`. AddCertificate only takes trusted certificates; RemoveCertificate removes the
  CRLs of a removed CA, and refuses an issuer still needed (`BadCertificateChainIncomplete`).
* **CreateSigningRequest.** Same application URI, DNS names and addresses as the current certificate.
  A new key (nonce of 32 bytes or more required, checked but not used: keys come from the system
  generator) is kept in the PKI folder, as protected as the current one, until its certificate comes.
* **UpdateCertificate.** One certificate per key type (`RsaSha256`, `EccNistP256`, `EccNistP384`
  ApplicationCertificateType, those the endpoints use). Private key: `PEM` only, or the one of the
  last signing request, or the current one. The certificate must match the key and the application
  URI, be valid now, be usable by every endpoint, and be self-signed or issued by a CA of the trust
  list (`IssuerCertificates` is ignored, as the specification requires: put the issuers in the trust
  list first, in the same transaction). A missing CRL is only logged.
* **ApplyChanges.** Everything is checked again, written, then used; on error, what was written is
  undone and the transaction is over. New channels use the new certificate at once. After
  `apply_delay` (500 ms), the server closes the channels opened with a replaced certificate (the
  sessions stay: clients reconnect) and the channels **and sessions** of the clients that are not
  trusted any more. No restart.
* **Lockout.** With `prevent_lockout` (default), ApplyChanges and RemoveCertificate refuse
  (`BadCertificateUntrusted`) a trust list that would refuse the client applying it. A server
  certificate that is expired or not usable by an endpoint is always refused.
* **Files.** Each file is replaced atomically. A certificate and its key are written next to the
  current ones, then renamed; an interrupted replacement is finished at the next start.
* **Audit.** `TrustListUpdatedAuditEventType` and `CertificateUpdatedAuditEventType` after a change.
  The private key given to UpdateCertificate is removed from the method events.

The certificates in use: `ServerHandle::current_certificate()` (`certificate()` is the one at startup).

With `auto_accept_unknown` a removed certificate is accepted again at the next connection: development
only.

## Interoperability

`tests/interop/scenarios/files/run.mjs` with node-opcua 2.197.1 (both directions): node-opcua `ClientFile` and
`ClientPushCertificateManagement` on `files_server`; `files_client` on a node-opcua server with
`installFileType` and `installPushCertificateManagementOnServer`.

## Limitations

* No FileDirectoryType, no TemporaryFileTransferType: clients would create, name and delete files.
* Only the DefaultApplicationGroup. No `PFX` keys, DeleteCertificate, CreateSelfSignedCertificate,
  ResetToServerDefaults, TransactionDiagnostics, ConfigurationFile, certificate expiration alarms:
  absent from the address space when push management is enabled.
* The trust store of X.509 **users** belongs to the application (`X509UserStore`) and is not managed.
* The servers send their certificate without its chain: the clients need the intermediate CAs.
* A subject with two values of the same type (two OU) keeps the last one in a signing request.
