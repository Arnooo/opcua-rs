//! Files served to the clients: FileType objects (OPC 10000-20, port of
//! node-opcua-file-transfer).
//!
//! The application installs each file with [`install_file`], choosing its content with a
//! [`FileBackend`]: a [`LocalFile`] or a [`MemoryFile`]. A client reaches the installed objects
//! only; it can never name a path of the server.
//!
//! ```no_run
//! use opcua_rs_server::files::{FileOptions, LocalFile, install_file};
//! # fn example(server: &opcua_rs_server::Server) -> Result<(), Box<dyn std::error::Error>> {
//! let mut space = server.address_space().write();
//! let ns = space.register_namespace("urn:my");
//! install_file(
//!     &mut space,
//!     FileOptions {
//!         browse_name: opcua_rs_types::QualifiedName::new(ns, "Recipe"),
//!         organized_by: Some(opcua_rs_types::ObjectId::ObjectsFolder.into()),
//!         mime_type: Some("application/json".into()),
//!         writable: true, // by ConfigureAdmin and SecurityAdmin, see `write_access`
//!         ..Default::default()
//!     },
//!     LocalFile::new("/var/lib/my-server/recipe.json"),
//! )?;
//! # Ok(()) }
//! ```
//!
//! * A handle belongs to the session that opened it, and to its user: it is closed when the
//!   session ends or when another user activates it.
//! * Many readers, or one writer.
//! * The methods run on the blocking thread pool, outside of the address space lock.

mod backend;
mod state;

use std::sync::Arc;
use std::time::Duration;

use opcua_rs_address_space::{AddressSpace, AddressSpaceError, InstantiateOptions, MethodContext};
use opcua_rs_types::{DataValue, DateTime, NodeId, ObjectTypeId, QualifiedName, StatusCode, Variant};
use tokio::sync::watch;

pub use backend::{FileBackend, FileStream, LocalFile, MemoryFile, OpenMode};
pub use state::FileAccess;
pub(crate) use state::{FileRules, FileState};

/// Options of [`install_file`] and [`bind_file`].
#[derive(Debug, Clone)]
pub struct FileOptions {
    /// Browse name of the object (required by [`install_file`]).
    pub browse_name: QualifiedName,
    /// NodeId of the object (default: generated in the namespace of the browse name).
    pub node_id: Option<NodeId>,
    /// Parent referencing the object with `Organizes`.
    pub organized_by: Option<NodeId>,
    /// Parent referencing the object with `HasComponent`.
    pub component_of: Option<NodeId>,
    /// MimeType property.
    pub mime_type: Option<String>,
    /// Clients may write the file (default `false`).
    pub writable: bool,
    /// Who may read (default: authenticated users).
    pub read_access: FileAccess,
    /// Who may write a `writable` file (default: ConfigureAdmin and SecurityAdmin).
    pub write_access: FileAccess,
    /// Refuse the channels that are not SignAndEncrypt, `BadSecurityModeInsufficient`
    /// (default `false`).
    pub require_encryption: bool,
    /// Largest size a client may give to the file (default 16 MiB).
    pub max_file_size: u64,
    /// Largest ByteString returned by Read, in the MaxByteStringLength property
    /// (default 1 MiB).
    pub max_byte_string_length: u32,
    /// Handles open at the same time, all sessions together (default 16).
    pub max_open_handles: usize,
    /// A handle not used for this long is closed (default 5 min): a forgotten handle would
    /// prevent every other client from writing.
    pub activity_timeout: Option<Duration>,
}

impl Default for FileOptions {
    fn default() -> Self {
        Self {
            browse_name: QualifiedName::null(),
            node_id: None,
            organized_by: None,
            component_of: None,
            mime_type: None,
            writable: false,
            read_access: FileAccess::Authenticated,
            write_access: FileAccess::administrators(),
            require_encryption: false,
            max_file_size: 16 * 1024 * 1024,
            max_byte_string_length: 1024 * 1024,
            max_open_handles: 16,
            activity_timeout: Some(Duration::from_secs(300)),
        }
    }
}

/// An installed file.
#[derive(Clone)]
pub struct FileNode {
    node_id: NodeId,
    state: Arc<FileState>,
    backend: Arc<dyn FileBackend>,
}

impl std::fmt::Debug for FileNode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileNode")
            .field("node_id", &self.node_id)
            .finish_non_exhaustive()
    }
}

impl FileNode {
    /// The FileType object.
    pub fn node_id(&self) -> &NodeId {
        &self.node_id
    }

    /// Handles currently open.
    pub fn open_count(&self) -> usize {
        self.state.open_count()
    }

    /// Closes the handles of all the clients.
    pub fn close_all(&self) {
        self.state.close_all();
    }

    /// Reads the size and modification time again, after the application changed the content.
    /// (They are not read from the disk each time a client reads the properties.) Blocking.
    pub fn refresh(&self) {
        match self.backend.size() {
            Ok(size) => self.state.set_size(size),
            Err(e) => tracing::warn!(error = %e, "size of a file not available"),
        }
        self.state
            .set_last_modified(self.backend.last_modified().map(DateTime::from));
    }

    /// Notified each time a client closes the file after writing it.
    pub fn updates(&self) -> watch::Receiver<u64> {
        self.state.updates.subscribe()
    }
}

/// Creates a FileType object serving `backend`.
pub fn install_file(
    space: &mut AddressSpace,
    options: FileOptions,
    backend: impl FileBackend,
) -> Result<FileNode, AddressSpaceError> {
    let mut optionals = vec!["MaxByteStringLength".to_owned(), "LastModifiedTime".to_owned()];
    if options.mime_type.is_some() {
        optionals.push("MimeType".into());
    }
    let id = space.instantiate_object(
        &ObjectTypeId::FileType.into(),
        InstantiateOptions {
            browse_name: options.browse_name.clone(),
            node_id: options.node_id.clone(),
            namespace: options
                .node_id
                .is_none()
                .then_some(options.browse_name.namespace_index),
            organized_by: options.organized_by.clone(),
            component_of: options.component_of.clone(),
            optionals,
            ..Default::default()
        },
    )?;
    let bound = bind_file(space, &id, options, backend);
    if bound.is_err() {
        let _ = space.delete_node_recursive(&id);
    }
    bound
}

/// Serves `backend` through an existing FileType object (loaded from a nodeset). The browse name,
/// NodeId and parents of `options` are ignored.
pub fn bind_file(
    space: &mut AddressSpace,
    object: &NodeId,
    options: FileOptions,
    backend: impl FileBackend,
) -> Result<FileNode, AddressSpaceError> {
    let state = FileState::new(FileRules {
        writable: options.writable,
        read_access: options.read_access,
        write_access: options.write_access,
        require_encryption: options.require_encryption,
        max_file_size: options.max_file_size,
        max_byte_string_length: options.max_byte_string_length.max(1),
        max_open_handles: options.max_open_handles,
        activity_timeout: options.activity_timeout,
    });
    let backend: Arc<dyn FileBackend> = Arc::new(backend);
    let node = FileNode {
        node_id: object.clone(),
        state: state.clone(),
        backend: backend.clone(),
    };
    node.refresh();
    bind_properties(space, object, &state)?;
    if let (Some(mime), Some(id)) = (options.mime_type, child(space, object, "MimeType")) {
        space.set_value(&id, DataValue::new(mime.as_str()));
    }
    let opened = state.clone();
    bind_method(space, object, "Open", move |ctx, args| {
        let [Variant::Byte(bits)] = args.as_slice() else {
            return Err(StatusCode::BAD_INVALID_ARGUMENT);
        };
        let mode = OpenMode::from_bits(*bits).ok_or(StatusCode::BAD_INVALID_ARGUMENT)?;
        let handle = opened.open(ctx, mode, || {
            backend.open(mode).map_err(|e| {
                tracing::warn!(error = %e, "file open failed");
                match e.kind() {
                    std::io::ErrorKind::NotFound => StatusCode::BAD_NOT_FOUND,
                    std::io::ErrorKind::PermissionDenied if mode.write => StatusCode::BAD_NOT_WRITABLE,
                    std::io::ErrorKind::PermissionDenied => StatusCode::BAD_NOT_READABLE,
                    _ => StatusCode::BAD_UNEXPECTED_ERROR,
                }
            })
        })?;
        Ok(vec![Variant::UInt32(handle)])
    })?;
    let closed = state.clone();
    bind_method(space, object, "Close", move |ctx, args| match args.as_slice() {
        [Variant::UInt32(handle)] => closed.close(ctx, *handle).map(|()| vec![]),
        _ => Err(StatusCode::BAD_INVALID_ARGUMENT),
    })?;
    bind_transfer_methods(space, object, &state)?;
    Ok(node)
}

/// The child `name` (namespace 0) of `object`.
pub(crate) fn child(space: &AddressSpace, object: &NodeId, name: &str) -> Option<NodeId> {
    space.find_child(object, &QualifiedName::new(0, name)).cloned()
}

pub(crate) fn require_child(
    space: &AddressSpace,
    object: &NodeId,
    name: &str,
) -> Result<NodeId, AddressSpaceError> {
    child(space, object, name)
        .ok_or_else(|| AddressSpaceError::InvalidArgument(format!("{object} has no {name}")))
}

/// Binds the method `name` of `object`.
pub(crate) fn bind_method(
    space: &mut AddressSpace,
    object: &NodeId,
    name: &str,
    f: impl Fn(&MethodContext, Vec<Variant>) -> Result<Vec<Variant>, StatusCode> + Send + Sync + 'static,
) -> Result<(), AddressSpaceError> {
    let id = require_child(space, object, name)?;
    space.bind_method(&id, Arc::new(f))
}

/// Size, Writable, UserWritable, OpenCount and the optional properties.
pub(crate) fn bind_properties(
    space: &mut AddressSpace,
    object: &NodeId,
    state: &Arc<FileState>,
) -> Result<(), AddressSpaceError> {
    let id = require_child(space, object, "OpenCount")?;
    let s = state.clone();
    let count = move || DataValue::new(u16::try_from(s.open_count()).unwrap_or(u16::MAX));
    space.bind_variable(&id, Arc::new(count), None)?;
    let id = require_child(space, object, "Size")?;
    let s = state.clone();
    space.bind_variable(&id, Arc::new(move || DataValue::new(s.size())), None)?;
    let id = require_child(space, object, "Writable")?;
    space.set_value(&id, DataValue::new(state.rules.writable));
    let id = require_child(space, object, "UserWritable")?;
    space.set_value(&id, DataValue::new(false));
    let s = state.clone();
    let user_writable = move |ctx: &_| DataValue::new(s.rules.user_writable(ctx));
    space.bind_user_value(&id, Arc::new(user_writable))?;
    if let Some(id) = child(space, object, "MaxByteStringLength") {
        space.set_value(&id, DataValue::new(state.rules.max_byte_string_length));
    }
    if let Some(id) = child(space, object, "LastModifiedTime") {
        let s = state.clone();
        let modified = move || DataValue::new(s.last_modified().unwrap_or(DateTime::MIN));
        space.bind_variable(&id, Arc::new(modified), None)?;
    }
    Ok(())
}

/// Read, Write, GetPosition, SetPosition.
pub(crate) fn bind_transfer_methods(
    space: &mut AddressSpace,
    object: &NodeId,
    state: &Arc<FileState>,
) -> Result<(), AddressSpaceError> {
    const INVALID: StatusCode = StatusCode::BAD_INVALID_ARGUMENT;
    let s = state.clone();
    bind_method(space, object, "Read", move |ctx, args| match args.as_slice() {
        [Variant::UInt32(handle), Variant::Int32(length)] => {
            let data = s.read(ctx, *handle, *length)?;
            Ok(vec![Variant::ByteString(data)])
        }
        _ => Err(INVALID),
    })?;
    let s = state.clone();
    bind_method(space, object, "Write", move |ctx, args| match args.as_slice() {
        [Variant::UInt32(handle), Variant::ByteString(data)] => {
            s.write(ctx, *handle, data.as_bytes()).map(|()| vec![])
        }
        _ => Err(INVALID),
    })?;
    let s = state.clone();
    bind_method(space, object, "GetPosition", move |ctx, args| {
        match args.as_slice() {
            [Variant::UInt32(handle)] => Ok(vec![Variant::UInt64(s.position(ctx, *handle)?)]),
            _ => Err(INVALID),
        }
    })?;
    let s = state.clone();
    bind_method(space, object, "SetPosition", move |ctx, args| {
        match args.as_slice() {
            [Variant::UInt32(handle), Variant::UInt64(position)] => {
                s.set_position(ctx, *handle, *position).map(|()| vec![])
            }
            _ => Err(INVALID),
        }
    })
}
