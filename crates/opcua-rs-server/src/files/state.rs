//! Open handles of one FileType object.

use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use opcua_rs_address_space::{AccessContext, MethodContext, SessionListener, SessionScope, WellKnownRole};
use opcua_rs_types::{ByteString, DateTime, NodeId, StatusCode};
use parking_lot::Mutex;
use tokio::sync::watch;

use super::backend::{FileStream, OpenMode};

/// Who may read or write a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileAccess {
    /// Every session, anonymous ones included.
    Everyone,
    /// The sessions of an authenticated user.
    Authenticated,
    /// The sessions holding one of these roles.
    Roles(Vec<NodeId>),
}

impl FileAccess {
    /// ConfigureAdmin and SecurityAdmin.
    pub fn administrators() -> Self {
        Self::Roles(vec![
            WellKnownRole::ConfigureAdmin.node_id(),
            WellKnownRole::SecurityAdmin.node_id(),
        ])
    }

    /// `true` when the caller is allowed.
    pub fn allows(&self, ctx: &AccessContext) -> bool {
        let has = |role: &NodeId| ctx.roles.as_deref().is_some_and(|r| r.contains(role));
        ctx.user_is_admin
            || match self {
                Self::Everyone => true,
                Self::Authenticated => has(&WellKnownRole::AuthenticatedUser.node_id()),
                Self::Roles(roles) => roles.iter().any(has),
            }
    }
}

/// Rules of a file.
#[derive(Debug, Clone)]
pub(crate) struct FileRules {
    pub writable: bool,
    pub read_access: FileAccess,
    pub write_access: FileAccess,
    pub require_encryption: bool,
    pub max_file_size: u64,
    pub max_byte_string_length: u32,
    pub max_open_handles: usize,
    pub activity_timeout: Option<Duration>,
}

impl FileRules {
    fn check_channel(&self, ctx: &MethodContext) -> Result<(), StatusCode> {
        // `None`: a call made by the application itself
        if self.require_encryption && ctx.channel.is_some_and(|c| !c.encrypted) {
            return Err(StatusCode::BAD_SECURITY_MODE_INSUFFICIENT);
        }
        Ok(())
    }

    fn check_read(&self, ctx: &MethodContext) -> Result<(), StatusCode> {
        self.check_channel(ctx)?;
        if self.read_access.allows(&ctx.access_context()) {
            Ok(())
        } else {
            Err(StatusCode::BAD_USER_ACCESS_DENIED)
        }
    }

    fn check_write(&self, ctx: &MethodContext) -> Result<(), StatusCode> {
        self.check_channel(ctx)?;
        if !self.write_access.allows(&ctx.access_context()) {
            Err(StatusCode::BAD_USER_ACCESS_DENIED)
        } else if !self.writable {
            Err(StatusCode::BAD_NOT_WRITABLE)
        } else {
            Ok(())
        }
    }

    /// The UserWritable property.
    pub fn user_writable(&self, ctx: &AccessContext) -> bool {
        self.writable
            && self.write_access.allows(ctx)
            && !(self.require_encryption && ctx.channel.is_some_and(|c| !c.encrypted))
    }
}

struct Open {
    /// `None` until the back end opened the file.
    stream: Option<Box<dyn FileStream>>,
    position: u64,
}

struct Handle {
    scope: SessionScope,
    mode: OpenMode,
    last_used: Mutex<Instant>,
    open: Mutex<Open>,
}

#[derive(Default)]
struct Table {
    handles: HashMap<u32, Arc<Handle>>,
    /// The handle opened for writing; alive while it is in the table or while a method still
    /// uses it.
    writer: Weak<Handle>,
}

/// An open file taken out of the table (CloseAndUpdate of a TrustList).
pub(crate) struct Taken {
    pub mode: OpenMode,
    pub stream: Box<dyn FileStream>,
}

/// The handles of a file.
pub(crate) struct FileState {
    pub rules: FileRules,
    table: Mutex<Table>,
    size: AtomicU64,
    modified: Mutex<Option<DateTime>>,
    pub updates: watch::Sender<u64>,
    myself: Weak<FileState>,
}

impl std::fmt::Debug for FileState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileState")
            .field("rules", &self.rules)
            .finish_non_exhaustive()
    }
}

impl SessionListener for FileState {
    fn session_ended(&self, scope: &SessionScope) {
        // dropped after the lock is released
        let _closed: Vec<Arc<Handle>> = {
            let mut table = self.table.lock();
            let ids: Vec<u32> = table
                .handles
                .iter()
                .filter(|(_, h)| h.scope == *scope)
                .map(|(id, _)| *id)
                .collect();
            ids.iter().filter_map(|id| table.handles.remove(id)).collect()
        };
    }
}

fn io_status(e: &io::Error, otherwise: StatusCode) -> StatusCode {
    match e.kind() {
        io::ErrorKind::NotFound => StatusCode::BAD_NOT_FOUND,
        io::ErrorKind::PermissionDenied => otherwise,
        _ => StatusCode::BAD_UNEXPECTED_ERROR,
    }
}

/// `f` failed: logged here, the client only gets a status (the message may contain a path).
fn logged(what: &'static str, otherwise: StatusCode) -> impl FnOnce(io::Error) -> StatusCode {
    move |e| {
        tracing::warn!(error = %e, "file {what} failed");
        io_status(&e, otherwise)
    }
}

impl FileState {
    pub fn new(rules: FileRules) -> Arc<Self> {
        Arc::new_cyclic(|myself| Self {
            rules,
            table: Mutex::default(),
            size: AtomicU64::new(0),
            modified: Mutex::new(None),
            updates: watch::channel(0).0,
            myself: myself.clone(),
        })
    }

    /// Size of the file, refreshed by the operations on it (a getter must not do I/O).
    pub fn size(&self) -> u64 {
        self.size.load(Ordering::Relaxed)
    }

    pub fn set_size(&self, size: u64) {
        self.size.store(size, Ordering::Relaxed);
    }

    pub fn last_modified(&self) -> Option<DateTime> {
        *self.modified.lock()
    }

    pub fn set_last_modified(&self, t: Option<DateTime>) {
        *self.modified.lock() = t;
    }

    fn purge(&self, table: &mut Table) {
        let timeout = self.rules.activity_timeout;
        table
            .handles
            .retain(|_, h| !h.scope.is_ended() && timeout.is_none_or(|t| h.last_used.lock().elapsed() <= t));
    }

    /// Number of valid handles.
    pub fn open_count(&self) -> usize {
        let mut table = self.table.lock();
        self.purge(&mut table);
        table.handles.len()
    }

    /// `true` while the file is open for writing.
    pub fn is_open_for_writing(&self) -> bool {
        let mut table = self.table.lock();
        self.purge(&mut table);
        table.writer.strong_count() > 0
    }

    /// Closes every handle.
    pub fn close_all(&self) {
        let _closed = std::mem::take(&mut self.table.lock().handles);
    }

    /// Opens the file: `open` is called once the handle is reserved.
    pub fn open(
        &self,
        ctx: &MethodContext,
        mode: OpenMode,
        open: impl FnOnce() -> Result<Box<dyn FileStream>, StatusCode>,
    ) -> Result<u32, StatusCode> {
        if mode.read {
            self.rules.check_read(ctx)?;
        }
        if mode.write {
            self.rules.check_write(ctx)?;
        }
        let scope = ctx.session.clone().ok_or(StatusCode::BAD_SESSION_ID_INVALID)?;
        let handle = Arc::new(Handle {
            scope: scope.clone(),
            mode,
            last_used: Mutex::new(Instant::now()),
            open: Mutex::new(Open {
                stream: None,
                position: 0,
            }),
        });
        let id = {
            let mut table = self.table.lock();
            self.purge(&mut table);
            if table.writer.strong_count() > 0 || (mode.write && !table.handles.is_empty()) {
                return Err(if mode.write {
                    StatusCode::BAD_NOT_WRITABLE
                } else {
                    StatusCode::BAD_NOT_READABLE
                });
            }
            if table.handles.len() >= self.rules.max_open_handles {
                return Err(StatusCode::BAD_RESOURCE_UNAVAILABLE);
            }
            let id = new_id(&table.handles)?;
            table.handles.insert(id, handle.clone());
            if mode.write {
                table.writer = Arc::downgrade(&handle);
            }
            id
        };
        let result = self.open_reserved(&scope, &handle, mode, open);
        if result.is_err() {
            self.table.lock().handles.remove(&id);
        }
        result.map(|()| id)
    }

    fn open_reserved(
        &self,
        scope: &SessionScope,
        handle: &Handle,
        mode: OpenMode,
        open: impl FnOnce() -> Result<Box<dyn FileStream>, StatusCode>,
    ) -> Result<(), StatusCode> {
        let myself: Weak<dyn SessionListener> = self.myself.clone();
        if !scope.listen(&myself) {
            return Err(StatusCode::BAD_SESSION_CLOSED);
        }
        let mut state = handle.open.lock();
        let mut stream = open()?;
        let size = stream
            .size()
            .map_err(logged("size", StatusCode::BAD_UNEXPECTED_ERROR))?;
        self.set_size(size);
        state.position = if mode.append { size } else { 0 };
        state.stream = Some(stream);
        Ok(())
    }

    /// The handle `id` of the calling session. The handle of another session is as unknown as
    /// one that does not exist.
    fn find(&self, ctx: &MethodContext, id: u32) -> Result<Arc<Handle>, StatusCode> {
        self.rules.check_channel(ctx)?;
        let mut table = self.table.lock();
        self.purge(&mut table);
        let handle = table
            .handles
            .get(&id)
            .filter(|h| ctx.session.as_ref() == Some(&h.scope))
            .cloned()
            .ok_or(StatusCode::BAD_INVALID_ARGUMENT)?;
        *handle.last_used.lock() = Instant::now();
        Ok(handle)
    }

    /// Takes the handle `id` out of the table.
    pub fn take(&self, ctx: &MethodContext, id: u32) -> Result<Taken, StatusCode> {
        let handle = self.find(ctx, id)?;
        self.table.lock().handles.remove(&id);
        let stream = handle.open.lock().stream.take();
        Ok(Taken {
            mode: handle.mode,
            stream: stream.ok_or(StatusCode::BAD_INVALID_ARGUMENT)?,
        })
    }

    /// Close.
    pub fn close(&self, ctx: &MethodContext, id: u32) -> Result<(), StatusCode> {
        let mut taken = self.take(ctx, id)?;
        if taken.mode.write {
            taken
                .stream
                .close()
                .map_err(logged("close", StatusCode::BAD_UNEXPECTED_ERROR))?;
            if let Ok(size) = taken.stream.size() {
                self.set_size(size);
            }
            self.set_last_modified(Some(DateTime::now()));
            self.updates.send_modify(|n| *n = n.wrapping_add(1));
        }
        Ok(())
    }

    /// Read.
    pub fn read(&self, ctx: &MethodContext, id: u32, length: i32) -> Result<ByteString, StatusCode> {
        let handle = self.find(ctx, id)?;
        if !handle.mode.read {
            return Err(StatusCode::BAD_INVALID_STATE);
        }
        self.rules.check_read(ctx)?;
        let length = u32::try_from(length)
            .ok()
            .filter(|l| *l > 0)
            .ok_or(StatusCode::BAD_INVALID_ARGUMENT)?;
        let mut open = handle.open.lock();
        let position = open.position;
        let stream = open.stream.as_mut().ok_or(StatusCode::BAD_INVALID_ARGUMENT)?;
        let failed = || logged("read", StatusCode::BAD_NOT_READABLE);
        let rest = stream.size().map_err(failed())?.saturating_sub(position);
        let wanted = u64::from(length.min(self.rules.max_byte_string_length)).min(rest);
        let mut data = vec![0u8; usize::try_from(wanted).unwrap_or(0)];
        let mut filled = 0usize;
        while let Some(buf) = data.get_mut(filled..).filter(|b| !b.is_empty()) {
            let at = position.saturating_add(filled as u64);
            match stream.read_at(at, buf) {
                Ok(0) => break,
                Ok(n) => filled = filled.saturating_add(n),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(failed()(e)),
            }
        }
        data.truncate(filled);
        open.position = position.saturating_add(data.len() as u64);
        Ok(ByteString::from(data))
    }

    /// Write.
    pub fn write(&self, ctx: &MethodContext, id: u32, data: &[u8]) -> Result<(), StatusCode> {
        let handle = self.find(ctx, id)?;
        if !handle.mode.write {
            return Err(StatusCode::BAD_INVALID_STATE);
        }
        self.rules.check_write(ctx)?;
        if data.is_empty() {
            return Ok(());
        }
        let mut open = handle.open.lock();
        let end = open.position.saturating_add(data.len() as u64);
        if end > self.rules.max_file_size {
            return Err(StatusCode::BAD_REQUEST_TOO_LARGE);
        }
        let position = open.position;
        let stream = open.stream.as_mut().ok_or(StatusCode::BAD_INVALID_ARGUMENT)?;
        let written = stream.write_at(position, data);
        if let Ok(size) = stream.size() {
            self.set_size(size);
        }
        written.map_err(logged("write", StatusCode::BAD_NOT_WRITABLE))?;
        open.position = end;
        Ok(())
    }

    /// GetPosition.
    pub fn position(&self, ctx: &MethodContext, id: u32) -> Result<u64, StatusCode> {
        Ok(self.find(ctx, id)?.open.lock().position)
    }

    /// SetPosition: past the end of the file, the position is the end of the file.
    pub fn set_position(&self, ctx: &MethodContext, id: u32, position: u64) -> Result<(), StatusCode> {
        let handle = self.find(ctx, id)?;
        let mut open = handle.open.lock();
        let stream = open.stream.as_mut().ok_or(StatusCode::BAD_INVALID_ARGUMENT)?;
        let size = stream
            .size()
            .map_err(logged("size", StatusCode::BAD_UNEXPECTED_ERROR))?;
        open.position = position.min(size);
        Ok(())
    }
}

/// An unused handle: not zero, and not predictable from the previous ones.
fn new_id(used: &HashMap<u32, Arc<Handle>>) -> Result<u32, StatusCode> {
    for _ in 0..100 {
        let id = opcua_rs_crypto::random_bytes(4)
            .iter()
            .fold(0u32, |id, b| (id << 8) | u32::from(*b));
        if id != 0 && !used.contains_key(&id) {
            return Ok(id);
        }
    }
    Err(StatusCode::BAD_RESOURCE_UNAVAILABLE)
}
