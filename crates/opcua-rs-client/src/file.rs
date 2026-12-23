//! Files of a server: [`ClientFile`], the client side of FileType objects (OPC 10000-20, port of
//! the client of node-opcua-file-transfer).

use opcua_rs_types::{BrowsePath, ByteString, NodeId, StatusCode, Variant};

use crate::error::{ClientError, ClientResult};
use crate::path::make_browse_path;
use crate::session::Session;

/// Bytes per Read or Write when the server does not tell its limit.
const DEFAULT_CHUNK: u32 = 64 * 1024;
/// Largest chunk used, whatever the server accepts.
const MAX_CHUNK: u32 = 1024 * 1024;

/// How to open a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileMode {
    /// Read.
    Read,
    /// Write over the existing content, from its start.
    Write,
    /// Read and write.
    ReadWrite,
    /// Write an empty file: the existing content is erased.
    WriteEraseExisting,
    /// Write at the end of the file.
    WriteAppend,
}

impl FileMode {
    fn bits(self) -> u8 {
        match self {
            Self::Read => 1,
            Self::Write => 2,
            Self::ReadWrite => 3,
            Self::WriteEraseExisting => 6,
            Self::WriteAppend => 10,
        }
    }
}

/// Outputs of a method call, or its bad status.
pub(crate) async fn call(
    session: &Session,
    object: &NodeId,
    method: &NodeId,
    inputs: Vec<Variant>,
) -> ClientResult<Vec<Variant>> {
    let r = session.call(object, method, inputs).await?;
    if r.status_code.is_bad() {
        return Err(ClientError::Status(r.status_code));
    }
    Ok(r.output_arguments.unwrap_or_default())
}

pub(crate) fn unexpected<T>() -> ClientResult<T> {
    Err(ClientError::Status(StatusCode::BAD_UNEXPECTED_ERROR))
}

/// The children of `object` with these browse names (namespace 0), `None` when missing.
pub(crate) async fn children<const N: usize>(
    session: &Session,
    object: &NodeId,
    names: [&str; N],
) -> ClientResult<[Option<NodeId>; N]> {
    let paths: Vec<BrowsePath> = names
        .iter()
        .map(|n| make_browse_path(object.clone(), &format!("/{n}")))
        .collect::<Result<_, _>>()?;
    let mut results = session.translate_browse_paths(&paths).await?.into_iter();
    Ok(names.map(|_| {
        let r = results.next().filter(|r| !r.status_code.is_bad())?;
        let target = r.targets.unwrap_or_default().into_iter().next()?;
        (target.target_id.server_index == 0).then_some(target.target_id.node_id)
    }))
}

pub(crate) fn mandatory(id: Option<NodeId>) -> ClientResult<NodeId> {
    id.ok_or(ClientError::Status(StatusCode::BAD_NO_MATCH))
}

/// A FileType object of the server (node-opcua `ClientFile`).
///
/// A handle belongs to the session: it is lost when the session is recreated after a
/// disconnection, or when its user changes. Close the file when done: other clients may be waiting
/// for it.
///
/// ```no_run
/// # async fn example(session: &opcua_rs_client::Session, id: opcua_rs_types::NodeId) -> opcua_rs_client::ClientResult<()> {
/// use opcua_rs_client::{ClientFile, FileMode};
///
/// let mut file = ClientFile::new(session, id).await?;
/// let content = file.read_all(1024 * 1024).await?;     // opens and closes it
/// file.write_all(b"new content").await?;               // erases the previous content
///
/// file.open(FileMode::Read).await?;
/// file.set_position(100).await?;
/// let bytes = file.read(16).await?;
/// file.close().await?;
/// # Ok(()) }
/// ```
#[derive(Debug)]
pub struct ClientFile {
    session: Session,
    object: NodeId,
    open: NodeId,
    close: NodeId,
    read: NodeId,
    write: NodeId,
    get_position: NodeId,
    set_position: NodeId,
    size: Option<NodeId>,
    chunk: u32,
    handle: Option<u32>,
}

impl ClientFile {
    /// Finds the methods of the FileType object `object`.
    pub async fn new(session: &Session, object: NodeId) -> ClientResult<Self> {
        let names = [
            "Open",
            "Close",
            "Read",
            "Write",
            "GetPosition",
            "SetPosition",
            "Size",
            "MaxByteStringLength",
        ];
        let [open, close, read, write, get_position, set_position, size, max] =
            children(session, &object, names).await?;
        let chunk = match max {
            Some(id) => match session.read_value(&id).await?.value {
                Some(Variant::UInt32(n)) if n > 0 => n.min(MAX_CHUNK),
                _ => DEFAULT_CHUNK,
            },
            None => DEFAULT_CHUNK,
        };
        Ok(Self {
            session: session.clone(),
            object,
            open: mandatory(open)?,
            close: mandatory(close)?,
            read: mandatory(read)?,
            write: mandatory(write)?,
            get_position: mandatory(get_position)?,
            set_position: mandatory(set_position)?,
            size,
            chunk,
            handle: None,
        })
    }

    /// The FileType object.
    pub fn node_id(&self) -> &NodeId {
        &self.object
    }

    pub(crate) fn session(&self) -> &Session {
        &self.session
    }

    /// `true` between [`open`](Self::open) and [`close`](Self::close).
    pub fn is_open(&self) -> bool {
        self.handle.is_some()
    }

    fn handle(&self) -> ClientResult<u32> {
        self.handle
            .ok_or(ClientError::Status(StatusCode::BAD_INVALID_STATE))
    }

    /// Opens the file.
    pub async fn open(&mut self, mode: FileMode) -> ClientResult<()> {
        let (method, mode) = (self.open.clone(), Variant::Byte(mode.bits()));
        self.open_with(&method, mode).await
    }

    /// Opens with another method returning a handle (OpenWithMasks).
    pub(crate) async fn open_with(&mut self, method: &NodeId, argument: Variant) -> ClientResult<()> {
        if self.handle.is_some() {
            return Err(ClientError::Status(StatusCode::BAD_INVALID_STATE));
        }
        match call(&self.session, &self.object, method, vec![argument])
            .await?
            .as_slice()
        {
            [Variant::UInt32(handle)] => {
                self.handle = Some(*handle);
                Ok(())
            }
            _ => unexpected(),
        }
    }

    /// Closes the file. The handle is given up even when the server answers an error.
    pub async fn close(&mut self) -> ClientResult<()> {
        let method = self.close.clone();
        self.close_with(&method).await.map(|_| ())
    }

    /// Closes with another method taking the handle (CloseAndUpdate).
    pub(crate) async fn close_with(&mut self, method: &NodeId) -> ClientResult<Vec<Variant>> {
        let handle = self.handle()?;
        self.handle = None;
        call(&self.session, &self.object, method, vec![handle.into()]).await
    }

    /// Reads at most `length` bytes from the current position; the server may return less, and
    /// nothing at the end of the file.
    pub async fn read(&mut self, length: u32) -> ClientResult<Vec<u8>> {
        let requested = i32::try_from(length.min(self.chunk)).unwrap_or(i32::MAX);
        let args = vec![self.handle()?.into(), requested.into()];
        let mut out = call(&self.session, &self.object, &self.read, args).await?;
        match (out.pop(), out.is_empty()) {
            (Some(Variant::ByteString(b)), true) => {
                let data = b.into_inner().unwrap_or_default();
                if data.len() as u64 > u64::from(length) {
                    return unexpected();
                }
                Ok(data)
            }
            _ => unexpected(),
        }
    }

    /// Writes `data` at the current position, in several calls when it is larger than what the
    /// server accepts.
    pub async fn write(&mut self, data: &[u8]) -> ClientResult<()> {
        let handle = self.handle()?;
        let chunk = usize::try_from(self.chunk).unwrap_or(usize::MAX);
        for part in data.chunks(chunk.max(1)) {
            let args = vec![handle.into(), ByteString::from(part.to_vec()).into()];
            call(&self.session, &self.object, &self.write, args).await?;
        }
        Ok(())
    }

    /// The current position.
    pub async fn position(&self) -> ClientResult<u64> {
        let args = vec![self.handle()?.into()];
        match call(&self.session, &self.object, &self.get_position, args)
            .await?
            .as_slice()
        {
            [Variant::UInt64(p)] => Ok(*p),
            _ => unexpected(),
        }
    }

    /// Moves the position (to the end of the file when it is further).
    pub async fn set_position(&mut self, position: u64) -> ClientResult<()> {
        let args = vec![self.handle()?.into(), position.into()];
        call(&self.session, &self.object, &self.set_position, args)
            .await
            .map(|_| ())
    }

    /// The Size property.
    pub async fn size(&self) -> ClientResult<u64> {
        let id = mandatory(self.size.clone())?;
        let dv = self.session.read_value(&id).await?;
        match dv.value {
            _ if dv.status().is_bad() => Err(ClientError::Status(dv.status())),
            Some(Variant::UInt64(n)) => Ok(n),
            _ => unexpected(),
        }
    }

    /// Opens the file, reads it completely and closes it. `BadResponseTooLarge` when it holds more
    /// than `limit` bytes: the server is not trusted to tell its size.
    pub async fn read_all(&mut self, limit: usize) -> ClientResult<Vec<u8>> {
        self.open(FileMode::Read).await?;
        let content = self.read_to_end(limit).await;
        let closed = self.close().await;
        let content = content?;
        closed?;
        Ok(content)
    }

    pub(crate) async fn read_to_end(&mut self, limit: usize) -> ClientResult<Vec<u8>> {
        let mut content = Vec::new();
        loop {
            let part = self.read(self.chunk).await?;
            if part.is_empty() {
                return Ok(content);
            }
            if content.len().saturating_add(part.len()) > limit {
                return Err(ClientError::Status(StatusCode::BAD_RESPONSE_TOO_LARGE));
            }
            content.extend(part);
        }
    }

    /// Opens the file, erases its content, writes `data` and closes it.
    pub async fn write_all(&mut self, data: &[u8]) -> ClientResult<()> {
        self.open(FileMode::WriteEraseExisting).await?;
        let written = self.write(data).await;
        let closed = self.close().await;
        written?;
        closed
    }
}
