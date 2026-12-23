//! Storage of the files: [`FileBackend`], [`LocalFile`] and [`MemoryFile`].

use std::fs;
use std::io::{self, Read as _, Seek as _, SeekFrom, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use parking_lot::RwLock;

/// How a file is opened (OPC 10000-20 §4.2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpenMode {
    /// Read allowed.
    pub read: bool,
    /// Write allowed.
    pub write: bool,
    /// The existing content is erased.
    pub erase_existing: bool,
    /// The position starts at the end of the file.
    pub append: bool,
}

impl OpenMode {
    /// Decodes the `mode` argument of Open. `None` when it is not a valid combination:
    /// reserved bits, neither Read nor Write, EraseExisting or Append without Write.
    pub fn from_bits(bits: u8) -> Option<Self> {
        let mode = Self {
            read: bits & 1 != 0,
            write: bits & 2 != 0,
            erase_existing: bits & 4 != 0,
            append: bits & 8 != 0,
        };
        let valid = bits & 0xf0 == 0
            && (mode.read || mode.write)
            && (mode.write || !(mode.erase_existing || mode.append));
        valid.then_some(mode)
    }
}

/// The content served by a FileType object.
///
/// `open` and the methods of the [`FileStream`] are called on the blocking thread pool. At most
/// one stream is open for writing at a time, never together with a reader.
pub trait FileBackend: Send + Sync + 'static {
    /// Opens the content; it is erased first when `mode.erase_existing`.
    fn open(&self, mode: OpenMode) -> io::Result<Box<dyn FileStream>>;
    /// Current size in bytes.
    fn size(&self) -> io::Result<u64>;
    /// Time of the last change, when known.
    fn last_modified(&self) -> Option<SystemTime> {
        None
    }
}

/// An open file. It may be dropped without [`close`](Self::close) (session closed, handle timed
/// out), from any thread: dropping must not block.
pub trait FileStream: Send {
    /// Reads at most `buf.len()` bytes at `position`; 0 at the end of the file.
    fn read_at(&mut self, position: u64, buf: &mut [u8]) -> io::Result<usize>;
    /// Writes all of `data` at `position` (at most the current size).
    fn write_at(&mut self, position: u64, data: &[u8]) -> io::Result<()>;
    /// Current size in bytes.
    fn size(&mut self) -> io::Result<u64>;
    /// Called by the Close method on a file opened for writing: makes the content durable.
    fn close(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// A file of the local file system, **chosen by the application**: no client input is ever part
/// of the path.
///
/// Clients write in place (as node-opcua does): an interrupted upload leaves a partial file.
#[derive(Debug, Clone)]
pub struct LocalFile {
    path: PathBuf,
}

impl LocalFile {
    /// The regular file `path`. It may not exist yet: it is then created by the first Open for
    /// writing, and an Open for reading answers `BadNotFound`.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// The path.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

fn not_regular() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "not a regular file")
}

struct LocalStream(fs::File);

impl FileBackend for LocalFile {
    fn open(&self, mode: OpenMode) -> io::Result<Box<dyn FileStream>> {
        // checked before opening: opening a FIFO or a device may block or have side effects
        match fs::metadata(&self.path) {
            Ok(m) if !m.is_file() => return Err(not_regular()),
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        let file = fs::OpenOptions::new()
            .read(true)
            .write(mode.write)
            .create(mode.write)
            .truncate(mode.erase_existing)
            .open(&self.path)?;
        if !file.metadata()?.is_file() {
            return Err(not_regular());
        }
        Ok(Box::new(LocalStream(file)))
    }

    fn size(&self) -> io::Result<u64> {
        match fs::metadata(&self.path) {
            Ok(m) => Ok(m.len()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(0),
            Err(e) => Err(e),
        }
    }

    fn last_modified(&self) -> Option<SystemTime> {
        fs::metadata(&self.path).ok()?.modified().ok()
    }
}

impl FileStream for LocalStream {
    fn read_at(&mut self, position: u64, buf: &mut [u8]) -> io::Result<usize> {
        self.0.seek(SeekFrom::Start(position))?;
        self.0.read(buf)
    }

    fn write_at(&mut self, position: u64, data: &[u8]) -> io::Result<()> {
        self.0.seek(SeekFrom::Start(position))?;
        self.0.write_all(data)
    }

    fn size(&mut self) -> io::Result<u64> {
        Ok(self.0.metadata()?.len())
    }

    fn close(&mut self) -> io::Result<()> {
        self.0.sync_all()
    }
}

/// A file kept in memory. Clones share the same content.
#[derive(Debug, Clone, Default)]
pub struct MemoryFile {
    content: Arc<RwLock<Vec<u8>>>,
}

impl MemoryFile {
    /// A file with this content.
    pub fn new(content: impl Into<Vec<u8>>) -> Self {
        Self {
            content: Arc::new(RwLock::new(content.into())),
        }
    }

    /// A copy of the content.
    pub fn content(&self) -> Vec<u8> {
        self.content.read().clone()
    }

    /// Replaces the content (also for the clients that have it open).
    pub fn set_content(&self, content: impl Into<Vec<u8>>) {
        *self.content.write() = content.into();
    }
}

fn offset(position: u64) -> io::Result<usize> {
    usize::try_from(position).map_err(|_| io::ErrorKind::InvalidInput.into())
}

impl FileBackend for MemoryFile {
    fn open(&self, mode: OpenMode) -> io::Result<Box<dyn FileStream>> {
        if mode.erase_existing {
            self.content.write().clear();
        }
        Ok(Box::new(self.clone()))
    }

    fn size(&self) -> io::Result<u64> {
        Ok(self.content.read().len() as u64)
    }
}

impl FileStream for MemoryFile {
    fn read_at(&mut self, position: u64, buf: &mut [u8]) -> io::Result<usize> {
        let content = self.content.read();
        let mut rest = content.get(offset(position)?..).unwrap_or_default();
        rest.read(buf)
    }

    fn write_at(&mut self, position: u64, data: &[u8]) -> io::Result<()> {
        let mut content = self.content.write();
        let start = offset(position)?;
        let end = start.checked_add(data.len()).ok_or(io::ErrorKind::InvalidInput)?;
        if start > content.len() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        if end > content.len() {
            content.resize(end, 0);
        }
        if let Some(target) = content.get_mut(start..end) {
            target.copy_from_slice(data);
        }
        Ok(())
    }

    fn size(&mut self) -> io::Result<u64> {
        FileBackend::size(self)
    }
}
