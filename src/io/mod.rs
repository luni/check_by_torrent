//! Reader implementations for piece hashing. All modes are bounded and
//! ordered: workers never mutate payload data.

use std::collections::HashMap;
use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use sha1::{Digest as _, Sha1};

use crate::cli::IoMode;
use crate::error::{Result, TorsumError};
use crate::layout::Contribution;
use crate::metainfo::{EntryKind, SHA1_LEN};
use crate::model::{FileState, PayloadFile, ResolvedFile};

mod buffered;
mod pipeline;
mod readers;

pub type Digest = [u8; SHA1_LEN];

/// Reads and hashes piece `index` in dispatch order; commits results in
/// piece order. `quiesce` pauses all readers so the coordinator can mutate
/// payload data safely.
pub trait PieceEngine {
    fn digest(&mut self, index: usize, contributions: &[Contribution]) -> Result<Digest>;
    /// Wait until every dispatched piece's reads have finished. Results
    /// already collected stay committed; nothing is discarded.
    fn quiesce(&mut self) -> Result<()>;
}

/// Everything an engine needs at construction: the file table, resolved
/// paths and states, plus piece geometry.
pub struct EngineInput<'a> {
    pub files: &'a [PayloadFile],
    pub resolved: &'a [ResolvedFile],
    pub piece_length: u64,
    pub total_length: u64,
    pub total_pieces: usize,
}

/// Build the engine for an I/O mode. Unsupported modes fail explicitly.
pub fn build_engine(
    mode: IoMode,
    jobs: usize,
    input: &EngineInput<'_>,
) -> Result<Box<dyn PieceEngine>> {
    let mode = match mode {
        // Benchmarked on the dedicated host: parallel scales to ~7 GiB/s
        // while buffered's single reader saturates near 3.5 GiB/s; at one
        // job buffered's reader+hasher pair still wins slightly.
        IoMode::Auto if jobs > 1 => IoMode::Parallel,
        IoMode::Auto => IoMode::Buffered,
        other => other,
    };
    match mode {
        IoMode::Auto => unreachable!("auto resolves above"),
        IoMode::Buffered => Ok(Box::new(buffered::BufferedEngine::new(jobs, input)?)),
        IoMode::Parallel => Ok(Box::new(readers::PositionedEngine::new(jobs, input)?)),
        IoMode::Mmap => Ok(Box::new(readers::MmapEngine::new(jobs, input)?)),
        IoMode::Direct => Ok(Box::new(readers::DirectEngine::new(jobs, input)?)),
    }
}

/// Read as many bytes as possible at `offset` into `buf`.
/// Returns the number of bytes actually read (short at EOF).
#[cfg(unix)]
pub fn read_up_to(file: &File, buf: &mut [u8], offset: u64) -> io::Result<usize> {
    use std::os::unix::fs::FileExt;
    let mut done = 0usize;
    while done < buf.len() {
        match file.read_at(&mut buf[done..], offset + done as u64) {
            Ok(0) => break,
            Ok(n) => done += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(done)
}

#[cfg(windows)]
pub fn read_up_to(file: &File, buf: &mut [u8], offset: u64) -> io::Result<usize> {
    use std::os::windows::fs::FileExt;
    let mut done = 0usize;
    while done < buf.len() {
        match file.seek_read(&mut buf[done..], offset + done as u64) {
            Ok(0) => break,
            Ok(n) => done += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(done)
}

#[cfg(not(any(unix, windows)))]
pub fn read_up_to(file: &File, buf: &mut [u8], offset: u64) -> io::Result<usize> {
    use std::io::{Read, Seek, SeekFrom};
    let mut clone = file.try_clone()?;
    clone.seek(SeekFrom::Start(offset))?;
    let mut done = 0usize;
    while done < buf.len() {
        match clone.read(&mut buf[done..]) {
            Ok(0) => break,
            Ok(n) => done += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(done)
}

/// Bounded cache of read-only file handles keyed by path. Evicts the
/// least recently used entry; pieces spanning more files than the
/// capacity re-open handles instead of thrashing the whole cache.
pub struct FileCache {
    files: HashMap<PathBuf, File>,
    order: std::collections::VecDeque<PathBuf>,
    capacity: usize,
}

impl FileCache {
    pub fn new(capacity: usize) -> Self {
        Self {
            files: HashMap::new(),
            order: std::collections::VecDeque::new(),
            capacity: capacity.max(1),
        }
    }

    pub fn get(&mut self, path: &Path) -> Result<&File> {
        if self.files.contains_key(path) {
            // Touch: move to the back of the LRU order. The scan is
            // linear but the capacity is small.
            if let Some(pos) = self.order.iter().position(|p| p == path) {
                if let Some(p) = self.order.remove(pos) {
                    self.order.push_back(p);
                }
            }
        } else {
            if self.files.len() >= self.capacity {
                if let Some(oldest) = self.order.pop_front() {
                    self.files.remove(&oldest);
                }
            }
            let file = File::open(path).map_err(|source| TorsumError::read(path, source))?;
            self.files.insert(path.to_path_buf(), file);
            self.order.push_back(path.to_path_buf());
        }
        Ok(self.files.get(path).unwrap())
    }
}

/// Read-only handles for every payload file, indexed by file index. Shared
/// immutably across workers; `File` positioned reads take `&self`.
pub struct SharedFiles {
    handles: Vec<Option<File>>,
}

impl SharedFiles {
    /// Open all present payload files. `custom_flags` lets callers add
    /// platform-specific open flags (e.g. O_DIRECT).
    pub fn open(
        files: &[PayloadFile],
        resolved: &[ResolvedFile],
        custom_flags: i32,
    ) -> Result<Self> {
        let mut handles = Vec::with_capacity(files.len());
        for (file, rf) in files.iter().zip(resolved.iter()) {
            let handle = match (file.kind, rf.state) {
                (EntryKind::Payload, FileState::Present | FileState::Substituted) => {
                    Some(open_with_flags(&rf.path, custom_flags).map_err(|source| {
                        if custom_flags != 0 && is_unsupported(&source) {
                            TorsumError::Unsupported(format!(
                                "requested I/O mode is not supported for {}: {source}",
                                rf.path.display()
                            ))
                        } else {
                            TorsumError::read(&rf.path, source)
                        }
                    })?)
                }
                _ => None,
            };
            handles.push(handle);
        }
        Ok(Self { handles })
    }

    pub fn get(&self, index: usize) -> Option<&File> {
        self.handles.get(index).and_then(Option::as_ref)
    }
}

fn open_with_flags(path: &Path, custom_flags: i32) -> io::Result<File> {
    let mut options = File::options();
    options.read(true);
    #[cfg(unix)]
    if custom_flags != 0 {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(custom_flags);
    }
    options.open(path)
}

/// Whether an I/O error means the requested mode cannot work here.
#[cfg(target_os = "linux")]
fn is_unsupported(err: &io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(libc::EINVAL) | Some(libc::EOPNOTSUPP) | Some(libc::ENOSYS)
    ) || err.kind() == io::ErrorKind::Unsupported
}

#[cfg(not(target_os = "linux"))]
fn is_unsupported(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::Unsupported
}

/// SHA-1 state plus reusable scratch shared by worker implementations.
pub struct PieceHasher {
    hasher: Sha1,
    zeros: Vec<u8>,
}

impl PieceHasher {
    pub fn new() -> Self {
        Self {
            hasher: Sha1::new(),
            zeros: vec![0u8; 1 << 20],
        }
    }

    pub fn feed_zeros(&mut self, mut len: u64) {
        while len > 0 {
            let take = len.min(self.zeros.len() as u64) as usize;
            self.hasher.update(&self.zeros[..take]);
            len -= take as u64;
        }
    }

    pub fn feed(&mut self, data: &[u8]) {
        self.hasher.update(data);
    }

    /// Drop any partial piece state so the next hash starts empty.
    /// Called at the start of every piece: a piece that failed mid-way
    /// must not leak bytes into the next digest.
    pub fn reset(&mut self) {
        self.hasher = Sha1::new();
    }

    pub fn finish(&mut self) -> Digest {
        self.hasher.finalize_reset().into()
    }
}

impl Default for PieceHasher {
    fn default() -> Self {
        Self::new()
    }
}

/// Shared metadata every read-mode worker needs.
pub struct WorkerContext {
    pub files: Arc<Vec<WorkerFile>>,
    pub piece_length: u64,
    pub total_length: u64,
}

/// Per-file worker view: read handle plus how to feed its bytes.
pub struct WorkerFile {
    pub kind: EntryKind,
    pub state: FileState,
    pub path: PathBuf,
    pub handle: Option<File>,
}

impl WorkerContext {
    pub fn new(input: &EngineInput<'_>, custom_flags: i32) -> Result<Self> {
        let files = SharedFiles::open(input.files, input.resolved, custom_flags)?;
        let files = input
            .files
            .iter()
            .zip(input.resolved.iter())
            .zip(files.handles)
            .map(|((f, rf), handle)| WorkerFile {
                kind: f.kind,
                state: rf.state,
                path: rf.path.clone(),
                handle,
            })
            .collect();
        Ok(Self {
            files: Arc::new(files),
            piece_length: input.piece_length,
            total_length: input.total_length,
        })
    }

    /// Whether a contribution's bytes come from disk (true) or are
    /// synthesized zeros (padding, missing, non-regular).
    pub fn on_disk(&self, file_index: usize) -> bool {
        let file = &self.files[file_index];
        file.kind == EntryKind::Payload
            && matches!(file.state, FileState::Present | FileState::Substituted)
    }
}
