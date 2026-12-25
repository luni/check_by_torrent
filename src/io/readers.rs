//! Read-mode workers for the worker-pool engines. Each worker reads piece
//! ranges on its own: positioned reads (`parallel`), memory-mapped windows
//! (`mmap`) or Linux `O_DIRECT` bounce-buffer reads (`direct`). Workers are
//! read-only; all writes stay in the coordinator.

use std::fs::File;
use std::sync::Arc;

use super::pipeline::{PieceWorker, Task, WorkerPool};
use super::{Digest, EngineInput, PieceEngine, PieceHasher, WorkerContext, read_up_to};
use crate::error::{Result, TorsumError};
use crate::layout::Contribution;

const CHUNK: usize = 1 << 20;
const MMAP_WINDOW: u64 = 128 << 20;
const PAGE: u64 = 4096;

/// `parallel`: every worker issues independent positioned reads on shared
/// file handles.
pub struct PositionedEngine {
    pool: WorkerPool,
}

impl PositionedEngine {
    pub fn new(jobs: usize, input: &EngineInput<'_>) -> Result<Self> {
        let ctx = Arc::new(WorkerContext::new(input, 0)?);
        let pool = WorkerPool::new(jobs, input, {
            let ctx = ctx.clone();
            move || {
                Ok(Box::new(PositionedWorker {
                    ctx: ctx.clone(),
                    hasher: PieceHasher::new(),
                    buf: vec![0u8; CHUNK],
                }) as Box<dyn PieceWorker>)
            }
        })?;
        Ok(Self { pool })
    }
}

impl PieceEngine for PositionedEngine {
    fn digest(&mut self, index: usize, _contributions: &[Contribution]) -> Result<Digest> {
        self.pool.digest(index)
    }

    fn quiesce(&mut self) -> Result<()> {
        self.pool.quiesce()
    }
}

struct PositionedWorker {
    ctx: Arc<WorkerContext>,
    hasher: PieceHasher,
    buf: Vec<u8>,
}

/// Hash `len` bytes at `offset` from `handle`, feeding zeros for
/// whatever the filesystem cannot supply.
fn feed_positioned(
    hasher: &mut PieceHasher,
    buf: &mut [u8],
    handle: &File,
    offset: u64,
    len: u64,
    path: &std::path::Path,
) -> Result<()> {
    let mut off = offset;
    let mut remaining = len;
    while remaining > 0 {
        let want = remaining.min(buf.len() as u64) as usize;
        let got = read_up_to(handle, &mut buf[..want], off)
            .map_err(|source| TorsumError::read(path, source))?;
        hasher.feed(&buf[..got]);
        off += got as u64;
        remaining -= got as u64;
        if got < want {
            // Truncated file: the rest contributes zeros.
            hasher.feed_zeros(remaining);
            break;
        }
    }
    Ok(())
}

impl PieceWorker for PositionedWorker {
    fn hash(&mut self, task: &Task) -> Result<Digest> {
        self.hasher.reset();
        for c in task.contributions.iter() {
            if c.len == 0 {
                continue;
            }
            if !self.ctx.on_disk(c.file_index) {
                self.hasher.feed_zeros(c.len);
                continue;
            }
            let file = &self.ctx.files[c.file_index];
            let handle = file.handle.as_ref().ok_or_else(|| {
                TorsumError::Operation(format!("no open handle for {}", file.path.display()))
            })?;
            let path = file.path.clone();
            feed_positioned(
                &mut self.hasher,
                &mut self.buf,
                handle,
                c.file_offset,
                c.len,
                &path,
            )?;
        }
        Ok(self.hasher.finish())
    }
}

/// `mmap`: workers map bounded read-only windows and hash them directly.
///
/// The mapping preconditions require that no other writer mutates payload
/// data while verification runs (the same exclusive-access window the
/// coordinator enforces for its own repairs). Mapped data never escapes
/// the worker.
pub struct MmapEngine {
    pool: WorkerPool,
}

impl MmapEngine {
    pub fn new(jobs: usize, input: &EngineInput<'_>) -> Result<Self> {
        let ctx = Arc::new(WorkerContext::new(input, 0)?);
        let pool = WorkerPool::new(jobs, input, {
            let ctx = ctx.clone();
            move || {
                Ok(Box::new(MmapWorker {
                    ctx: ctx.clone(),
                    hasher: PieceHasher::new(),
                }) as Box<dyn PieceWorker>)
            }
        })?;
        Ok(Self { pool })
    }
}

impl PieceEngine for MmapEngine {
    fn digest(&mut self, index: usize, _contributions: &[Contribution]) -> Result<Digest> {
        self.pool.digest(index)
    }

    fn quiesce(&mut self) -> Result<()> {
        self.pool.quiesce()
    }
}

struct MmapWorker {
    ctx: Arc<WorkerContext>,
    hasher: PieceHasher,
}

fn feed_mapped(
    hasher: &mut PieceHasher,
    handle: &File,
    offset: u64,
    len: u64,
    path: &std::path::Path,
) -> Result<()> {
    let file_len = handle
        .metadata()
        .map_err(|source| TorsumError::read(path, source))?
        .len();
    let mut off = offset;
    let mut remaining = len;
    while remaining > 0 {
        if off >= file_len {
            hasher.feed_zeros(remaining);
            break;
        }
        let want = remaining.min(file_len - off).min(MMAP_WINDOW);
        // Page-align the window start; `map` requires it.
        let aligned = off - (off % PAGE);
        let prefix = (off - aligned) as usize;
        let map_len = prefix + want as usize;
        // SAFETY: the map is only read inside this worker and dropped
        // before returning. Exclusive access is a documented
        // precondition of the mmap engine; no safe API exposes the
        // slice outside this call.
        let map = unsafe {
            memmap2::MmapOptions::new()
                .offset(aligned)
                .len(map_len)
                .map(handle)
        }
        .map_err(|source| {
            if super::is_unsupported(&source) {
                TorsumError::Unsupported(format!(
                    "memory mapping is not supported for {}: {source}",
                    path.display()
                ))
            } else {
                TorsumError::read(path, source)
            }
        })?;
        hasher.feed(&map[prefix..prefix + want as usize]);
        off += want;
        remaining -= want;
    }
    Ok(())
}

impl PieceWorker for MmapWorker {
    fn hash(&mut self, task: &Task) -> Result<Digest> {
        self.hasher.reset();
        for c in task.contributions.iter() {
            if c.len == 0 {
                continue;
            }
            if !self.ctx.on_disk(c.file_index) {
                self.hasher.feed_zeros(c.len);
                continue;
            }
            let file = &self.ctx.files[c.file_index];
            let handle = file.handle.as_ref().ok_or_else(|| {
                TorsumError::Operation(format!("no open handle for {}", file.path.display()))
            })?;
            let path = file.path.clone();
            feed_mapped(&mut self.hasher, handle, c.file_offset, c.len, &path)?;
        }
        Ok(self.hasher.finish())
    }
}

/// `direct`: Linux `O_DIRECT` reads into aligned bounce buffers.
pub struct DirectEngine {
    pool: WorkerPool,
}

impl DirectEngine {
    #[cfg(target_os = "linux")]
    pub fn new(jobs: usize, input: &EngineInput<'_>) -> Result<Self> {
        let ctx = Arc::new(WorkerContext::new(input, libc::O_DIRECT)?);
        let pool = WorkerPool::new(jobs, input, {
            let ctx = ctx.clone();
            move || {
                Ok(Box::new(DirectWorker {
                    ctx: ctx.clone(),
                    hasher: PieceHasher::new(),
                    bounce: AlignedBuf::new(1 << 20, PAGE as usize)?,
                }) as Box<dyn PieceWorker>)
            }
        })?;
        Ok(Self { pool })
    }

    #[cfg(not(target_os = "linux"))]
    pub fn new(_jobs: usize, _input: &EngineInput<'_>) -> Result<Self> {
        Err(TorsumError::Unsupported(
            "direct I/O is only supported on Linux".into(),
        ))
    }
}

impl PieceEngine for DirectEngine {
    fn digest(&mut self, index: usize, _contributions: &[Contribution]) -> Result<Digest> {
        self.pool.digest(index)
    }

    fn quiesce(&mut self) -> Result<()> {
        self.pool.quiesce()
    }
}

#[cfg(target_os = "linux")]
struct DirectWorker {
    ctx: Arc<WorkerContext>,
    hasher: PieceHasher,
    bounce: AlignedBuf,
}

#[cfg(target_os = "linux")]
fn feed_direct(
    hasher: &mut PieceHasher,
    bounce: &mut AlignedBuf,
    handle: &File,
    offset: u64,
    len: u64,
    path: &std::path::Path,
) -> Result<()> {
    let align = bounce.align() as u64;
    let mut off = offset;
    let mut remaining = len;
    while remaining > 0 {
        // Round the request down/up to alignment boundaries.
        let head = off % align;
        let aligned_off = off - head;
        let want = (head + remaining).min(bounce.len() as u64);
        let want = want.div_ceil(align) * align;
        let got = read_up_to(
            handle,
            &mut bounce.as_mut_slice()[..want as usize],
            aligned_off,
        )
        .map_err(|source| {
            if super::is_unsupported(&source) {
                TorsumError::Unsupported(format!(
                    "direct I/O is not supported for {}: {source}",
                    path.display()
                ))
            } else {
                TorsumError::read(path, source)
            }
        })?;
        let available = got.saturating_sub(head as usize);
        let fed = (available as u64).min(remaining) as usize;
        if fed > 0 {
            hasher.feed(&bounce.as_slice()[head as usize..head as usize + fed]);
        }
        off += fed as u64;
        remaining -= fed as u64;
        if (got as u64) < want || fed == 0 {
            // Short read or no usable bytes: EOF reached.
            hasher.feed_zeros(remaining);
            break;
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
impl PieceWorker for DirectWorker {
    fn hash(&mut self, task: &Task) -> Result<Digest> {
        self.hasher.reset();
        for c in task.contributions.iter() {
            if c.len == 0 {
                continue;
            }
            if !self.ctx.on_disk(c.file_index) {
                self.hasher.feed_zeros(c.len);
                continue;
            }
            let file = &self.ctx.files[c.file_index];
            let handle = file.handle.as_ref().ok_or_else(|| {
                TorsumError::Operation(format!("no open handle for {}", file.path.display()))
            })?;
            let path = file.path.clone();
            feed_direct(
                &mut self.hasher,
                &mut self.bounce,
                handle,
                c.file_offset,
                c.len,
                &path,
            )?;
        }
        Ok(self.hasher.finish())
    }
}

/// Aligned heap buffer for `O_DIRECT` I/O.
#[cfg(target_os = "linux")]
struct AlignedBuf {
    ptr: std::ptr::NonNull<u8>,
    layout: std::alloc::Layout,
}

#[cfg(target_os = "linux")]
impl AlignedBuf {
    fn new(size: usize, align: usize) -> Result<Self> {
        let layout = std::alloc::Layout::from_size_align(size, align)
            .map_err(|e| TorsumError::Operation(format!("invalid buffer layout: {e}")))?;
        // SAFETY: layout is valid and size is non-zero.
        let ptr = unsafe { std::alloc::alloc_zeroed(layout) };
        let ptr = std::ptr::NonNull::new(ptr)
            .ok_or_else(|| TorsumError::Operation("aligned buffer allocation failed".into()))?;
        Ok(Self { ptr, layout })
    }

    fn len(&self) -> usize {
        self.layout.size()
    }

    fn align(&self) -> usize {
        self.layout.align()
    }

    fn as_slice(&self) -> &[u8] {
        // SAFETY: allocation lives for self's lifetime and is fully
        // initialized (alloc_zeroed).
        unsafe { std::slice::from_raw_parts(self.ptr.as_ptr(), self.layout.size()) }
    }

    fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: see as_slice; &mut self guarantees exclusivity.
        unsafe { std::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.layout.size()) }
    }
}

#[cfg(target_os = "linux")]
impl Drop for AlignedBuf {
    fn drop(&mut self) {
        // SAFETY: ptr came from alloc_zeroed with this layout.
        unsafe { std::alloc::dealloc(self.ptr.as_ptr(), self.layout) }
    }
}

#[cfg(target_os = "linux")]
unsafe impl Send for AlignedBuf {}
