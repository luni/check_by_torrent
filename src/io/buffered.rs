//! `buffered` engine: one sequential reader fills a bounded pool of
//! reusable buffers; hashing happens in `jobs` workers. All reads are
//! ordered and sequential; backpressure comes from the buffer pool.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crossbeam_channel::{Receiver, Sender, bounded, unbounded};

use super::pipeline::{Dispatcher, PieceResult, Task};
use super::{Digest, EngineInput, FileCache, PieceEngine, PieceHasher, WorkerContext, read_up_to};
use crate::error::{Result, TorsumError};
use crate::layout::Contribution;

const CHUNK: usize = 1 << 20;
const HANDLE_CACHE_LIMIT: usize = 64;

/// Messages flowing from the reader to one hashing worker. The worker
/// feeds whatever arrives in order until `End` or `Fail`.
enum WMsg {
    Piece,
    Data { buf: Vec<u8>, len: usize },
    Zeros { len: u64 },
    Fail { index: usize, error: TorsumError },
    End { index: usize },
}

pub struct BufferedEngine {
    task_tx: Option<Sender<Task>>,
    res_rx: Receiver<PieceResult>,
    dispatcher: Dispatcher,
    reader: Option<JoinHandle<()>>,
    workers: Vec<JoinHandle<()>>,
    shutdown: Arc<AtomicBool>,
}

impl BufferedEngine {
    pub fn new(jobs: usize, input: &EngineInput<'_>) -> Result<Self> {
        let jobs = jobs.max(1);
        let ctx = Arc::new(WorkerContext::new(input, 0)?);
        let (task_tx, task_rx) = bounded::<Task>(jobs * 2);
        let (res_tx, res_rx) = unbounded::<PieceResult>();

        // Bounded reusable buffer pool: checkout blocks when exhausted.
        let (pool_tx, pool_rx) = bounded::<Vec<u8>>(jobs * 2);
        for _ in 0..jobs * 2 {
            let _ = pool_tx.try_send(vec![0u8; CHUNK]);
        }

        // One channel per worker keeps every piece's byte stream ordered.
        let mut worker_txs = Vec::with_capacity(jobs);
        let mut workers = Vec::with_capacity(jobs);
        // Live-worker count, decremented by each worker's guard on exit -
        // including panic. The reader watches it while waiting for pool
        // buffers: a dead worker never returns its checked-out buffers,
        // so waiting once all workers are gone would block forever.
        let live = Arc::new(AtomicUsize::new(jobs));
        for _ in 0..jobs {
            let (wtx, wrx) = bounded::<WMsg>(jobs * 2);
            worker_txs.push(wtx);
            let rtx = res_tx.clone();
            let ptx = pool_tx.clone();
            let live = live.clone();
            workers.push(thread::spawn(move || {
                let _guard = WorkerGuard(live);
                hash_worker(wrx, rtx, ptx);
            }));
        }

        let shutdown = Arc::new(AtomicBool::new(false));
        let reader = {
            let ctx = ctx.clone();
            let signals = Signals {
                live: live.clone(),
                shutdown: shutdown.clone(),
            };
            thread::spawn(move || {
                reader_thread(task_rx, worker_txs, res_tx, pool_rx, pool_tx, ctx, signals);
            })
        };

        Ok(Self {
            task_tx: Some(task_tx),
            res_rx,
            dispatcher: Dispatcher::new(input, jobs * 2),
            reader: Some(reader),
            workers,
            shutdown,
        })
    }
}

impl PieceEngine for BufferedEngine {
    fn digest(&mut self, index: usize, _contributions: &[Contribution]) -> Result<Digest> {
        let tx = self.task_tx.as_ref().expect("engine active").clone();
        let alive = Self::alive_check(&self.reader, &self.workers);
        self.dispatcher.digest(index, &tx, &self.res_rx, &alive)
    }

    fn quiesce(&mut self) -> Result<()> {
        let alive = Self::alive_check(&self.reader, &self.workers);
        self.dispatcher.drain(&self.res_rx, &alive)
    }
}

impl BufferedEngine {
    /// Liveness for the dispatcher: `all`, not `any`. A dead reader or
    /// dead worker loses its in-flight task forever, so `received` can
    /// never reach `dispatched` and the coordinator must stop waiting.
    fn alive_check<'a>(
        reader: &'a Option<JoinHandle<()>>,
        workers: &'a [JoinHandle<()>],
    ) -> impl Fn() -> bool + 'a {
        move || {
            reader.as_ref().map(|h| !h.is_finished()).unwrap_or(false)
                && workers.iter().all(|h| !h.is_finished())
        }
    }
}

impl Drop for BufferedEngine {
    fn drop(&mut self) {
        // Signal shutdown before joining: if a panicked worker took its
        // pooled buffers to the grave, the reader could otherwise wait
        // for them forever and the join below would never return.
        self.shutdown.store(true, Ordering::SeqCst);
        drop(self.task_tx.take());
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
        for worker in self.workers.drain(..) {
            let _ = worker.join();
        }
    }
}

/// Decrements the live-worker count when a worker thread exits for any
/// reason, including unwinding from a panic.
struct WorkerGuard(Arc<AtomicUsize>);

impl Drop for WorkerGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Sequential reader: walks each task's contributions, reads on-disk ranges
/// into pooled buffers and forwards byte/zero messages to the piece's
/// assigned worker. Errors become `Fail` messages routed the same way so
/// every dispatched task produces exactly one result.
/// Signals shared between engine, reader and workers: worker liveness
/// for panic detection, shutdown for a drop-time stop.
struct Signals {
    live: Arc<AtomicUsize>,
    shutdown: Arc<AtomicBool>,
}

fn reader_thread(
    task_rx: Receiver<Task>,
    worker_txs: Vec<Sender<WMsg>>,
    res_tx: Sender<PieceResult>,
    pool_rx: Receiver<Vec<u8>>,
    pool_tx: Sender<Vec<u8>>,
    ctx: Arc<WorkerContext>,
    signals: Signals,
) {
    let mut cache = FileCache::new(HANDLE_CACHE_LIMIT);
    'outer: while let Ok(task) = task_rx.recv() {
        let worker = &worker_txs[task.index % worker_txs.len()];
        let fail = |error: TorsumError| {
            let _ = worker.send(WMsg::Fail {
                index: task.index,
                error,
            });
        };
        if worker.send(WMsg::Piece).is_err() {
            break;
        }
        for c in task.contributions.iter() {
            if c.len == 0 {
                continue;
            }
            if !ctx.on_disk(c.file_index) {
                if worker.send(WMsg::Zeros { len: c.len }).is_err() {
                    break 'outer;
                }
                continue;
            }
            let path = ctx.files[c.file_index].path.clone();
            let handle = match cache.get(&path) {
                Ok(h) => h,
                Err(e) => {
                    fail(e);
                    continue 'outer;
                }
            };
            let mut off = c.file_offset;
            let mut remaining = c.len;
            while remaining > 0 {
                // Buffers return through the workers; when every worker
                // is dead (panic) no buffer can ever come back, so stop
                // instead of blocking here forever - the coordinator's
                // liveness check turns the lost piece into an error.
                let mut buf = loop {
                    if signals.live.load(Ordering::SeqCst) == 0
                        || signals.shutdown.load(Ordering::SeqCst)
                    {
                        break 'outer;
                    }
                    match pool_rx.recv_timeout(Duration::from_millis(50)) {
                        Ok(buf) => break buf,
                        Err(crossbeam_channel::RecvTimeoutError::Timeout) => continue,
                        Err(crossbeam_channel::RecvTimeoutError::Disconnected) => break 'outer,
                    }
                };
                let want = remaining.min(buf.len() as u64) as usize;
                match read_up_to(handle, &mut buf[..want], off) {
                    Ok(got) => {
                        off += got as u64;
                        remaining -= got as u64;
                        if worker.send(WMsg::Data { buf, len: got }).is_err() {
                            break 'outer;
                        }
                        if got < want {
                            if worker.send(WMsg::Zeros { len: remaining }).is_err() {
                                break 'outer;
                            }
                            remaining = 0;
                        }
                    }
                    Err(source) => {
                        let _ = pool_tx.send(buf);
                        fail(TorsumError::read(&path, source));
                        continue 'outer;
                    }
                }
            }
        }
        if worker.send(WMsg::End { index: task.index }).is_err() {
            break;
        }
    }
    // Reader is done: closing its worker channels ends the workers once
    // their queues drain. Dropping res_tx closes the result channel after
    // the workers' clones are gone.
    drop(res_tx);
}

/// Hashing worker: feeds messages in order, returns buffers to the pool.
fn hash_worker(wrx: Receiver<WMsg>, res_tx: Sender<PieceResult>, pool_tx: Sender<Vec<u8>>) {
    let mut hasher = PieceHasher::new();
    while let Ok(msg) = wrx.recv() {
        match msg {
            WMsg::Piece => {
                // Discard any partial state left by an aborted piece.
                let _ = hasher.finish();
            }
            WMsg::Data { buf, len } => {
                hasher.feed(&buf[..len]);
                let _ = pool_tx.send(buf);
            }
            WMsg::Zeros { len } => hasher.feed_zeros(len),
            WMsg::Fail { index, error } => {
                let _ = res_tx.send(PieceResult {
                    index,
                    outcome: Err(error),
                });
            }
            WMsg::End { index } => {
                if res_tx
                    .send(PieceResult {
                        index,
                        outcome: Ok(hasher.finish()),
                    })
                    .is_err()
                {
                    return;
                }
            }
        }
    }
}
