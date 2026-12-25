//! Ordered, bounded piece dispatch shared by the worker-pool engines.
//!
//! The coordinator calls `digest(index)` strictly in order. The dispatcher
//! keeps at most `window` dispatched-but-uncommitted pieces in flight,
//! collects results through a reorder buffer and commits in piece order.
//! `quiesce` waits until all in-flight reads finish so the coordinator can
//! mutate payload data; results already collected stay valid because repair
//! writes never touch ranges outside the failed piece.

use std::collections::BTreeMap;
use std::thread::{self, JoinHandle};

use crossbeam_channel::{Receiver, Sender, bounded, unbounded};

use super::{Digest, EngineInput, PieceEngine};
use crate::error::{Result, TorsumError};
use crate::layout::{Contribution, FileSpan, contributions_at};

/// One unit of hashing work sent to a worker.
pub struct Task {
    pub index: usize,
    pub contributions: Box<[Contribution]>,
}

/// Worker output; results arrive out of order and are committed in order.
pub struct PieceResult {
    pub index: usize,
    pub outcome: Result<Digest>,
}

/// A worker that hashes one task at a time. Readers are only ever read-only.
pub trait PieceWorker: Send {
    fn hash(&mut self, task: &Task) -> Result<Digest>;
}

/// Dispatch/commit bookkeeping shared by all pipeline engines.
pub struct Dispatcher {
    spans: Vec<FileSpan>,
    piece_length: u64,
    total_length: u64,
    total_pieces: usize,
    window: usize,
    dispatched: usize,
    received: usize,
    low_water: usize,
    pending: BTreeMap<usize, Result<Digest>>,
}

impl Dispatcher {
    pub fn new(input: &EngineInput<'_>, window: usize) -> Self {
        Self {
            spans: input.files.iter().map(FileSpan::from).collect(),
            piece_length: input.piece_length,
            total_length: input.total_length,
            total_pieces: input.total_pieces,
            window: window.max(2),
            dispatched: 0,
            received: 0,
            low_water: 0,
            pending: BTreeMap::new(),
        }
    }

    pub fn contributions(&self, index: usize) -> Box<[Contribution]> {
        let mut out = Vec::new();
        contributions_at(
            &self.spans,
            self.piece_length,
            self.total_length,
            self.total_pieces,
            index,
            &mut out,
        );
        out.into_boxed_slice()
    }

    fn stash(&mut self, result: PieceResult) {
        self.received += 1;
        if result.index < self.low_water {
            // Committed or skipped before the coordinator needed it.
            return;
        }
        self.pending.insert(result.index, result.outcome);
    }

    fn recv_stash(
        &mut self,
        res_rx: &Receiver<PieceResult>,
        alive: &dyn Fn() -> bool,
    ) -> Result<()> {
        loop {
            match res_rx.recv_timeout(std::time::Duration::from_millis(50)) {
                Ok(result) => {
                    self.stash(result);
                    return Ok(());
                }
                Err(crossbeam_channel::RecvTimeoutError::Timeout) => {
                    // Results may have arrived between the timeout and now.
                    while let Ok(result) = res_rx.try_recv() {
                        self.stash(result);
                    }
                    if !alive() {
                        return Err(TorsumError::Operation(
                            "reader workers terminated unexpectedly".into(),
                        ));
                    }
                }
                Err(crossbeam_channel::RecvTimeoutError::Disconnected) => {
                    return Err(TorsumError::Operation(
                        "reader workers terminated unexpectedly".into(),
                    ));
                }
            }
        }
    }

    /// Dispatch every piece up to `index + window` (bounded), draining
    /// results whenever the task channel is full.
    fn dispatch_ahead(
        &mut self,
        index: usize,
        task_tx: &Sender<Task>,
        res_rx: &Receiver<PieceResult>,
        alive: &dyn Fn() -> bool,
    ) -> Result<()> {
        let horizon = (index + self.window).min(self.total_pieces);
        while self.dispatched < horizon {
            let mut task = Task {
                index: self.dispatched,
                contributions: self.contributions(self.dispatched),
            };
            loop {
                match task_tx.try_send(task) {
                    Ok(()) => {
                        self.dispatched += 1;
                        break;
                    }
                    Err(crossbeam_channel::TrySendError::Full(returned)) => {
                        task = returned;
                        self.recv_stash(res_rx, alive)?;
                    }
                    Err(crossbeam_channel::TrySendError::Disconnected(_)) => {
                        return Err(TorsumError::Operation(
                            "reader workers terminated unexpectedly".into(),
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    /// Collect the result for `index`, dispatching ahead as needed.
    pub fn digest(
        &mut self,
        index: usize,
        task_tx: &Sender<Task>,
        res_rx: &Receiver<PieceResult>,
        alive: &dyn Fn() -> bool,
    ) -> Result<Digest> {
        self.low_water = index;
        self.dispatch_ahead(index, task_tx, res_rx, alive)?;
        loop {
            if let Some(outcome) = self.pending.remove(&index) {
                return outcome;
            }
            self.recv_stash(res_rx, alive)?;
        }
    }

    /// Collect every in-flight result. After this returns no dispatched
    /// read is still running.
    pub fn drain(
        &mut self,
        res_rx: &Receiver<PieceResult>,
        alive: &dyn Fn() -> bool,
    ) -> Result<()> {
        while self.received < self.dispatched {
            self.recv_stash(res_rx, alive)?;
        }
        Ok(())
    }
}

/// A pool of `jobs` hashing workers fed by a bounded task channel.
pub struct WorkerPool {
    task_tx: Option<Sender<Task>>,
    res_rx: Receiver<PieceResult>,
    workers: Vec<JoinHandle<()>>,
    dispatcher: Dispatcher,
}

impl WorkerPool {
    /// Spawn `jobs` workers. `make_worker` runs once per worker thread.
    pub fn new<F>(jobs: usize, input: &EngineInput<'_>, make_worker: F) -> Result<Self>
    where
        F: Fn() -> Result<Box<dyn PieceWorker>> + Send,
    {
        let (task_tx, task_rx) = bounded::<Task>(jobs * 2);
        let (res_tx, res_rx) = unbounded::<PieceResult>();
        let mut workers = Vec::with_capacity(jobs);
        for _ in 0..jobs.max(1) {
            let rx: Receiver<Task> = task_rx.clone();
            let tx = res_tx.clone();
            let mut worker = make_worker()?;
            workers.push(thread::spawn(move || {
                while let Ok(task) = rx.recv() {
                    let outcome = worker.hash(&task);
                    if tx
                        .send(PieceResult {
                            index: task.index,
                            outcome,
                        })
                        .is_err()
                    {
                        return;
                    }
                }
            }));
        }
        Ok(Self {
            task_tx: Some(task_tx),
            res_rx,
            workers,
            dispatcher: Dispatcher::new(input, jobs * 2),
        })
    }

    fn task_tx(&self) -> &Sender<Task> {
        self.task_tx.as_ref().expect("pool active")
    }

    /// Temporarily exclusive access point for repairs: wait for all in-flight
    /// reads so no worker touches payload data while the coordinator writes.
    /// Results already computed stay valid (repair never writes outside the
    /// failed piece's range).
    fn quiesce_inner(&mut self) -> Result<()> {
        let workers = &self.workers;
        // `all`, not `any`: a single dead worker loses its in-flight task
        // forever, so `received` can never reach `dispatched`.
        let alive = move || workers.iter().all(|h| !h.is_finished());
        self.dispatcher.drain(&self.res_rx, &alive)
    }

    pub fn digest(&mut self, index: usize) -> Result<Digest> {
        let workers = &self.workers;
        let alive = move || workers.iter().all(|h| !h.is_finished());
        let tx = self.task_tx().clone();
        self.dispatcher.digest(index, &tx, &self.res_rx, &alive)
    }
}

impl PieceEngine for WorkerPool {
    fn digest(&mut self, index: usize, _contributions: &[Contribution]) -> Result<Digest> {
        WorkerPool::digest(self, index)
    }

    fn quiesce(&mut self) -> Result<()> {
        self.quiesce_inner()
    }
}

impl Drop for WorkerPool {
    fn drop(&mut self) {
        // Closing the task channel ends each worker's loop after its
        // current piece; an unbounded result channel never blocks shutdown.
        drop(self.task_tx.take());
        for worker in self.workers.drain(..) {
            let _ = worker.join();
        }
    }
}
