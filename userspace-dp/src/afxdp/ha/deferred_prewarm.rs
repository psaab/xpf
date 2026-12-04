use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;

use crate::afxdp::shared_ops::{
    DeferredPrewarmWorker, PREWARM_KEYS_CHUNK_SIZE, enqueue_prewarm_keys_for_workers,
};
use crate::afxdp::types::{PrewarmBatchContext, PrewarmKeyItem};

/// #18641 (B1): one deferred RG-activation worker-prewarm job executed in
/// strict FIFO order after `update_ha_state` replies to Go.
pub(in crate::afxdp) struct DeferredPrewarmJob {
    pub(in crate::afxdp) activated_rgs: Vec<i32>,
    pub(in crate::afxdp) deferred_keys: Vec<PrewarmKeyItem>,
    pub(in crate::afxdp) workers: Vec<DeferredPrewarmWorker>,
    pub(in crate::afxdp) context: Arc<PrewarmBatchContext>,
}

struct DeferredPrewarmQueue {
    queue: VecDeque<DeferredPrewarmJob>,
    shutdown: bool,
    in_flight: bool,
    #[cfg(test)]
    paused: bool,
    #[cfg(test)]
    before_lock_hook: Option<Box<dyn FnMut(usize, usize) + Send>>,
}

struct DeferredPrewarmShared {
    state: Mutex<DeferredPrewarmQueue>,
    cancel: AtomicBool,
    wake: Condvar,
    idle: Condvar,
}

/// #18641 (B1): single FIFO background executor for deferred RG-activation
/// `WorkerCommand::PrewarmKeys` fan-out.
///
/// - **Single FIFO thread (`xpf-prewarm-b1`):** prevents reordering across
///   overlapping activations (e.g. RG2 activating while RG1's job is running).
/// - **Lazy spawn:** spawned on the first non-empty activation job via
///   `spawn_supervised_aux` (#925 panic containment), so coordinator instances
///   that never activate an RG spawn zero extra OS threads.
/// - **Clean teardown:** `stop_and_join` (called from `Coordinator::stop_inner`)
///   and `Drop` close the queue, wake the thread, and join it so no retired job
///   can push after teardown and no thread leaks.
pub(in crate::afxdp) struct DeferredPrewarmExecutor {
    shared: Arc<DeferredPrewarmShared>,
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl DeferredPrewarmExecutor {
    pub(in crate::afxdp) fn new() -> Self {
        Self {
            shared: Arc::new(DeferredPrewarmShared {
                state: Mutex::new(DeferredPrewarmQueue {
                    queue: VecDeque::new(),
                    shutdown: false,
                    in_flight: false,
                    #[cfg(test)]
                    paused: false,
                    #[cfg(test)]
                    before_lock_hook: None,
                }),
                cancel: AtomicBool::new(false),
                wake: Condvar::new(),
                idle: Condvar::new(),
            }),
            thread: Mutex::new(None),
        }
    }

    pub(in crate::afxdp) fn enqueue(&self, job: DeferredPrewarmJob) {
        if job.deferred_keys.is_empty() || job.workers.is_empty() {
            return;
        }
        let mut fallback_jobs: Vec<DeferredPrewarmJob> = Vec::new();
        {
            let mut state = self
                .shared
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if state.shutdown {
                return;
            }
            state.queue.push_back(job);
            self.shared.wake.notify_one();
        }
        let mut thread_slot = self
            .thread
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let needs_spawn = match thread_slot.as_ref() {
            None => true,
            Some(handle) => handle.is_finished(),
        };
        if needs_spawn {
            if let Some(old) = thread_slot.take() {
                let _ = old.join();
            }
            let shared = Arc::clone(&self.shared);
            match crate::afxdp::coordinator::spawn_supervised_aux("xpf-prewarm-b1", move || {
                deferred_prewarm_loop(shared);
            }) {
                Ok(handle) => {
                    *thread_slot = Some(handle);
                }
                Err(err) => {
                    eprintln!(
                        "xpf-ha: failed to spawn deferred prewarm thread ({err}); running inline"
                    );
                    let mut state = self
                        .shared
                        .state
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    fallback_jobs.extend(state.queue.drain(..));
                    self.shared.idle.notify_all();
                }
            }
        }
        drop(thread_slot);
        for job in fallback_jobs {
            run_deferred_prewarm_job(
                job,
                &self.shared.cancel,
                #[cfg(test)]
                None,
            );
        }
    }

    /// Stop the FIFO executor, discard any queued jobs, cancel any in-flight
    /// chunk loop, and join the thread.
    /// When `restartable` is true (e.g. `Coordinator::stop_inner`), clears the
    /// shutdown and cancel flags after join so a subsequent activation after
    /// reconcile can lazily spawn a fresh executor thread.
    pub(in crate::afxdp) fn stop_and_join(&self, restartable: bool) {
        {
            let mut state = self
                .shared
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state.shutdown = true;
            self.shared.cancel.store(true, Ordering::Release);
            state.queue.clear();
            #[cfg(test)]
            {
                state.paused = false;
                state.before_lock_hook = None;
            }
            self.shared.wake.notify_all();
        }
        let handle = self
            .thread
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(handle) = handle {
            let _ = handle.join();
        }
        if restartable {
            let mut state = self
                .shared
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state.shutdown = false;
            state.in_flight = false;
            self.shared.cancel.store(false, Ordering::Release);
            self.shared.idle.notify_all();
        }
    }

    #[cfg(test)]
    pub(in crate::afxdp) fn pause_for_test(&self) {
        let mut state = self
            .shared
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.paused = true;
    }

    #[cfg(test)]
    pub(in crate::afxdp) fn resume_for_test(&self) {
        let mut state = self
            .shared
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.paused = false;
        self.shared.wake.notify_all();
    }

    #[cfg(test)]
    pub(in crate::afxdp) fn wait_idle_for_test(&self) {
        let mut state = self
            .shared
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        while !state.shutdown && (!state.queue.is_empty() || state.in_flight) {
            state = self
                .shared
                .idle
                .wait(state)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
        }
    }

    #[cfg(test)]
    pub(in crate::afxdp) fn set_before_lock_hook_for_test<F>(&self, hook: F)
    where
        F: FnMut(usize, usize) + Send + 'static,
    {
        let mut state = self
            .shared
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.before_lock_hook = Some(Box::new(hook));
    }

    #[cfg(test)]
    pub(in crate::afxdp) fn clear_before_lock_hook_for_test(&self) {
        let mut state = self
            .shared
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.before_lock_hook = None;
    }

    #[cfg(test)]
    pub(in crate::afxdp) fn is_cancelled_for_test(&self) -> bool {
        self.shared.cancel.load(Ordering::Acquire)
    }
}

impl Drop for DeferredPrewarmExecutor {
    fn drop(&mut self) {
        self.stop_and_join(false);
    }
}

/// RAII guard ensuring `state.in_flight` is reset and `idle` waiters are woken
/// even if a job panics while unwinding inside `spawn_supervised_aux`.
struct InFlightGuard<'a> {
    shared: &'a DeferredPrewarmShared,
    #[cfg(test)]
    hook: Option<Box<dyn FnMut(usize, usize) + Send>>,
}

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        let mut state = self
            .shared
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        #[cfg(test)]
        if state.before_lock_hook.is_none() {
            state.before_lock_hook = self.hook.take();
        }
        state.in_flight = false;
        if state.queue.is_empty() || state.shutdown || std::thread::panicking() {
            self.shared.idle.notify_all();
        }
    }
}

fn deferred_prewarm_loop(shared: Arc<DeferredPrewarmShared>) {
    loop {
        #[cfg(test)]
        let (job, mut in_flight_guard) = {
            let mut state = shared
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            loop {
                if state.shutdown {
                    state.in_flight = false;
                    shared.idle.notify_all();
                    return;
                }
                if !state.paused && let Some(job) = state.queue.pop_front() {
                    state.in_flight = true;
                    let hook = state.before_lock_hook.take();
                    break (
                        job,
                        InFlightGuard {
                            shared: &shared,
                            hook,
                        },
                    );
                }
                state = shared
                    .wake
                    .wait(state)
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
            }
        };
        #[cfg(not(test))]
        let (job, in_flight_guard) = {
            let mut state = shared
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            loop {
                if state.shutdown {
                    state.in_flight = false;
                    shared.idle.notify_all();
                    return;
                }
                if let Some(job) = state.queue.pop_front() {
                    state.in_flight = true;
                    break (job, InFlightGuard { shared: &shared });
                }
                state = shared
                    .wake
                    .wait(state)
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
            }
        };

        #[cfg(test)]
        run_deferred_prewarm_job(
            job,
            &shared.cancel,
            in_flight_guard
                .hook
                .as_mut()
                .map(|h| h.as_mut() as &mut dyn FnMut(usize, usize)),
        );
        #[cfg(not(test))]
        run_deferred_prewarm_job(job, &shared.cancel);

        drop(in_flight_guard);
    }
}

fn run_deferred_prewarm_job(
    job: DeferredPrewarmJob,
    cancel: &AtomicBool,
    #[cfg(test)] before_lock_hook: Option<&mut dyn FnMut(usize, usize)>,
) {
    let started = std::time::Instant::now();
    let total_keys = job.deferred_keys.len();
    let total_chunks = total_keys.div_ceil(PREWARM_KEYS_CHUNK_SIZE);
    let worker_count = job.workers.len();
    eprintln!(
        "xpf-ha: RG activation {:?} deferred prewarm start: {} keys ({} chunks), {} workers",
        job.activated_rgs, total_keys, total_chunks, worker_count,
    );
    let report = enqueue_prewarm_keys_for_workers(
        job.deferred_keys,
        &job.workers,
        job.context,
        Some(cancel),
        #[cfg(test)]
        before_lock_hook,
    );
    let elapsed_us = started.elapsed().as_micros();
    if report.aborted_cancelled {
        eprintln!(
            "xpf-ha: RG activation {:?} deferred prewarm aborted (cancelled): pushed {}/{} chunks ({} refused, {} dead_skipped) across {} workers in {} us",
            job.activated_rgs,
            report.chunks_pushed,
            report.total_chunks.saturating_mul(worker_count),
            report.chunks_refused,
            report.dead_workers_skipped,
            worker_count,
            elapsed_us,
        );
    } else if report.aborted_epoch_changed {
        eprintln!(
            "xpf-ha: RG activation {:?} deferred prewarm aborted (epoch_changed): pushed {}/{} chunks ({} refused, {} dead_skipped) across {} workers in {} us",
            job.activated_rgs,
            report.chunks_pushed,
            report.total_chunks.saturating_mul(worker_count),
            report.chunks_refused,
            report.dead_workers_skipped,
            worker_count,
            elapsed_us,
        );
    } else {
        eprintln!(
            "xpf-ha: RG activation {:?} deferred prewarm done: pushed {}/{} chunks ({} keys, {} refused, {} dead_skipped) across {} workers in {} us",
            job.activated_rgs,
            report.chunks_pushed,
            report.total_chunks.saturating_mul(worker_count),
            report.total_keys,
            report.chunks_refused,
            report.dead_workers_skipped,
            worker_count,
            elapsed_us,
        );
    }
}
