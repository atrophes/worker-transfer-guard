import { performance } from "node:perf_hooks";
import { Worker } from "node:worker_threads";
import { cloneForWorker, RenderTokenFence } from "./transfer_guard.js";

const DEFAULT_WORKER_URL = new URL("./hash_worker.js", import.meta.url);
const DEFAULT_MAX_BUFFER_BYTES = 64 * 1024 * 1024;

export class WorkerTimeoutError extends Error {
  constructor(timeoutMs) {
    super(`Worker job timed out after ${timeoutMs} ms`);
    this.name = "WorkerTimeoutError";
    this.code = WORKER_POOL_ERROR_CODES.TIMEOUT;
    this.timeoutMs = timeoutMs;
  }
}

export class QueueFullError extends Error {
  constructor(maxQueue) {
    super(`WorkerTransferPool queue limit (${maxQueue}) exceeded`);
    this.name = "QueueFullError";
    this.code = WORKER_POOL_ERROR_CODES.QUEUE_FULL;
    this.maxQueue = maxQueue;
  }
}

/** Stable machine-readable codes for worker pool failures. */
export const WORKER_POOL_ERROR_CODES = Object.freeze({
  ABORTED: "ERR_WORKER_ABORTED",
  POOL_CLOSED: "ERR_POOL_CLOSED",
  POOL_DESTROYED: "ERR_POOL_DESTROYED",
  QUEUE_FULL: "ERR_QUEUE_FULL",
  TIMEOUT: "ERR_WORKER_TIMEOUT",
  WORKER_EXITED: "ERR_WORKER_EXITED",
});

function makeAbortError(signal) {
  if (signal && signal.reason instanceof Error) {
    if (signal.reason.name !== "AbortError") {
      return signal.reason;
    }
    const err = new Error(signal.reason.message || "Worker job aborted", { cause: signal.reason });
    err.name = "AbortError";
    err.code = WORKER_POOL_ERROR_CODES.ABORTED;
    return err;
  }
  const err = new Error("Worker job aborted");
  err.name = "AbortError";
  err.code = WORKER_POOL_ERROR_CODES.ABORTED;
  return err;
}

function makePoolError(message, code) {
  const err = new Error(message);
  err.name = "WorkerTransferPoolError";
  err.code = code;
  return err;
}

/**
 * Bounded Node.js worker_threads pool using safe clone-before-transfer semantics,
 * scoped monotonic generation-token staleness rejection, backpressure, bounded buffer size,
 * per-job timeouts/aborts, idle & active crash recovery, and clean worker termination tracking.
 */
export class WorkerTransferPool {
  #size;
  #maxQueue;
  #maxBufferBytes;
  #maxFences;
  #workerUrl;
  #workers = new Set();
  #terminating = new Set();
  #idle = [];
  #idleListeners = new WeakMap();
  #queue = [];
  #inFlight = new Set();
  #nextId = 1;
  #closed = false;
  #destroyPromise = null;
  #fences = new Map();
  #stats = {
    dispatched: 0,
    completed: 0,
    staleDropped: 0,
    queueRejected: 0,
    timedOut: 0,
    aborted: 0,
    errors: 0,
    respawns: 0,
    fencesEvicted: 0,
    bytesTransferred: 0,
    totalDurationMs: 0,
  };

  constructor({
    size = 4,
    maxQueue = 256,
    maxBufferBytes = DEFAULT_MAX_BUFFER_BYTES,
    maxFences = 256,
    workerUrl = DEFAULT_WORKER_URL,
  } = {}) {
    if (!Number.isInteger(size) || size < 1 || size > 32) {
      throw new RangeError("WorkerTransferPool size must be an integer between 1 and 32");
    }
    if (!Number.isInteger(maxQueue) || maxQueue < 1 || maxQueue > 10000) {
      throw new RangeError("WorkerTransferPool maxQueue must be an integer between 1 and 10000");
    }
    if (!Number.isInteger(maxBufferBytes) || maxBufferBytes < 1) {
      throw new RangeError("WorkerTransferPool maxBufferBytes must be a positive integer");
    }
    if (!Number.isInteger(maxFences) || maxFences < 1 || maxFences > 10000) {
      throw new RangeError("WorkerTransferPool maxFences must be an integer between 1 and 10000");
    }
    this.#size = size;
    this.#maxQueue = maxQueue;
    this.#maxBufferBytes = maxBufferBytes;
    this.#maxFences = maxFences;
    this.#workerUrl = workerUrl;
    for (let i = 0; i < this.#size; i += 1) {
      this.#pushIdle(this.#spawnWorker());
    }
  }

  #getFence(key = "default") {
    const normalized = key === undefined || key === null || key === "" ? "default" : String(key);
    let fence = this.#fences.get(normalized);
    if (fence) {
      this.#fences.delete(normalized);
      this.#fences.set(normalized, fence);
      return fence;
    }
    if (this.#fences.size >= this.#maxFences) {
      const oldestKey = this.#fences.keys().next().value;
      this.#fences.delete(oldestKey);
      this.#stats.fencesEvicted += 1;
    }
    fence = new RenderTokenFence();
    this.#fences.set(normalized, fence);
    return fence;
  }

  #spawnWorker() {
    const worker = new Worker(this.#workerUrl);
    this.#workers.add(worker);
    return worker;
  }

  #terminateWorker(worker) {
    this.#workers.delete(worker);
    const term = worker.terminate().catch(() => {});
    this.#terminating.add(term);
    term.finally(() => this.#terminating.delete(term));
  }

  #detachIdleListeners(worker) {
    const handlers = this.#idleListeners.get(worker);
    if (!handlers) return;
    worker.off("error", handlers.onIdleError);
    worker.off("exit", handlers.onIdleExit);
    this.#idleListeners.delete(worker);
  }

  #pushIdle(worker) {
    if (this.#closed) return;
    const handleIdleDeath = () => {
      this.#detachIdleListeners(worker);
      const idx = this.#idle.indexOf(worker);
      if (idx === -1) return;
      this.#idle.splice(idx, 1);
      this.#workers.delete(worker);
      if (this.#closed) return;
      this.#stats.errors += 1;
      this.#stats.respawns += 1;
      this.#pushIdle(this.#spawnWorker());
      this.#drain();
    };
    const handlers = {
      onIdleError: () => handleIdleDeath(),
      onIdleExit: () => handleIdleDeath(),
    };
    this.#idleListeners.set(worker, handlers);
    worker.on("error", handlers.onIdleError);
    worker.on("exit", handlers.onIdleExit);
    this.#idle.push(worker);
  }

  /**
   * Dispatches a buffer to an available worker via transferList without detaching
   * the caller's original ArrayBuffer. Optionally returns `{ stale: true }` if a
   * newer `latestOnly` dispatch on the same `fenceKey` supersedes this call before completion.
   */
  processBuffer(
    sourceBytes,
    {
      delayMs = 0,
      latestOnly = false,
      fenceKey = "default",
      timeoutMs = 0,
      signal = null,
      simulateError = false,
      postIdleExitMs = 0,
    } = {},
  ) {
    if (this.#closed) {
      return Promise.reject(makePoolError("WorkerTransferPool is closed", WORKER_POOL_ERROR_CODES.POOL_CLOSED));
    }
    if (signal?.aborted) {
      this.#stats.aborted += 1;
      return Promise.reject(makeAbortError(signal));
    }
    if (!Number.isFinite(timeoutMs) || timeoutMs < 0) {
      return Promise.reject(new RangeError("timeoutMs must be a non-negative number"));
    }

    let safeCopy;
    try {
      safeCopy = cloneForWorker(sourceBytes, { maxByteLength: this.#maxBufferBytes });
    } catch (err) {
      return Promise.reject(err);
    }
    if (this.#queue.length >= this.#maxQueue) {
      this.#stats.queueRejected += 1;
      return Promise.reject(new QueueFullError(this.#maxQueue));
    }
    const fence = latestOnly ? this.#getFence(fenceKey) : null;
    const jobToken = fence ? fence.next() : null;

    return new Promise((resolve, reject) => {
      const job = {
        id: this.#nextId++,
        safeCopy,
        delayMs,
        fence,
        jobToken,
        timeoutMs,
        signal,
        simulateError,
        postIdleExitMs,
        startedAtMs: 0,
        settled: false,
        onQueuedAbort: null,
        forceReject: null,
        resolve,
        reject,
      };

      if (signal) {
        job.onQueuedAbort = () => {
          const idx = this.#queue.indexOf(job);
          if (idx === -1 || job.settled) return;
          this.#queue.splice(idx, 1);
          job.settled = true;
          this.#stats.aborted += 1;
          job.reject(makeAbortError(signal));
        };
        signal.addEventListener("abort", job.onQueuedAbort, { once: true });
      }

      this.#queue.push(job);
      this.#drain();
    });
  }

  #drain() {
    while (!this.#closed && this.#idle.length > 0 && this.#queue.length > 0) {
      const job = this.#queue.shift();
      if (job.settled) continue;

      if (job.signal && job.onQueuedAbort) {
        job.signal.removeEventListener("abort", job.onQueuedAbort);
        job.onQueuedAbort = null;
      }
      if (job.signal?.aborted) {
        job.settled = true;
        this.#stats.aborted += 1;
        job.reject(makeAbortError(job.signal));
        continue;
      }

      const worker = this.#idle.pop();
      this.#detachIdleListeners(worker);
      job.startedAtMs = performance.now();
      this.#stats.dispatched += 1;
      this.#stats.bytesTransferred += job.safeCopy.byteLength;

      let timeoutId = null;
      let onAbort = null;

      const cleanup = () => {
        worker.off("message", onMessage);
        worker.off("error", onError);
        worker.off("exit", onExit);
        if (timeoutId !== null) {
          clearTimeout(timeoutId);
          timeoutId = null;
        }
        if (job.signal && onAbort) {
          job.signal.removeEventListener("abort", onAbort);
          onAbort = null;
        }
        this.#inFlight.delete(job);
      };

      const settle = (err, value, { replaceWorker = false } = {}) => {
        if (job.settled) return;
        job.settled = true;
        cleanup();

        if (replaceWorker) {
          this.#terminateWorker(worker);
          if (!this.#closed) {
            this.#pushIdle(this.#spawnWorker());
            this.#stats.respawns += 1;
          }
        } else if (!this.#closed) {
          this.#pushIdle(worker);
        }

        if (!this.#closed) {
          this.#drain();
        }
        if (err) {
          job.reject(err);
        } else {
          job.resolve(value);
        }
      };

      job.forceReject = (err) => {
        settle(err, null, { replaceWorker: false });
      };

      const onMessage = (msg) => {
        if (msg.id !== job.id) return;
        this.#stats.completed += 1;
        this.#stats.totalDurationMs += Math.max(0, performance.now() - job.startedAtMs);
        if (job.fence && !job.fence.isCurrent(job.jobToken)) {
          this.#stats.staleDropped += 1;
          settle(null, {
            stale: true,
            jobToken: job.jobToken,
            latestToken: job.fence.current,
            sha256: msg.sha256,
            byteLength: msg.byteLength,
          });
          return;
        }
        settle(null, {
          stale: false,
          jobToken: job.jobToken,
          sha256: msg.sha256,
          byteLength: msg.byteLength,
        });
      };

      const onError = (err) => {
        this.#stats.errors += 1;
        settle(err, null, { replaceWorker: true });
      };

      const onExit = (code) => {
        if (job.settled) return;
        this.#stats.errors += 1;
        const err = makePoolError(
          `Worker exited unexpectedly with code ${code}`,
          WORKER_POOL_ERROR_CODES.WORKER_EXITED,
        );
        settle(err, null, { replaceWorker: true });
      };

      if (job.timeoutMs > 0) {
        timeoutId = setTimeout(() => {
          this.#stats.timedOut += 1;
          settle(new WorkerTimeoutError(job.timeoutMs), null, { replaceWorker: true });
        }, job.timeoutMs);
      }

      if (job.signal) {
        onAbort = () => {
          this.#stats.aborted += 1;
          settle(makeAbortError(job.signal), null, { replaceWorker: true });
        };
        job.signal.addEventListener("abort", onAbort, { once: true });
      }

      this.#inFlight.add(job);
      worker.on("message", onMessage);
      worker.on("error", onError);
      worker.on("exit", onExit);
      try {
        worker.postMessage(
          {
            id: job.id,
            bytes: job.safeCopy,
            delayMs: job.delayMs,
            simulateError: job.simulateError,
            postIdleExitMs: job.postIdleExitMs,
          },
          [job.safeCopy.buffer],
        );
      } catch (err) {
        this.#stats.errors += 1;
        settle(err, null, { replaceWorker: true });
      }
    }
  }

  stats() {
    const avgDurationMs =
      this.#stats.completed > 0
        ? Number((this.#stats.totalDurationMs / this.#stats.completed).toFixed(3))
        : 0;
    return {
      poolSize: this.#size,
      maxQueue: this.#maxQueue,
      maxBufferBytes: this.#maxBufferBytes,
      maxFences: this.#maxFences,
      activeWorkers: this.#inFlight.size,
      idleWorkers: this.#idle.length,
      queued: this.#queue.length,
      activeFences: this.#fences.size,
      closed: this.#closed,
      ...this.#stats,
      totalDurationMs: Number(this.#stats.totalDurationMs.toFixed(3)),
      avgDurationMs,
    };
  }

  toPrometheusMetrics() {
    const s = this.stats();
    return [
      "# HELP worker_pool_dispatched_total Total worker jobs dispatched",
      "# TYPE worker_pool_dispatched_total counter",
      `worker_pool_dispatched_total ${s.dispatched}`,
      "# HELP worker_pool_completed_total Total worker jobs completed",
      "# TYPE worker_pool_completed_total counter",
      `worker_pool_completed_total ${s.completed}`,
      "# HELP worker_pool_stale_dropped_total Stale latestOnly completions dropped",
      "# TYPE worker_pool_stale_dropped_total counter",
      `worker_pool_stale_dropped_total ${s.staleDropped}`,
      "# HELP worker_pool_queue_rejected_total Jobs rejected by maxQueue backpressure",
      "# TYPE worker_pool_queue_rejected_total counter",
      `worker_pool_queue_rejected_total ${s.queueRejected}`,
      "# HELP worker_pool_timed_out_total Timed-out worker jobs",
      "# TYPE worker_pool_timed_out_total counter",
      `worker_pool_timed_out_total ${s.timedOut}`,
      "# HELP worker_pool_aborted_total Aborted worker jobs",
      "# TYPE worker_pool_aborted_total counter",
      `worker_pool_aborted_total ${s.aborted}`,
      "# HELP worker_pool_errors_total Unexpected worker errors or exits",
      "# TYPE worker_pool_errors_total counter",
      `worker_pool_errors_total ${s.errors}`,
      "# HELP worker_pool_respawns_total Replacement workers spawned",
      "# TYPE worker_pool_respawns_total counter",
      `worker_pool_respawns_total ${s.respawns}`,
      "# HELP worker_pool_fences_evicted_total Least-recently-used fence scopes evicted",
      "# TYPE worker_pool_fences_evicted_total counter",
      `worker_pool_fences_evicted_total ${s.fencesEvicted}`,
      "# HELP worker_pool_bytes_transferred_total Total bytes transferred to workers",
      "# TYPE worker_pool_bytes_transferred_total counter",
      `worker_pool_bytes_transferred_total ${s.bytesTransferred}`,
      "# HELP worker_pool_duration_ms_sum Total completed worker job duration in milliseconds",
      "# TYPE worker_pool_duration_ms_sum counter",
      `worker_pool_duration_ms_sum ${s.totalDurationMs}`,
      "# HELP worker_pool_duration_ms_count Count of completed worker jobs timed",
      "# TYPE worker_pool_duration_ms_count counter",
      `worker_pool_duration_ms_count ${s.completed}`,
      "# HELP worker_pool_active_workers Active busy workers",
      "# TYPE worker_pool_active_workers gauge",
      `worker_pool_active_workers ${s.activeWorkers}`,
      "# HELP worker_pool_queued_jobs Queued jobs awaiting an idle worker",
      "# TYPE worker_pool_queued_jobs gauge",
      `worker_pool_queued_jobs ${s.queued}`,
      "# HELP worker_pool_fences_active Tracked latestOnly fenceKey scopes",
      "# TYPE worker_pool_fences_active gauge",
      `worker_pool_fences_active ${s.activeFences}`,
    ].join("\n");
  }

  async destroy() {
    if (this.#destroyPromise) {
      return this.#destroyPromise;
    }
    this.#closed = true;
    this.#destroyPromise = (async () => {
      while (this.#queue.length > 0) {
        const pending = this.#queue.shift();
        if (pending.signal && pending.onQueuedAbort) {
          pending.signal.removeEventListener("abort", pending.onQueuedAbort);
          pending.onQueuedAbort = null;
        }
        if (!pending.settled) {
          pending.settled = true;
          pending.reject(makePoolError(
            "WorkerTransferPool destroyed before job started",
            WORKER_POOL_ERROR_CODES.POOL_DESTROYED,
          ));
        }
      }
      for (const active of Array.from(this.#inFlight)) {
        if (active.forceReject) {
          active.forceReject(makePoolError(
            "WorkerTransferPool destroyed while job was in flight",
            WORKER_POOL_ERROR_CODES.POOL_DESTROYED,
          ));
        }
      }
      for (const w of this.#workers) {
        this.#detachIdleListeners(w);
      }
      await Promise.all([
        ...Array.from(this.#workers, (w) => w.terminate().catch(() => {})),
        ...Array.from(this.#terminating),
      ]);
      this.#workers.clear();
      this.#idle = [];
      this.#fences.clear();
    })();
    return this.#destroyPromise;
  }
}
