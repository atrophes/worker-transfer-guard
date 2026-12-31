import { Worker } from "node:worker_threads";
import { cloneForWorker, RenderTokenFence } from "./transfer_guard.js";

const WORKER_URL = new URL("./hash_worker.js", import.meta.url);

export class WorkerTimeoutError extends Error {
  constructor(timeoutMs) {
    super(`Worker job timed out after ${timeoutMs} ms`);
    this.name = "WorkerTimeoutError";
    this.timeoutMs = timeoutMs;
  }
}

export class QueueFullError extends Error {
  constructor(maxQueue) {
    super(`WorkerTransferPool queue limit (${maxQueue}) exceeded`);
    this.name = "QueueFullError";
    this.maxQueue = maxQueue;
  }
}

function makeAbortError(signal) {
  if (signal && signal.reason instanceof Error) {
    return signal.reason;
  }
  const err = new Error("Worker job aborted");
  err.name = "AbortError";
  return err;
}

/**
 * Bounded Node.js worker_threads pool using safe clone-before-transfer semantics,
 * monotonic generation-token staleness rejection, backpressure, per-job timeouts/aborts,
 * and automatic worker crash/timeout replacement.
 */
export class WorkerTransferPool {
  #size;
  #maxQueue;
  #workers = new Set();
  #idle = [];
  #queue = [];
  #inFlight = new Set();
  #nextId = 1;
  #closed = false;
  #fence = new RenderTokenFence();
  #stats = {
    dispatched: 0,
    completed: 0,
    staleDropped: 0,
    timedOut: 0,
    aborted: 0,
    errors: 0,
    respawns: 0,
    bytesTransferred: 0,
  };

  constructor({ size = 4, maxQueue = 256 } = {}) {
    if (!Number.isInteger(size) || size < 1 || size > 32) {
      throw new RangeError("WorkerTransferPool size must be an integer between 1 and 32");
    }
    if (!Number.isInteger(maxQueue) || maxQueue < 1 || maxQueue > 10000) {
      throw new RangeError("WorkerTransferPool maxQueue must be an integer between 1 and 10000");
    }
    this.#size = size;
    this.#maxQueue = maxQueue;
    for (let i = 0; i < this.#size; i += 1) {
      this.#idle.push(this.#spawnWorker());
    }
  }

  #spawnWorker() {
    const worker = new Worker(WORKER_URL);
    this.#workers.add(worker);
    return worker;
  }

  /**
   * Dispatches a buffer to an available worker via transferList without detaching
   * the caller's original ArrayBuffer. Optionally returns `{ stale: true }` if a
   * newer `latestOnly` dispatch supersedes this call before completion.
   */
  processBuffer(
    sourceBytes,
    { delayMs = 0, latestOnly = false, timeoutMs = 0, signal = null, simulateError = false } = {},
  ) {
    if (this.#closed) {
      return Promise.reject(new Error("WorkerTransferPool is closed"));
    }
    if (signal?.aborted) {
      this.#stats.aborted += 1;
      return Promise.reject(makeAbortError(signal));
    }
    if (!Number.isFinite(timeoutMs) || timeoutMs < 0) {
      return Promise.reject(new RangeError("timeoutMs must be a non-negative number"));
    }

    const safeCopy = cloneForWorker(sourceBytes);
    if (this.#queue.length >= this.#maxQueue) {
      return Promise.reject(new QueueFullError(this.#maxQueue));
    }
    const jobToken = latestOnly ? this.#fence.next() : null;

    return new Promise((resolve, reject) => {
      const job = {
        id: this.#nextId++,
        safeCopy,
        delayMs,
        jobToken,
        timeoutMs,
        signal,
        simulateError,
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
          this.#workers.delete(worker);
          worker.terminate().catch(() => {});
          if (!this.#closed) {
            this.#idle.push(this.#spawnWorker());
            this.#stats.respawns += 1;
          }
        } else if (!this.#closed) {
          this.#idle.push(worker);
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
        if (job.jobToken !== null && !this.#fence.isCurrent(job.jobToken)) {
          this.#stats.staleDropped += 1;
          settle(null, {
            stale: true,
            jobToken: job.jobToken,
            latestToken: this.#fence.current,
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
        settle(new Error(`Worker exited unexpectedly with code ${code}`), null, { replaceWorker: true });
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
      worker.postMessage(
        {
          id: job.id,
          bytes: job.safeCopy,
          delayMs: job.delayMs,
          simulateError: job.simulateError,
        },
        [job.safeCopy.buffer],
      );
    }
  }

  stats() {
    return {
      poolSize: this.#size,
      maxQueue: this.#maxQueue,
      activeWorkers: this.#inFlight.size,
      idleWorkers: this.#idle.length,
      queued: this.#queue.length,
      closed: this.#closed,
      ...this.#stats,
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
      "# HELP worker_pool_bytes_transferred_total Total bytes transferred to workers",
      "# TYPE worker_pool_bytes_transferred_total counter",
      `worker_pool_bytes_transferred_total ${s.bytesTransferred}`,
      "# HELP worker_pool_active_workers Active busy workers",
      "# TYPE worker_pool_active_workers gauge",
      `worker_pool_active_workers ${s.activeWorkers}`,
      "# HELP worker_pool_queued_jobs Queued jobs awaiting an idle worker",
      "# TYPE worker_pool_queued_jobs gauge",
      `worker_pool_queued_jobs ${s.queued}`,
    ].join("\n");
  }

  async destroy() {
    if (this.#closed) return;
    this.#closed = true;
    while (this.#queue.length > 0) {
      const pending = this.#queue.shift();
      if (pending.signal && pending.onQueuedAbort) {
        pending.signal.removeEventListener("abort", pending.onQueuedAbort);
        pending.onQueuedAbort = null;
      }
      if (!pending.settled) {
        pending.settled = true;
        pending.reject(new Error("WorkerTransferPool destroyed before job started"));
      }
    }
    for (const active of Array.from(this.#inFlight)) {
      if (active.forceReject) {
        active.forceReject(new Error("WorkerTransferPool destroyed while job was in flight"));
      }
    }
    await Promise.all(Array.from(this.#workers, (w) => w.terminate()));
    this.#workers.clear();
    this.#idle = [];
  }
}
