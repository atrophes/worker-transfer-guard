# worker-transfer-guard

Zero-dependency ES module utilities (`MIT` license) for guarding browser Web Workers and Node.js `worker_threads` against:

1. **Detached `ArrayBuffer` crashes** (`cloneForWorker`, `isDetached`, `DetachedBufferError`) when passing binary payloads—including `ArrayBuffer`, sub-views (`DataView`/`Int32Array`), and `SharedArrayBuffer` views—via `postMessage(..., [buffer])` transfer lists.
2. **Out-of-order async worker / canvas completion races** (`RenderTokenFence`, `StaleJobError`, and `WorkerTransferPool` `latestOnly` mode).
3. **Worker stalls, unbounded queues, and silent pool shrinkage** (`WorkerTransferPool` with `maxQueue` backpressure / `QueueFullError`, per-job `timeoutMs` / `WorkerTimeoutError`, `AbortSignal` cancellation for queued & in-flight jobs, automatic replacement worker respawns on timeout/abort/crash, and `stats()` / `toPrometheusMetrics()`).
4. **Strict `Content-Security-Policy` worker breakages** (`buildStrictCspHeader`, `auditCspPolicy`, `summarizeCspViolation`, and bounded deduplicating `CspViolationTracker`).

## Requirements

- Node.js `22.0.0+` (uses native ES2024 `ArrayBuffer.prototype.detached` and `node:test`, zero npm dependencies).
- Works identically in modern browsers (`src/transfer_guard.js` has zero Node imports).

## Quick Start

```bash
npm test   # Runs 8/8 node:test assertions covering transfer detachment, SharedArrayBuffer views, pool concurrency, fences, backpressure, timeouts/aborts/respawns, and CSP auditing
npm run demo
npm run bench
```

## Measured Local Results (`Node v24.4.1`, Apple M2 Pro)

- **`npm test`:** `8/8` passing in `~364 ms`.
- **`npm run demo`:**
  - Naive `postMessage(..., [source.buffer])` leaves `source.byteLength === 0` (`detached: true`).
  - `WorkerTransferPool` keeps `source.byteLength === 65536` (`detached: false`) while transferring a disposable clone, drops stale out-of-order job `jobToken: 1` when `jobToken: 2` supersedes it, enforces `timeoutMs` with automatic worker respawn (`respawns: 1`), passes strict CSP audit (`findings: 0`), and deduplicates CSP violations via `CspViolationTracker`.
- **`npm run bench`:** `800` × `64 KiB` jobs (`50 MiB`) across `4` workers in `41.6 ms` (**`19,229` jobs/sec**, **`1,201.8 MiB/s`**, `source_intact: true`).
- **Headless Chromium verification:** Verified `src/transfer_guard.js` inside a real `Blob` Web Worker under `worker-src 'self' blob:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'` (`page_errors: []`, `sourceLen: 8192`, `copyDetachedAfterTransfer: true`, `subLen: 64`) with `CspViolationTracker` capturing intentional `new Function()` CSP violations cleanly.
