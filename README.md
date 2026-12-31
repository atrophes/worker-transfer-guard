# worker-transfer-guard

Zero-dependency ES module utilities (`MIT` license) for guarding browser Web Workers and Node.js `worker_threads` against:

1. **Detached `ArrayBuffer` crashes** (`cloneForWorker`, `isDetached`, `DetachedBufferError`, `BufferTooLargeError`) when passing binary payloads—including `ArrayBuffer`, `DataView`/`Buffer` sub-views, and `SharedArrayBuffer` views—via `postMessage(..., [buffer])` transfer lists, with optional `maxByteLength` bounds.
2. **Out-of-order async worker / canvas completion races** (`RenderTokenFence`, `StaleJobError`, and `WorkerTransferPool` `latestOnly` mode with independent `fenceKey` scopes).
3. **Worker stalls, unbounded queues, idle crashes, and silent pool shrinkage** (`WorkerTransferPool` with `maxQueue` backpressure / `QueueFullError`, `maxBufferBytes` guard, per-job `timeoutMs` / `WorkerTimeoutError`, `AbortSignal` cancellation for queued & in-flight jobs, automatic idle and active worker crash/timeout respawn with tracked termination cleanup, and `stats()` / `toPrometheusMetrics()` incl. `worker_pool_queue_rejected_total` and `worker_pool_duration_ms_{sum,count}`).
4. **Strict CSP Level 3 worker breakages** (`buildStrictCspHeader` with `script-src-attr 'none'` and `wss:` origin validation, `auditCspPolicy` enforcing first-directive-wins semantics across `script-src`, `script-src-elem`, `script-src-attr`, `worker-src`, `child-src`, `connect-src`, `object-src`, `base-uri`, and `frame-ancestors`, `summarizeCspViolation` redacting `data:`/`blob:` payloads and query strings, and `CspViolationTracker` with `toPrometheusMetrics()`).

## Requirements

- Node.js `22.0.0+` (uses native ES2024 `ArrayBuffer.prototype.detached` and `node:test`, zero npm dependencies).
- Works identically in modern browsers (`src/transfer_guard.js` has zero Node imports).

## Quick Start

```bash
npm test   # Runs 12/12 node:test assertions covering transfer detachment, SharedArrayBuffer & Buffer sub-views, maxByteLength, pool concurrency, scoped fences, backpressure, idle/active crash respawns, and CSP Level 3 auditing
npm run demo
npm run bench
```

## Measured Local Results (`Node v24.4.1`, Apple M2 Pro)

- **`npm test`:** `12/12` passing in `~523 ms`.
- **`npm run demo`:**
  - Naive `postMessage(..., [source.buffer])` leaves `source.byteLength === 0` (`detached: true`).
  - `WorkerTransferPool` keeps `source.byteLength === 65536` (`detached: false`) while transferring a disposable clone, drops stale out-of-order job `jobToken: 1` when `jobToken: 2` supersedes it, enforces `timeoutMs` with automatic worker respawn (`respawns: 1`), passes strict CSP Level 3 audit (`findings: 0`), and deduplicates CSP violations via `CspViolationTracker`.
- **`npm run bench`:** `800` × `64 KiB` jobs (`50 MiB`) across `4` workers in `33.41 ms` (**`23,947.7` jobs/sec**, **`1,496.7 MiB/s`**, `source_intact: true`).
- **Headless Chromium verification:** Verified `src/transfer_guard.js` inside a real `Blob` Web Worker under `worker-src 'self' blob:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'` (`page_errors: []`, `sourceLen: 8192`, `copyDetachedAfterTransfer: true`, `subLen: 64`) with `CspViolationTracker` capturing intentional `new Function()` CSP violations cleanly.
