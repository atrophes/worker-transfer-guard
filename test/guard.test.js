import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";
import { Worker } from "node:worker_threads";
import {
  auditCspPolicy,
  BufferTooLargeError,
  buildStrictCspHeader,
  cloneForWorker,
  CspViolationTracker,
  DetachedBufferError,
  isDetached,
  RenderTokenFence,
  summarizeCspViolation,
  TRANSFER_GUARD_ERROR_CODES,
} from "../src/transfer_guard.js";
import {
  QueueFullError,
  WORKER_POOL_ERROR_CODES,
  WorkerTimeoutError,
  WorkerTransferPool,
} from "../src/worker_pool.js";

test("naive transferList detaches source buffer whereas cloneForWorker preserves ArrayBuffer, sub-views, and SharedArrayBuffer views", async () => {
  const naive = new Uint8Array(4096).fill(7);
  const w = new Worker(new URL("../src/hash_worker.js", import.meta.url));
  const msg = await new Promise((resolve) => {
    w.once("message", resolve);
    w.postMessage({ id: 1, bytes: naive }, [naive.buffer]);
  });
  await w.terminate();

  assert.equal(naive.byteLength, 0);
  assert.equal(isDetached(naive), true);
  assert.equal(msg.byteLength, 4096);
  assert.throws(
    () => cloneForWorker(naive),
    (err) => err instanceof DetachedBufferError && err.code === TRANSFER_GUARD_ERROR_CODES.DETACHED_BUFFER,
  );

  const backing = new Uint8Array([10, 20, 30, 40, 50, 60]);
  const subView = new DataView(backing.buffer, 2, 3);
  const clonedSub = cloneForWorker(subView);
  assert.deepEqual(Array.from(clonedSub), [30, 40, 50]);
  assert.equal(clonedSub.buffer instanceof ArrayBuffer, true);
  assert.equal(isDetached(backing), false);

  const sab = new SharedArrayBuffer(8);
  const sabInts = new Int32Array(sab);
  sabInts[0] = 0x11223344;
  sabInts[1] = 0x55667788;
  assert.equal(isDetached(sab), false);
  const clonedSab = cloneForWorker(sabInts);
  assert.equal(clonedSab.buffer instanceof ArrayBuffer, true);
  assert.equal(clonedSab.byteLength, 8);

  const safe = new Uint8Array(4096).fill(7);
  const expectedSha = createHash("sha256").update(safe).digest("hex");
  const pool = new WorkerTransferPool({ size: 2 });
  try {
    const out = await pool.processBuffer(safe);
    assert.equal(out.sha256, expectedSha);
    assert.equal(safe.byteLength, 4096);
    assert.equal(isDetached(safe), false);

    const sabOut = await pool.processBuffer(sabInts);
    assert.equal(sabOut.byteLength, 8);
    assert.equal(sabOut.sha256, createHash("sha256").update(clonedSab).digest("hex"));
  } finally {
    await pool.destroy();
  }
});

test("WorkerTransferPool processes 16 concurrent buffers cleanly and exposes stats and Prometheus metrics", async () => {
  const pool = new WorkerTransferPool({ size: 4 });
  try {
    const inputs = Array.from({ length: 16 }, (_, idx) => {
      const buf = new Uint8Array(1024);
      buf.fill(idx + 1);
      return buf;
    });
    const results = await Promise.all(inputs.map((b) => pool.processBuffer(b)));
    for (let i = 0; i < inputs.length; i += 1) {
      const expected = createHash("sha256").update(inputs[i]).digest("hex");
      assert.equal(results[i].sha256, expected);
      assert.equal(results[i].stale, false);
      assert.equal(inputs[i].byteLength, 1024);
    }

    const st = pool.stats();
    assert.equal(st.poolSize, 4);
    assert.equal(st.dispatched, 16);
    assert.equal(st.completed, 16);
    assert.equal(st.bytesTransferred, 16 * 1024);
    assert.equal(st.activeWorkers, 0);
    assert.equal(st.idleWorkers, 4);

    const prom = pool.toPrometheusMetrics();
    assert.match(prom, /worker_pool_completed_total 16/);
    assert.match(prom, /worker_pool_bytes_transferred_total 16384/);
  } finally {
    await pool.destroy();
  }
});

test("RenderTokenFence and WorkerTransferPool latestOnly drop stale out-of-order completions", async () => {
  const fence = new RenderTokenFence();
  const t1 = fence.next();
  const t2 = fence.next();
  assert.equal(fence.isCurrent(t1), false);
  assert.equal(fence.isCurrent(t2), true);
  assert.throws(() => fence.assertCurrent(t1), /Stale worker completion ignored/);

  const pool = new WorkerTransferPool({ size: 2 });
  try {
    const payload = new Uint8Array(2048).fill(9);
    const slowJob = pool.processBuffer(payload, { delayMs: 45, latestOnly: true });
    const fastJob = pool.processBuffer(payload, { delayMs: 5, latestOnly: true });
    const [slowRes, fastRes] = await Promise.all([slowJob, fastJob]);

    assert.equal(slowRes.stale, true);
    assert.equal(slowRes.jobToken, 1);
    assert.equal(slowRes.latestToken, 2);
    assert.equal(fastRes.stale, false);
    assert.equal(fastRes.jobToken, 2);
    assert.equal(pool.stats().staleDropped, 1);
  } finally {
    await pool.destroy();
  }
});

test("buildStrictCspHeader, auditCspPolicy, summarizeCspViolation, and CspViolationTracker enforce strict worker CSP", () => {
  const strictHeader = buildStrictCspHeader({
    allowBlobWorker: true,
    connectOrigins: ["https://api.example.test/v1/ignored-path"],
    requireTrustedTypes: true,
  });
  assert.match(strictHeader, /worker-src 'self' blob:/);
  assert.match(strictHeader, /connect-src 'self' https:\/\/api\.example\.test/);
  assert.match(strictHeader, /require-trusted-types-for 'script'/);
  assert.equal(auditCspPolicy(strictHeader).ok, true);

  const leakyAudit = auditCspPolicy(
    "default-src *; script-src 'self' 'unsafe-eval' 'unsafe-inline' data:",
  );
  assert.equal(leakyAudit.ok, false);
  const rules = new Set(leakyAudit.findings.map((f) => f.rule));
  assert.equal(rules.has("no-unsafe-eval"), true);
  assert.equal(rules.has("no-unsafe-inline-script"), true);
  assert.equal(rules.has("no-data-script-or-worker"), true);
  assert.equal(rules.has("explicit-worker-src"), true);
  assert.equal(rules.has("require-object-none"), true);
  assert.equal(rules.has("require-base-uri"), true);
  assert.equal(rules.has("require-frame-ancestors"), true);

  const telemetry = summarizeCspViolation({
    violatedDirective: "worker-src",
    effectiveDirective: "worker-src",
    blockedURI: "https://cdn.example.net/worker.js?token=secret123",
    sourceFile: "https://app.example.test/main.js?v=9",
    lineNumber: 42,
  });
  assert.equal(telemetry.blockedTarget, "https://cdn.example.net/worker.js");
  assert.equal(telemetry.sourceFile, "https://app.example.test/main.js");
  assert.equal(telemetry.lineNumber, 42);

  const tracker = new CspViolationTracker({ maxEntries: 2 });
  tracker.record({ effectiveDirective: "worker-src", blockedURI: "https://a.test/w.js?x=1", sourceFile: "https://app.test/a.js", lineNumber: 1 });
  tracker.record({ effectiveDirective: "worker-src", blockedURI: "https://a.test/w.js?x=2", sourceFile: "https://app.test/a.js", lineNumber: 1 });
  tracker.record({ effectiveDirective: "script-src", blockedURI: "eval", sourceFile: "https://app.test/b.js", lineNumber: 2 });
  tracker.record({ effectiveDirective: "script-src", blockedURI: "inline", sourceFile: "https://app.test/c.js", lineNumber: 3 });
  const snap = tracker.snapshot();
  assert.equal(snap.totalEvents, 4);
  assert.equal(snap.uniqueEntries, 2);
});

test("WorkerTransferPool enforces bounded maxQueue backpressure", async () => {
  const pool = new WorkerTransferPool({ size: 1, maxQueue: 2 });
  try {
    const payload = new Uint8Array(512).fill(3);
    const inFlight = pool.processBuffer(payload, { delayMs: 40 });
    const q1 = pool.processBuffer(payload);
    const q2 = pool.processBuffer(payload);
    await assert.rejects(() => pool.processBuffer(payload), QueueFullError);

    const done = await Promise.all([inFlight, q1, q2]);
    assert.equal(done.length, 3);
    assert.equal(pool.stats().completed, 3);
  } finally {
    await pool.destroy();
  }
});

test("library failures expose stable machine-readable error codes", async () => {
  const pool = new WorkerTransferPool({ size: 1, maxQueue: 1, maxBufferBytes: 64 });
  try {
    await assert.rejects(
      () => pool.processBuffer(new Uint8Array(65)),
      (err) => err instanceof BufferTooLargeError && err.code === TRANSFER_GUARD_ERROR_CODES.BUFFER_TOO_LARGE,
    );

    const payload = new Uint8Array(16);
    const slow = pool.processBuffer(payload, { delayMs: 60 });
    const queued = pool.processBuffer(payload);
    await assert.rejects(
      () => pool.processBuffer(payload),
      (err) => err instanceof QueueFullError && err.code === WORKER_POOL_ERROR_CODES.QUEUE_FULL,
    );
    await Promise.all([slow, queued]);

    await assert.rejects(
      () => pool.processBuffer(payload, { delayMs: 80, timeoutMs: 10 }),
      (err) => err instanceof WorkerTimeoutError && err.code === WORKER_POOL_ERROR_CODES.TIMEOUT,
    );

    const abortController = new AbortController();
    abortController.abort();
    await assert.rejects(
      () => pool.processBuffer(payload, { signal: abortController.signal }),
      (err) => err.name === "AbortError" && err.code === WORKER_POOL_ERROR_CODES.ABORTED,
    );
  } finally {
    await pool.destroy();
  }

  const closedPool = new WorkerTransferPool({ size: 1 });
  await closedPool.destroy();
  await assert.rejects(
    () => closedPool.processBuffer(new Uint8Array(1)),
    (err) => err.code === WORKER_POOL_ERROR_CODES.POOL_CLOSED,
  );
});

test("AbortSignal cancels queued and in-flight jobs while keeping pool concurrency intact", async () => {
  const pool = new WorkerTransferPool({ size: 1, maxQueue: 4 });
  try {
    const payload = new Uint8Array(1024).fill(5);
    const inFlightCtrl = new AbortController();
    const queuedCtrl = new AbortController();

    const pActive = pool.processBuffer(payload, { delayMs: 120, signal: inFlightCtrl.signal });
    const pQueued = pool.processBuffer(payload, { signal: queuedCtrl.signal });

    queuedCtrl.abort();
    await assert.rejects(() => pQueued, { name: "AbortError" });

    inFlightCtrl.abort();
    await assert.rejects(() => pActive, { name: "AbortError" });

    const followUp = await pool.processBuffer(payload);
    assert.equal(followUp.byteLength, 1024);
    const st = pool.stats();
    assert.equal(st.aborted, 2);
    assert.equal(st.respawns, 1);
    assert.equal(st.idleWorkers, 1);
  } finally {
    await pool.destroy();
  }
});

test("timeoutMs terminates stalled worker, rejects with WorkerTimeoutError, and respawns replacement", async () => {
  const pool = new WorkerTransferPool({ size: 1 });
  try {
    const payload = new Uint8Array(1024).fill(11);
    await assert.rejects(
      () => pool.processBuffer(payload, { delayMs: 150, timeoutMs: 20 }),
      WorkerTimeoutError,
    );

    const healthy = await pool.processBuffer(payload, { timeoutMs: 500 });
    assert.equal(healthy.byteLength, 1024);
    const st = pool.stats();
    assert.equal(st.timedOut, 1);
    assert.equal(st.respawns, 1);
    assert.equal(st.completed, 1);
  } finally {
    await pool.destroy();
  }
});

test("unexpected worker error respawns a healthy replacement without shrinking pool capacity", async () => {
  const pool = new WorkerTransferPool({ size: 2 });
  try {
    const payload = new Uint8Array(2048).fill(13);
    await assert.rejects(
      () => pool.processBuffer(payload, { simulateError: true }),
      /Simulated worker crash/,
    );

    const nextTwo = await Promise.all([
      pool.processBuffer(payload),
      pool.processBuffer(payload),
    ]);
    assert.equal(nextTwo.length, 2);
    assert.equal(nextTwo[0].byteLength, 2048);
    assert.equal(nextTwo[1].byteLength, 2048);

    const st = pool.stats();
    assert.equal(st.errors, 1);
    assert.equal(st.respawns, 1);
    assert.equal(st.idleWorkers, 2);
  } finally {
    await pool.destroy();
  }
});

test("cloneForWorker enforces maxByteLength and safely slices Node Buffer pool sub-views", () => {
  const large = Buffer.alloc(1024, 0x33);
  const sub = large.subarray(100, 164);
  const cloned = cloneForWorker(sub, { maxByteLength: 64 });
  assert.equal(cloned.byteLength, 64);
  assert.equal(cloned[0], 0x33);
  assert.equal(cloned.buffer.byteLength, 64);
  assert.equal(isDetached(large), false);

  assert.throws(
    () => cloneForWorker(large, { maxByteLength: 512 }),
    BufferTooLargeError,
  );
  assert.throws(
    () => cloneForWorker(large, { maxByteLength: -1 }),
    RangeError,
  );
});

test("auditCspPolicy enforces CSP Level 3 directives, first-directive-wins, and CspViolationTracker redacts data/blob URIs", () => {
  const mixedBypass = auditCspPolicy(
    "default-src 'self'; script-src 'self'; script-src 'none'; script-src-elem 'self' blob: 'UNSAFE-EVAL'; script-src-attr 'unsafe-inline' 'unsafe-hashes'; connect-src 'self' http://api.example.test ws://socket.example.test; worker-src 'self' blob:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
  );
  assert.equal(mixedBypass.ok, false);
  const rules = new Set(mixedBypass.findings.map((f) => f.rule));
  assert.equal(rules.has("no-duplicate-directive"), true);
  assert.equal(rules.has("no-unsafe-eval"), true);
  assert.equal(rules.has("no-unsafe-inline-script"), true);
  assert.equal(rules.has("no-unsafe-hashes"), true);
  assert.equal(rules.has("no-blob-script"), true);
  assert.equal(rules.has("no-insecure-scheme"), true);

  // Confirm first-directive-wins did not overwrite script-src 'self' with later script-src 'none'
  assert.deepEqual(mixedBypass.directives["script-src"], ["'self'"]);

  const strictWithWss = buildStrictCspHeader({
    allowBlobWorker: true,
    connectOrigins: ["wss://stream.example.test/ws?token=abc"],
  });
  assert.match(strictWithWss, /script-src-attr 'none'/);
  assert.match(strictWithWss, /connect-src 'self' wss:\/\/stream\.example\.test/);
  assert.equal(auditCspPolicy(strictWithWss).ok, true);

  const tracker = new CspViolationTracker({ maxEntries: 5 });
  const dataHit = tracker.record({
    effectiveDirective: "script-src-elem",
    blockedURI: "data:text/javascript;base64,YWxlcnQoMSk=",
    sourceFile: "blob:https://app.example.test/4b8d1f2a-secret-path",
    lineNumber: 9,
  });
  assert.equal(dataHit.blockedTarget, "data:");
  assert.equal(dataHit.sourceFile, "blob:https://app.example.test");

  const prom = tracker.toPrometheusMetrics();
  assert.match(prom, /csp_violations_total 1/);
  assert.match(prom, /csp_violations_unique 1/);
  tracker.clear();
  assert.equal(tracker.snapshot().totalEvents, 0);
});

test("idle worker unexpected exit respawns automatically and pool enforces maxBufferBytes and telemetry", async () => {
  const pool = new WorkerTransferPool({ size: 1, maxQueue: 1, maxBufferBytes: 2048 });
  try {
    const okBuf = new Uint8Array(512).fill(9);
    await pool.processBuffer(okBuf, { postIdleExitMs: 15 });

    // Wait briefly so the idle worker crashes and is respawned while sitting in #idle.
    await new Promise((r) => setTimeout(r, 60));

    const recovered = await pool.processBuffer(okBuf);
    assert.equal(recovered.byteLength, 512);

    await assert.rejects(
      () => pool.processBuffer(new Uint8Array(4096)),
      BufferTooLargeError,
    );

    const slow = pool.processBuffer(okBuf, { delayMs: 40 });
    const queued = pool.processBuffer(okBuf);
    await assert.rejects(() => pool.processBuffer(okBuf), QueueFullError);
    await Promise.all([slow, queued]);

    const st = pool.stats();
    assert.equal(st.errors >= 1, true);
    assert.equal(st.respawns >= 1, true);
    assert.equal(st.queueRejected, 1);
    assert.equal(st.idleWorkers, 1);
    assert.equal(st.completed, 4);
    assert.equal(st.avgDurationMs >= 0, true);

    const prom = pool.toPrometheusMetrics();
    assert.match(prom, /worker_pool_queue_rejected_total 1/);
    assert.match(prom, /worker_pool_duration_ms_count 4/);
  } finally {
    await pool.destroy();
  }
});

test("latestOnly supports independent fenceKey scopes without cross-channel cancellation", async () => {
  const pool = new WorkerTransferPool({ size: 2 });
  try {
    const payload = new Uint8Array(1024).fill(2);
    const previewSlow = pool.processBuffer(payload, { delayMs: 45, latestOnly: true, fenceKey: "preview" });
    const previewFast = pool.processBuffer(payload, { delayMs: 5, latestOnly: true, fenceKey: "preview" });
    const exportJob = pool.processBuffer(payload, { delayMs: 30, latestOnly: true, fenceKey: "export" });

    const [pSlow, pFast, eRes] = await Promise.all([previewSlow, previewFast, exportJob]);
    assert.equal(pSlow.stale, true);
    assert.equal(pFast.stale, false);
    assert.equal(eRes.stale, false);
    assert.equal(eRes.jobToken, 1);
  } finally {
    await pool.destroy();
  }
});

test("auditCspPolicy catches filesystem:, wildcard subdomains/schemes, missing script-src, and buildStrictCspHeader rejects wildcards", () => {
  const wildcardAudit = auditCspPolicy(
    "script-src 'self' https://*.cdn.example.net filesystem: data:text/javascript; worker-src 'self' https:* filesystem:https://app.example.test; object-src 'none'; base-uri *.example.com; frame-ancestors 'none'",
  );
  assert.equal(wildcardAudit.ok, false);
  const rules = new Set(wildcardAudit.findings.map((f) => f.rule));
  assert.equal(rules.has("no-wildcard-source"), true);
  assert.equal(rules.has("no-filesystem-script-or-worker"), true);
  assert.equal(rules.has("no-data-script-or-worker"), true);
  assert.equal(rules.has("require-base-uri"), true);

  const emptyAudit = auditCspPolicy("");
  assert.equal(emptyAudit.ok, false);
  assert.equal(emptyAudit.findings.some((f) => f.rule === "explicit-script-src"), true);

  assert.throws(
    () => buildStrictCspHeader({ connectOrigins: ["https://*.example.com"] }),
    /Wildcard CSP/,
  );

  const fsSummary = summarizeCspViolation({
    effectiveDirective: "worker-src",
    blockedURI: "filesystem:https://app.example.test/temporary/worker.js?token=leak",
    sourceFile: "https://app.example.test/main.js?v=1",
    lineNumber: 12,
  });
  assert.equal(fsSummary.blockedTarget, "filesystem:https://app.example.test");
});

test("WorkerTransferPool bounds #fences via LRU eviction, handles numeric fenceKey 0, and supports concurrent destroy()", async () => {
  assert.throws(() => new WorkerTransferPool({ maxFences: 0 }), RangeError);

  const pool = new WorkerTransferPool({ size: 2, maxFences: 2 });
  try {
    const payload = new Uint8Array(512).fill(4);
    const r0 = await pool.processBuffer(payload, { latestOnly: true, fenceKey: 0 });
    assert.equal(r0.jobToken, 1);

    await pool.processBuffer(payload, { latestOnly: true, fenceKey: "k1" });
    // Touch fenceKey 0 again so k1 becomes LRU and gets evicted when k2 arrives.
    const r0Second = await pool.processBuffer(payload, { latestOnly: true, fenceKey: 0 });
    assert.equal(r0Second.jobToken, 2);

    await pool.processBuffer(payload, { latestOnly: true, fenceKey: "k2" });
    // k1 was evicted, so a new dispatch on k1 starts fresh at jobToken 1.
    const rk1Reset = await pool.processBuffer(payload, { latestOnly: true, fenceKey: "k1" });
    assert.equal(rk1Reset.jobToken, 1);

    const st = pool.stats();
    assert.equal(st.maxFences, 2);
    assert.equal(st.activeFences, 2);
    assert.equal(st.fencesEvicted, 2);

    const prom = pool.toPrometheusMetrics();
    assert.match(prom, /worker_pool_fences_evicted_total 2/);
    assert.match(prom, /worker_pool_fences_active 2/);
  } finally {
    await Promise.all([pool.destroy(), pool.destroy()]);
    assert.equal(pool.stats().activeFences, 0);
    assert.equal(pool.stats().closed, true);
  }
});
