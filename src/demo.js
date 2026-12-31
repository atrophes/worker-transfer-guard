import { Worker } from "node:worker_threads";
import {
  auditCspPolicy,
  buildStrictCspHeader,
  CspViolationTracker,
  isDetached,
} from "./transfer_guard.js";
import { WorkerTimeoutError, WorkerTransferPool } from "./worker_pool.js";

async function demonstrateNaiveDetachment() {
  const source = new Uint8Array(64 * 1024).fill(0x2a);
  const worker = new Worker(new URL("./hash_worker.js", import.meta.url));
  await new Promise((resolve) => {
    worker.once("message", resolve);
    worker.postMessage({ id: 1, bytes: source }, [source.buffer]);
  });
  await worker.terminate();
  return {
    naiveSourceByteLengthAfterTransfer: source.byteLength,
    naiveSourceDetached: isDetached(source),
  };
}

async function main() {
  const naive = await demonstrateNaiveDetachment();

  const pool = new WorkerTransferPool({ size: 2, maxQueue: 32 });
  const source = new Uint8Array(64 * 1024).fill(0x2a);
  const guarded = await pool.processBuffer(source);

  const slowStale = pool.processBuffer(source, { delayMs: 40, latestOnly: true });
  const fastFresh = pool.processBuffer(source, { delayMs: 5, latestOnly: true });
  const [rSlow, rFast] = await Promise.all([slowStale, fastFresh]);

  let timedOut = false;
  try {
    await pool.processBuffer(source, { delayMs: 120, timeoutMs: 15 });
  } catch (err) {
    timedOut = err instanceof WorkerTimeoutError;
  }
  const recovered = await pool.processBuffer(source);
  const poolStats = pool.stats();
  await pool.destroy();

  const cspHeader = buildStrictCspHeader({ allowBlobWorker: true });
  const cspAudit = auditCspPolicy(cspHeader);
  const tracker = new CspViolationTracker({ maxEntries: 10 });
  tracker.record({
    effectiveDirective: "script-src",
    blockedURI: "eval",
    sourceFile: "https://app.example.test/main.js?v=1",
    lineNumber: 37,
  });

  console.log(
    JSON.stringify(
      {
        naive,
        guarded: {
          sourceByteLengthAfterTransfer: source.byteLength,
          sourceDetached: isDetached(source),
          workerSha256Prefix: guarded.sha256.slice(0, 16),
        },
        raceGuard: {
          slowStale: { stale: rSlow.stale, jobToken: rSlow.jobToken, latestToken: rSlow.latestToken },
          fastFresh: { stale: rFast.stale, jobToken: rFast.jobToken },
        },
        resilience: {
          timedOut,
          recoveredByteLength: recovered.byteLength,
          respawns: poolStats.respawns,
          completed: poolStats.completed,
        },
        cspAudit: { ok: cspAudit.ok, findings: cspAudit.findings.length },
        cspTelemetry: tracker.snapshot(),
      },
      null,
      2,
    ),
  );
}

main().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
