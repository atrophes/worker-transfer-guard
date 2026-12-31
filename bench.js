import { performance } from "node:perf_hooks";
import { WorkerTransferPool } from "./src/worker_pool.js";
import { isDetached } from "./src/transfer_guard.js";

async function runBench() {
  const chunkBytes = 64 * 1024;
  const jobs = 800;
  const workers = 4;
  const source = new Uint8Array(chunkBytes).fill(0x5a);
  const pool = new WorkerTransferPool({ size: workers });

  const t0 = performance.now();
  const batchSize = 32;
  let completed = 0;
  for (let offset = 0; offset < jobs; offset += batchSize) {
    const count = Math.min(batchSize, jobs - offset);
    const promises = [];
    for (let i = 0; i < count; i += 1) {
      promises.push(pool.processBuffer(source));
    }
    const results = await Promise.all(promises);
    completed += results.length;
  }
  const elapsedMs = performance.now() - t0;
  await pool.destroy();

  const totalMiB = (completed * chunkBytes) / (1024 * 1024);
  const throughputMiBs = totalMiB / (elapsedMs / 1000);
  const reqPerSec = completed / (elapsedMs / 1000);

  console.log(
    JSON.stringify(
      {
        workers,
        jobs: completed,
        chunk_bytes: chunkBytes,
        total_mib: Number(totalMiB.toFixed(2)),
        elapsed_ms: Number(elapsedMs.toFixed(2)),
        jobs_per_sec: Number(reqPerSec.toFixed(1)),
        throughput_mib_per_sec: Number(throughputMiBs.toFixed(1)),
        source_intact: !isDetached(source) && source.byteLength === chunkBytes,
      },
      null,
      2,
    ),
  );
}

runBench().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
