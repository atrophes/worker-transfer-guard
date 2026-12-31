import { createHash } from "node:crypto";
import { parentPort } from "node:worker_threads";

if (!parentPort) {
  throw new Error("hash_worker.js must be executed inside a worker_threads Worker");
}

parentPort.on("message", ({ id, bytes, delayMs = 0, simulateError = false, postIdleExitMs = 0 }) => {
  const hashAndRespond = () => {
    if (simulateError) {
      throw new Error("Simulated worker crash");
    }
    const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    const sha256 = createHash("sha256").update(view).digest("hex");
    const byteLength = view.byteLength;
    // Transfer the processed copy back cleanly so caller inspects zero-copy return behavior.
    parentPort.postMessage({ id, sha256, byteLength, bytes: view }, [view.buffer]);
    if (postIdleExitMs > 0) {
      setTimeout(() => process.exit(1), postIdleExitMs);
    }
  };

  if (delayMs > 0) {
    setTimeout(hashAndRespond, delayMs);
  } else {
    hashAndRespond();
  }
});
