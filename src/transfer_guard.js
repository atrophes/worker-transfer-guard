/**
 * Isomorphic worker-boundary and Content-Security-Policy guardrails.
 * Runs identically in modern browsers and Node.js 22+ ESM environments.
 */

export class DetachedBufferError extends TypeError {
  constructor(message = "Cannot dispatch a detached ArrayBuffer to worker") {
    super(message);
    this.name = "DetachedBufferError";
  }
}

export class StaleJobError extends Error {
  constructor(jobToken, latestToken) {
    super(`Stale worker completion ignored (token=${jobToken}, latest=${latestToken})`);
    this.name = "StaleJobError";
    this.jobToken = jobToken;
    this.latestToken = latestToken;
  }
}

const HAS_SHARED_ARRAY_BUFFER = typeof SharedArrayBuffer !== "undefined";

function isSharedArrayBuffer(buf) {
  return HAS_SHARED_ARRAY_BUFFER && buf instanceof SharedArrayBuffer;
}

/**
 * Returns true if an ArrayBuffer or TypedArray/DataView backing buffer is detached.
 * SharedArrayBuffer instances are never transferable/detachable and return false.
 */
export function isDetached(input) {
  if (!input) return false;
  const buf = ArrayBuffer.isView(input) ? input.buffer : input;
  if (isSharedArrayBuffer(buf)) {
    return false;
  }
  if (!(buf instanceof ArrayBuffer)) {
    return false;
  }
  if (typeof buf.detached === "boolean") {
    return buf.detached;
  }
  return buf.byteLength === 0;
}

/**
 * Produces a standalone contiguous ArrayBuffer-backed Uint8Array copy safe to transfer
 * (`[copy.buffer]`) into a Web Worker or Node worker_thread without detaching the
 * caller's source buffer (and safely converts SharedArrayBuffer views into transferable copies).
 */
export function cloneForWorker(input) {
  if (ArrayBuffer.isView(input)) {
    if (isDetached(input)) throw new DetachedBufferError();
    if (input instanceof Uint8Array && !isSharedArrayBuffer(input.buffer)) {
      return new Uint8Array(input);
    }
    if (isSharedArrayBuffer(input.buffer)) {
      const out = new Uint8Array(input.byteLength);
      out.set(new Uint8Array(input.buffer, input.byteOffset, input.byteLength));
      return out;
    }
    return new Uint8Array(input.buffer.slice(input.byteOffset, input.byteOffset + input.byteLength));
  }
  if (input instanceof ArrayBuffer) {
    if (isDetached(input)) throw new DetachedBufferError();
    return new Uint8Array(input.slice(0));
  }
  if (isSharedArrayBuffer(input)) {
    const out = new Uint8Array(input.byteLength);
    out.set(new Uint8Array(input));
    return out;
  }
  throw new TypeError("cloneForWorker expects an ArrayBuffer, SharedArrayBuffer, or ArrayBufferView");
}

/**
 * Monotonic token fence that rejects stale async worker/canvas completions.
 */
export class RenderTokenFence {
  #current = 0;

  next() {
    this.#current += 1;
    return this.#current;
  }

  get current() {
    return this.#current;
  }

  isCurrent(token) {
    return token === this.#current;
  }

  assertCurrent(token) {
    if (!this.isCurrent(token)) {
      throw new StaleJobError(token, this.#current);
    }
  }
}

function sanitizeOriginList(origins = []) {
  const valid = [];
  for (const raw of origins) {
    if (typeof raw !== "string") continue;
    const trimmed = raw.trim();
    if (!trimmed) continue;
    if (trimmed === "'self'" || trimmed === "blob:" || trimmed === "data:") {
      valid.push(trimmed);
      continue;
    }
    const parsed = new URL(trimmed);
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
      throw new Error(`Unsupported CSP origin protocol: ${parsed.protocol}`);
    }
    valid.push(parsed.origin);
  }
  return Array.from(new Set(valid));
}

/**
 * Builds a strict Content-Security-Policy header for local-worker web applications.
 */
export function buildStrictCspHeader({
  allowBlobWorker = true,
  allowUnsafeInlineStyles = false,
  connectOrigins = [],
  requireTrustedTypes = false,
} = {}) {
  const workerSrc = allowBlobWorker ? "'self' blob:" : "'self'";
  const styleSrc = allowUnsafeInlineStyles ? "'self' 'unsafe-inline'" : "'self'";
  const extraConnect = sanitizeOriginList(connectOrigins);
  const connectSrc = ["'self'", ...extraConnect].join(" ");

  const directives = [
    "default-src 'self'",
    "script-src 'self'",
    `style-src ${styleSrc}`,
    "img-src 'self' blob: data:",
    `worker-src ${workerSrc}`,
    `connect-src ${connectSrc}`,
    "object-src 'none'",
    "base-uri 'self'",
    "frame-ancestors 'none'",
  ];
  if (requireTrustedTypes) {
    directives.push("require-trusted-types-for 'script'");
  }
  return directives.join("; ");
}

/**
 * Parses a Content-Security-Policy string and reports worker/XSS hazards.
 */
export function auditCspPolicy(headerValue) {
  const directives = new Map();
  for (const chunk of String(headerValue || "").split(";")) {
    const tokens = chunk.trim().split(/\s+/).filter(Boolean);
    if (tokens.length === 0) continue;
    const name = tokens[0].toLowerCase();
    directives.set(name, tokens.slice(1));
  }

  const findings = [];
  const scriptTokens = directives.get("script-src") || directives.get("default-src") || [];
  const workerTokens = directives.get("worker-src") || directives.get("child-src") || scriptTokens;

  if (scriptTokens.includes("'unsafe-eval'") || workerTokens.includes("'unsafe-eval'")) {
    findings.push({ severity: "high", rule: "no-unsafe-eval", detail: "Avoid 'unsafe-eval'; disable eval-backed worker fallbacks instead." });
  }
  if (scriptTokens.includes("'unsafe-inline'")) {
    findings.push({ severity: "high", rule: "no-unsafe-inline-script", detail: "Remove 'unsafe-inline' from script-src." });
  }
  if (scriptTokens.includes("data:") || workerTokens.includes("data:")) {
    findings.push({ severity: "high", rule: "no-data-script-or-worker", detail: "Disallow 'data:' in script-src and worker-src to prevent opaque-origin script execution." });
  }
  if (scriptTokens.includes("*") || workerTokens.includes("*")) {
    findings.push({ severity: "high", rule: "no-wildcard-source", detail: "Wildcard '*' allows arbitrary external scripts or workers." });
  }
  if (!directives.has("worker-src")) {
    findings.push({ severity: "medium", rule: "explicit-worker-src", detail: "Set explicit worker-src rather than relying on script-src/child-src fallback." });
  }
  if (!(directives.get("object-src") || []).includes("'none'")) {
    findings.push({ severity: "medium", rule: "require-object-none", detail: "Set object-src 'none' to block plugin execution." });
  }
  const baseUriTokens = directives.get("base-uri") || [];
  if (!directives.has("base-uri") || baseUriTokens.includes("*")) {
    findings.push({ severity: "medium", rule: "require-base-uri", detail: "Set base-uri 'self' or 'none' to prevent <base> hijacking of relative worker URLs." });
  }
  if (!directives.has("frame-ancestors")) {
    findings.push({ severity: "low", rule: "require-frame-ancestors", detail: "Set frame-ancestors 'none' or explicit trusted origins." });
  }

  return {
    ok: findings.length === 0,
    directives: Object.fromEntries(directives),
    findings,
  };
}

/**
 * Normalizes a browser SecurityPolicyViolationEvent into privacy-safe telemetry
 * (strips query strings/fragments and preserves only origin + path).
 */
export function summarizeCspViolation(event) {
  const stripUrl = (raw) => {
    if (!raw || raw === "eval" || raw === "inline" || raw === "blob" || raw === "data") {
      return raw || "unknown";
    }
    try {
      const u = new URL(raw);
      return `${u.origin}${u.pathname}`;
    } catch {
      return String(raw).split("?")[0].split("#")[0];
    }
  };

  return {
    violatedDirective: event.violatedDirective || event.effectiveDirective || "unknown",
    effectiveDirective: event.effectiveDirective || event.violatedDirective || "unknown",
    blockedTarget: stripUrl(event.blockedURI),
    sourceFile: stripUrl(event.sourceFile),
    lineNumber: Number.isFinite(event.lineNumber) ? event.lineNumber : 0,
    disposition: event.disposition || "enforce",
  };
}

/**
 * Bounded deduplicating CSP violation collector for browser or edge telemetry.
 */
export class CspViolationTracker {
  #maxEntries;
  #entries = new Map();
  #totalEvents = 0;

  constructor({ maxEntries = 100 } = {}) {
    if (!Number.isInteger(maxEntries) || maxEntries < 1 || maxEntries > 5000) {
      throw new RangeError("CspViolationTracker maxEntries must be an integer between 1 and 5000");
    }
    this.#maxEntries = maxEntries;
  }

  record(event) {
    const summary = summarizeCspViolation(event);
    this.#totalEvents += 1;
    const key = `${summary.effectiveDirective}|${summary.blockedTarget}|${summary.sourceFile}|${summary.lineNumber}`;
    const existing = this.#entries.get(key);
    if (existing) {
      existing.count += 1;
      return existing;
    }
    if (this.#entries.size >= this.#maxEntries) {
      const oldestKey = this.#entries.keys().next().value;
      this.#entries.delete(oldestKey);
    }
    const entry = { ...summary, count: 1 };
    this.#entries.set(key, entry);
    return entry;
  }

  snapshot() {
    return {
      totalEvents: this.#totalEvents,
      uniqueEntries: this.#entries.size,
      entries: Array.from(this.#entries.values()),
    };
  }
}
