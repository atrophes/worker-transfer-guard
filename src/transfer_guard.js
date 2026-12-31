/**
 * Isomorphic worker-boundary and Content-Security-Policy guardrails.
 * Runs identically in modern browsers and Node.js 22+ ESM environments.
 */

export class DetachedBufferError extends TypeError {
  constructor(message = "Cannot dispatch a detached ArrayBuffer to worker") {
    super(message);
    this.name = "DetachedBufferError";
    this.code = TRANSFER_GUARD_ERROR_CODES.DETACHED_BUFFER;
  }
}

export class StaleJobError extends Error {
  constructor(jobToken, latestToken) {
    super(`Stale worker completion ignored (token=${jobToken}, latest=${latestToken})`);
    this.name = "StaleJobError";
    this.code = TRANSFER_GUARD_ERROR_CODES.STALE_JOB;
    this.jobToken = jobToken;
    this.latestToken = latestToken;
  }
}

export class BufferTooLargeError extends RangeError {
  constructor(byteLength, maxByteLength) {
    super(`Buffer byteLength (${byteLength}) exceeds maxByteLength (${maxByteLength})`);
    this.name = "BufferTooLargeError";
    this.code = TRANSFER_GUARD_ERROR_CODES.BUFFER_TOO_LARGE;
    this.byteLength = byteLength;
    this.maxByteLength = maxByteLength;
  }
}

/** Stable machine-readable codes for transfer guard failures. */
export const TRANSFER_GUARD_ERROR_CODES = Object.freeze({
  DETACHED_BUFFER: "ERR_BUFFER_DETACHED",
  STALE_JOB: "ERR_STALE_JOB",
  BUFFER_TOO_LARGE: "ERR_BUFFER_TOO_LARGE",
});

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
export function cloneForWorker(input, { maxByteLength = null } = {}) {
  if (maxByteLength !== null && (!Number.isInteger(maxByteLength) || maxByteLength < 0)) {
    throw new RangeError("maxByteLength must be a non-negative integer");
  }
  const checkBound = (byteLength) => {
    if (maxByteLength !== null && byteLength > maxByteLength) {
      throw new BufferTooLargeError(byteLength, maxByteLength);
    }
  };

  if (ArrayBuffer.isView(input)) {
    if (isDetached(input)) throw new DetachedBufferError();
    checkBound(input.byteLength);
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
    checkBound(input.byteLength);
    return new Uint8Array(input.slice(0));
  }
  if (isSharedArrayBuffer(input)) {
    checkBound(input.byteLength);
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
    if (trimmed.includes("*")) {
      throw new Error(`Wildcard CSP origin is not permitted: ${trimmed}`);
    }
    const parsed = new URL(trimmed);
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:" && parsed.protocol !== "wss:") {
      throw new Error(`Unsupported CSP origin protocol: ${parsed.protocol}`);
    }
    if (parsed.hostname.includes("*")) {
      throw new Error(`Wildcard CSP hostname is not permitted: ${parsed.hostname}`);
    }
    valid.push(parsed.origin);
  }
  return Array.from(new Set(valid));
}

function isWildcardCspSource(token) {
  if (token === "*") return true;
  if (/^(?:https?|wss?):\*$/i.test(token)) return true;
  const withoutScheme = token.replace(/^[a-z][a-z0-9+.-]*:\/\//i, "");
  const hostPart = withoutScheme.split("/")[0].split(":")[0];
  return hostPart === "*" || hostPart.startsWith("*.");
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
    "script-src-attr 'none'",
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
 * Parses a Content-Security-Policy string (CSP Level 3 first-directive-wins)
 * and reports worker/XSS hazards across script-src, script-src-elem, script-src-attr,
 * worker-src, child-src, connect-src, object-src, base-uri, and frame-ancestors.
 */
export function auditCspPolicy(headerValue) {
  const directives = new Map();
  const duplicates = new Set();
  for (const chunk of String(headerValue || "").split(";")) {
    const tokens = chunk.trim().split(/\s+/).filter(Boolean);
    if (tokens.length === 0) continue;
    const name = tokens[0].toLowerCase();
    if (directives.has(name)) {
      duplicates.add(name);
      continue;
    }
    directives.set(name, tokens.slice(1).map((t) => t.toLowerCase()));
  }

  const findings = [];
  for (const dup of duplicates) {
    findings.push({
      severity: "low",
      rule: "no-duplicate-directive",
      detail: `Duplicate CSP directive '${dup}' ignored per CSP3 first-directive-wins semantics.`,
    });
  }

  const defaultTokens = directives.get("default-src") || [];
  const scriptTokens = directives.get("script-src") || defaultTokens;
  const scriptElemTokens = directives.get("script-src-elem") || scriptTokens;
  const scriptAttrTokens = directives.get("script-src-attr") || scriptTokens;
  const childTokens = directives.get("child-src") || defaultTokens;
  const workerTokens = directives.get("worker-src") || (directives.has("child-src") ? childTokens : scriptTokens);
  const connectTokens = directives.get("connect-src") || defaultTokens;

  const scriptSurfaces = [scriptTokens, scriptElemTokens, scriptAttrTokens];
  const execSurfaces = [...scriptSurfaces, workerTokens];

  if (!directives.has("script-src") && !directives.has("default-src")) {
    findings.push({ severity: "high", rule: "explicit-script-src", detail: "Set explicit script-src (or default-src) to prevent unrestricted script execution." });
  }
  if (execSurfaces.some((tokens) => tokens.includes("'unsafe-eval'"))) {
    findings.push({ severity: "high", rule: "no-unsafe-eval", detail: "Avoid 'unsafe-eval'; disable eval-backed worker fallbacks instead." });
  }
  if (execSurfaces.some((tokens) => tokens.includes("'unsafe-inline'"))) {
    findings.push({ severity: "high", rule: "no-unsafe-inline-script", detail: "Remove 'unsafe-inline' from script-src, script-src-elem, script-src-attr, and worker-src." });
  }
  if (scriptSurfaces.some((tokens) => tokens.includes("'unsafe-hashes'"))) {
    findings.push({ severity: "medium", rule: "no-unsafe-hashes", detail: "Avoid 'unsafe-hashes' in script directives; move inline event handlers to external modules." });
  }
  if (execSurfaces.some((tokens) => tokens.some((t) => t === "data:" || t.startsWith("data:")))) {
    findings.push({ severity: "high", rule: "no-data-script-or-worker", detail: "Disallow 'data:' in script and worker directives to prevent opaque-origin script execution." });
  }
  if (execSurfaces.some((tokens) => tokens.some((t) => t === "filesystem:" || t.startsWith("filesystem:")))) {
    findings.push({ severity: "high", rule: "no-filesystem-script-or-worker", detail: "Disallow 'filesystem:' in script and worker directives to prevent origin-filesystem script execution." });
  }
  if (scriptSurfaces.some((tokens) => tokens.some((t) => t === "blob:" || t.startsWith("blob:")))) {
    findings.push({ severity: "medium", rule: "no-blob-script", detail: "Keep 'blob:' scoped to worker-src only; disallow 'blob:' in script-src, script-src-elem, and script-src-attr." });
  }
  if (execSurfaces.some((tokens) => tokens.some((t) => isWildcardCspSource(t)))) {
    findings.push({ severity: "high", rule: "no-wildcard-source", detail: "Wildcards ('*', scheme:*, *.domain) allow arbitrary external scripts or workers." });
  }
  if ([...execSurfaces, connectTokens].some((tokens) => tokens.some((t) => t === "http:" || t === "ws:" || t.startsWith("http://") || t.startsWith("ws://")))) {
    findings.push({ severity: "medium", rule: "no-insecure-scheme", detail: "Use HTTPS/WSS origins instead of cleartext http:/ws: in script, worker, or connect directives." });
  }
  if (!directives.has("worker-src")) {
    findings.push({ severity: "medium", rule: "explicit-worker-src", detail: "Set explicit worker-src rather than relying on script-src/child-src fallback." });
  }
  if (!(directives.get("object-src") || []).includes("'none'")) {
    findings.push({ severity: "medium", rule: "require-object-none", detail: "Set object-src 'none' to block plugin execution." });
  }
  const baseUriTokens = directives.get("base-uri") || [];
  if (!directives.has("base-uri") || baseUriTokens.some((t) => isWildcardCspSource(t) || t === "http:" || t.startsWith("http://"))) {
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
 * (strips query strings/fragments, data: payloads, and caps lengths).
 */
export function summarizeCspViolation(event) {
  const stripUrl = (raw) => {
    if (!raw || raw === "eval" || raw === "inline" || raw === "blob" || raw === "data") {
      return raw || "unknown";
    }
    const text = String(raw).trim();
    const lower = text.toLowerCase();
    if (lower.startsWith("data:")) {
      return "data:";
    }
    if (lower.startsWith("blob:")) {
      const inner = text.slice(5);
      try {
        const u = new URL(inner);
        return `blob:${u.origin}`.slice(0, 256);
      } catch {
        return "blob:";
      }
    }
    if (lower.startsWith("filesystem:")) {
      const inner = text.slice(11);
      try {
        const u = new URL(inner);
        return `filesystem:${u.origin}`.slice(0, 256);
      } catch {
        return "filesystem:";
      }
    }
    try {
      const u = new URL(text);
      return `${u.origin}${u.pathname}`.slice(0, 256);
    } catch {
      return text.split("?")[0].split("#")[0].slice(0, 256);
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

  clear() {
    this.#entries.clear();
    this.#totalEvents = 0;
  }

  snapshot() {
    return {
      totalEvents: this.#totalEvents,
      uniqueEntries: this.#entries.size,
      entries: Array.from(this.#entries.values()),
    };
  }

  toPrometheusMetrics() {
    return [
      "# HELP csp_violations_total Total CSP violation events observed",
      "# TYPE csp_violations_total counter",
      `csp_violations_total ${this.#totalEvents}`,
      "# HELP csp_violations_unique Unique deduplicated CSP violation signatures currently tracked",
      "# TYPE csp_violations_unique gauge",
      `csp_violations_unique ${this.#entries.size}`,
    ].join("\n");
  }
}
