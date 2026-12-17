import { createHash, randomBytes, sign as edSign, type KeyObject } from "node:crypto";

/**
 * The node's client for the Agent Registry API (P4 Task 9A, SECURITY-CRITICAL). Every request is signed with
 * SYNERGETICS-IDENTITY-V1 (plan "Protocol additions" → "Node request auth"). Per P4-R18 the node has its OWN signer here
 * (pure node:crypto Ed25519): apps/node may import nothing of @ar/api but @ar/api/safe-fetch. Tests compare it byte for
 * byte with the API's reference signNodeRequest and run it against requireNode.
 *
 * Headers: x-ar-node (node uuid), x-ar-ts (unix seconds), x-ar-nonce (16 random bytes, base64url), x-ar-sig (Ed25519
 * over the bytes below, base64url):
 *   utf8("SYNERGETICS-IDENTITY-V1\n" + METHOD + "\n" + pathWithQuery + "\n" + ts + "\n" + nonce + "\n" + base64url(sha256(rawBody)))
 *
 * URL rule (API_URL + path):
 *  - API_URL is the API's origin, optionally followed by a base path an ingress strips before the API (e.g.
 *    https://host/registry). Trailing slashes and ONE trailing "/api" segment are dropped, so "https://host",
 *    "https://host/", "https://host/api" and "https://host/api/" are the same API. Only http(s); no credentials, query
 *    or fragment (apiBase).
 *  - `path` is the API route with its query, starting with "/api/" (e.g. "/api/v1/sync/snapshot?epoch=7&limit=500"),
 *    already percent-encoded. The request goes to origin + basePath + path.
 *  - The signed pathWithQuery is `path` itself: the /api/… request target the API's router sees (an ingress strips the
 *    base path; the API restores a stripped /api prefix, app.ts rewriteUrl). A path the WHATWG URL parser would rewrite
 *    (dot segments, unencoded spaces or non-ASCII, a fragment, backslashes) is refused, so the bytes on the wire are
 *    exactly the bytes signed (requestTarget).
 *
 * Platform URL: plain fetch with a timeout (global constraint: API_URL is platform config, not operator input, so not
 * safeFetch). No redirects are followed (a signed request is bound to its path), no retries (callers decide), and the
 * response body is capped. Errors are ApiError(status, code) with the API's `error` code; never key material.
 */

export const NODE_IDENTITY_SCHEME = "SYNERGETICS-IDENTITY-V1";
export type NodeAuthHeaders = { "x-ar-node": string; "x-ar-ts": string; "x-ar-nonce": string; "x-ar-sig": string };

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

export class ApiError extends Error {
  /**
   * `details`: the other members of the API error body (NODE_UPGRADE_REQUIRED: minVersion, current, upgradeCommand).
   * `retryAfterMs`: the response's Retry-After (seconds or an HTTP date) in ms from now, when it had a readable one.
   */
  constructor(readonly status: number, readonly code: string, message: string, readonly details: Record<string, unknown> = {}, readonly retryAfterMs?: number) {
    super(message);
    this.name = "ApiError";
  }
}

/** A Retry-After header value (delay seconds, or an HTTP date) as ms from `now`; undefined when it is not readable. */
export function retryAfterMs(value: string | null, now: number): number | undefined {
  const v = value?.trim();
  if (!v) return undefined;
  if (/^[0-9]{1,9}$/.test(v)) return Number(v) * 1000;
  const at = Date.parse(v);
  return Number.isNaN(at) ? undefined : Math.max(0, at - now);
}

/** API_URL → { origin, basePath } (see the URL rule above). Throws for anything else. */
export function apiBase(apiUrl: string): { origin: string; basePath: string } {
  const bad = (why: string) => new Error(`API_URL ${why}`);
  let u: URL;
  try {
    u = new URL(apiUrl);
  } catch {
    throw bad("is not a URL");
  }
  if (u.protocol !== "https:" && u.protocol !== "http:") throw bad("must be an http(s) URL");
  if (u.username || u.password) throw bad("must not hold credentials");
  if (u.search || u.hash || /[?#]/.test(apiUrl)) throw bad("must not have a query or fragment");
  let basePath = u.pathname.replace(/\/+$/, "");
  if (basePath.endsWith("/api")) basePath = basePath.slice(0, -"/api".length).replace(/\/+$/, "");
  return { origin: u.origin, basePath };
}

/** The request URL and the signed request target of `path` against API_URL (see the URL rule above). */
export function requestTarget(apiUrl: string, path: string): { url: string; pathWithQuery: string } {
  const { origin, basePath } = apiBase(apiUrl);
  const bad = () => new Error(`API path must be an encoded /api/… path with an optional query (got ${JSON.stringify(path.slice(0, 80))})`);
  if (!path.startsWith("/api/") || path.startsWith("//") || /[#\\\s]/.test(path) || /[^\x21-\x7e]/.test(path)) throw bad();
  const url = new URL(`${basePath}${path}`, origin);
  // the parser must leave the target untouched (no dot segments resolved, nothing re-encoded), or the API would see other bytes
  if (url.origin !== origin || `${url.pathname}${url.search}` !== `${basePath}${path}` || /\/\.\.?(\/|\?|$)/.test(path.split("?")[0]!)) throw bad();
  return { url: url.href, pathWithQuery: path };
}

const bodyHash = (body: Uint8Array) => createHash("sha256").update(body).digest("base64url");

/** The exact text a node signs for one request (UTF-8 encoded before signing). */
export function requestMessage(o: { method: string; pathWithQuery: string; ts: string; nonce: string; bodyHash: string }): string {
  return `${NODE_IDENTITY_SCHEME}\n${o.method.toUpperCase()}\n${o.pathWithQuery}\n${o.ts}\n${o.nonce}\n${o.bodyHash}`;
}

/** The four SYNERGETICS-IDENTITY-V1 headers of one request. `body` is the exact bytes sent (empty for a GET). */
export function signRequest(o: { method: string; pathWithQuery: string; body: Uint8Array; nodeId: string; privateKey: KeyObject; ts: number; nonce: string }): NodeAuthHeaders {
  const ts = String(o.ts);
  const message = requestMessage({ method: o.method, pathWithQuery: o.pathWithQuery, ts, nonce: o.nonce, bodyHash: bodyHash(o.body) });
  const sig = edSign(null, Buffer.from(message, "utf8"), o.privateKey).toString("base64url");
  return { "x-ar-node": o.nodeId, "x-ar-ts": ts, "x-ar-nonce": o.nonce, "x-ar-sig": sig };
}

export interface ApiClientOptions {
  /** API_URL */
  apiUrl: string;
  /** the node's id (uuid) from registration */
  nodeId: string;
  /** the node's current Ed25519 private key (keys.ts NodeKeys.ed25519.privateKey) */
  ed25519: KeyObject;
  /** per-request deadline covering the response body; default 30 s */
  timeoutMs?: number;
  /** response body cap; default 64 MiB (sync pages are large) */
  maxResponseBytes?: number;
  /** clock in ms (tests) */
  now?: () => number;
  /** fetch implementation (tests); default the global fetch */
  fetch?: typeof fetch;
}

export interface ApiClient {
  get<T = unknown>(path: string): Promise<T>;
  post<T = unknown>(path: string, body: unknown): Promise<T>;
}

/** Reads a response body, refusing (ApiError response_too_large) once it exceeds `max` bytes. */
export async function readCapped(res: Response, max: number): Promise<Uint8Array> {
  if (!res.body) return new Uint8Array();
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > max) {
      await reader.cancel().catch(() => undefined);
      throw new ApiError(res.status, "response_too_large", `the API response exceeds ${max} bytes`);
    }
    chunks.push(value);
  }
  const out = new Uint8Array(size);
  let at = 0;
  for (const c of chunks) {
    out.set(c, at);
    at += c.byteLength;
  }
  return out;
}

export function createApiClient(o: ApiClientOptions): ApiClient {
  if (!UUID.test(o.nodeId)) throw new Error("createApiClient: nodeId must be the node's uuid");
  if (o.ed25519.type !== "private" || o.ed25519.asymmetricKeyType !== "ed25519") throw new Error("createApiClient: ed25519 must be an Ed25519 private key");
  apiBase(o.apiUrl); // validate once, early
  const doFetch = o.fetch ?? fetch;
  const timeoutMs = o.timeoutMs ?? 30_000;
  const maxBytes = o.maxResponseBytes ?? 64 * 1024 * 1024;
  const now = o.now ?? Date.now;

  async function call<T>(method: "GET" | "POST", path: string, body: unknown): Promise<T> {
    const { url, pathWithQuery } = requestTarget(o.apiUrl, path);
    const raw = method === "POST" ? new TextEncoder().encode(JSON.stringify(body)) : new Uint8Array();
    const nonce = randomBytes(16).toString("base64url");
    const headers: Record<string, string> = {
      ...signRequest({ method, pathWithQuery, body: raw, nodeId: o.nodeId, privateKey: o.ed25519, ts: Math.floor(now() / 1000), nonce }),
      accept: "application/json",
      ...(method === "POST" ? { "content-type": "application/json" } : {}),
    };
    const signal = AbortSignal.timeout(timeoutMs);
    let res: Response;
    try {
      res = await doFetch(url, { method, headers, redirect: "manual", signal, ...(method === "POST" ? { body: raw } : {}) });
    } catch (err) {
      const timedOut = (err as Error)?.name === "TimeoutError" || signal.aborted;
      throw new ApiError(0, timedOut ? "timeout" : "unreachable", timedOut ? `the API did not answer within ${timeoutMs} ms` : "the API could not be reached");
    }
    let bytes: Uint8Array;
    try {
      bytes = await readCapped(res, maxBytes);
    } catch (err) {
      if (err instanceof ApiError) throw err;
      throw new ApiError(res.status, signal.aborted ? "timeout" : "unreachable", "the API response could not be read");
    }
    let json: unknown = null;
    if (bytes.byteLength > 0) {
      try {
        json = JSON.parse(new TextDecoder().decode(bytes));
      } catch {
        if (res.ok) throw new ApiError(res.status, "invalid_response", "the API answered with something other than JSON");
      }
    }
    if (res.status >= 300 && res.status < 400) throw new ApiError(res.status, "redirect", "the API answered with a redirect; signed requests do not follow redirects (check API_URL)");
    if (!res.ok) {
      const e = (json && typeof json === "object" ? json : {}) as { error?: unknown; message?: unknown };
      const code = typeof e.error === "string" ? e.error : `http_${res.status}`;
      const message = typeof e.message === "string" ? e.message : `the API answered ${res.status}`;
      throw new ApiError(res.status, code, message, e as Record<string, unknown>, retryAfterMs(res.headers.get("retry-after"), now()));
    }
    return json as T;
  }

  return {
    get: <T>(path: string) => call<T>("GET", path, undefined),
    post: <T>(path: string, body: unknown) => call<T>("POST", path, body),
  };
}

/**
 * P7b-10: an unsigned GET of a public API route (the operator economics views): the same URL rule, timeout, body cap and
 * ApiError codes as the signed client, no redirects. `path` is an encoded /api/… path.
 */
export async function getPublic<T = unknown>(apiUrl: string, path: string, o: { fetch?: typeof fetch; timeoutMs?: number; maxResponseBytes?: number } = {}): Promise<T> {
  const { url } = requestTarget(apiUrl, path);
  const timeoutMs = o.timeoutMs ?? 30_000;
  const signal = AbortSignal.timeout(timeoutMs);
  let res: Response;
  try {
    res = await (o.fetch ?? fetch)(url, { method: "GET", headers: { accept: "application/json" }, redirect: "manual", signal });
  } catch (err) {
    const timedOut = (err as Error)?.name === "TimeoutError" || signal.aborted;
    throw new ApiError(0, timedOut ? "timeout" : "unreachable", timedOut ? `the API did not answer within ${timeoutMs} ms` : "the API could not be reached");
  }
  const bytes = await readCapped(res, o.maxResponseBytes ?? 1024 * 1024);
  let json: unknown = null;
  try {
    json = bytes.byteLength ? JSON.parse(new TextDecoder().decode(bytes)) : null;
  } catch {
    if (res.ok) throw new ApiError(res.status, "invalid_response", "the API answered with something other than JSON");
  }
  if (res.status >= 300 && res.status < 400) throw new ApiError(res.status, "redirect", "the API answered with a redirect (check API_URL)");
  if (!res.ok) {
    const e = (json && typeof json === "object" ? json : {}) as { error?: unknown; message?: unknown };
    throw new ApiError(res.status, typeof e.error === "string" ? e.error : `http_${res.status}`, typeof e.message === "string" ? e.message : `the API answered ${res.status}`);
  }
  return json as T;
}
