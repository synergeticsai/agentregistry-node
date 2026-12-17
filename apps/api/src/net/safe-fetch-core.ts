import { lookup as dnsLookup } from "node:dns/promises";
import { request as httpRequest, type IncomingMessage } from "node:http";
import { request as httpsRequest } from "node:https";
import { isIP, type LookupFunction } from "node:net";
import ipaddr from "ipaddr.js";

/**
 * The ONE way the backend fetches URLs it did not choose itself (registration files, MCP registry pages and endpoints,
 * DID documents): global constraint "Outbound HTTP", ruling P2-R45.
 *
 *  - https only (http only with `allowHttp`, which production callers never pass), GET only, ports 443 / 80 only;
 *  - credentials in the URL are stripped; cookie / authorization / proxy-authorization / host headers are never sent;
 *    caller headers are dropped once a redirect leaves the original origin;
 *  - the host is resolved ONCE per hop (all addresses), EVERY address must be public unicast (isBlockedAddress), and the
 *    socket connects to that validated address: the HTTP client's own lookup is replaced, so it never re-resolves (no DNS
 *    rebinding). SNI, certificate check and Host header still use the hostname;
 *  - redirects are followed manually, at most 3, and every hop is checked like the first;
 *  - one deadline (default 5 s) covers DNS, connects, redirects and the body; the body cap (default 256 KB) is enforced
 *    while streaming, so an endless or lying body is cut off, never buffered first;
 *  - `accept-encoding: identity`: bodies are never decompressed (no decompression bombs);
 *  - no proxy: requests use raw node:http(s) with `agent: false` (a fresh Agent per request, never the global agents), so
 *    HTTP(S)_PROXY / NODE_USE_ENV_PROXY can never route a request through a proxy that would resolve the name itself
 *    (m13, pinned by a test). Never switch this to global fetch / undici or the global agents.
 *
 * This is the CORE (with test hooks). Production code imports ./safe-fetch.js (no hooks); tests use ./safe-fetch-testing.js.
 */

export interface SafeFetchInit {
  /** GET (default), or POST with a small `body` (L-R73: MCP initialize / tools/list); a POST never follows redirects */
  method?: "GET" | "POST";
  /** POST only, at most 16 KB */
  body?: string;
  headers?: Record<string, string>;
  /** default 256 KB */
  maxBytes?: number;
  /** total, redirects included; default 5000 ms */
  timeoutMs?: number;
  /** allow http:// (tests and local development only) */
  allowHttp?: boolean;
}

/**
 * Whether a response that proves control of `domain` really came from it: the URL that answered (after redirects) is on
 * the domain itself or its www twin. A redirect to any other host (a shared hosting page, a link shortener, a site the
 * attacker can write to) proves nothing about the domain.
 */
export function answeredFromDomain(answeredUrl: string, domain: string): boolean {
  let host: string;
  try { host = new URL(answeredUrl).hostname.toLowerCase().replace(/\.$/, ""); } catch { return false; }
  const d = domain.toLowerCase().replace(/\.$/, "").replace(/^www\./, "");
  return host === d || host === `www.${d}`;
}

export interface SafeFetchResponse {
  status: number;
  headers: Headers;
  body: Uint8Array;
  /** the URL that answered (after redirects), without credentials */
  url: string;
}

export type SafeFetch = (url: string, init?: SafeFetchInit) => Promise<SafeFetchResponse>;
export type Resolver = (host: string) => Promise<{ address: string; family: number }[]>;

export type SafeFetchErrorCode =
  | "bad_url" | "bad_scheme" | "bad_port" | "bad_method" | "blocked_address" | "dns_failed"
  | "too_many_redirects" | "too_large" | "timeout" | "request_failed";

export class SafeFetchError extends Error {
  readonly code: SafeFetchErrorCode;
  constructor(code: SafeFetchErrorCode, message: string) {
    super(`${code}: ${message}`);
    this.name = "SafeFetchError";
    this.code = code;
  }
}

export const SAFE_FETCH_DEFAULTS = { maxBytes: 256 * 1024, timeoutMs: 5_000, maxRedirects: 3 } as const;
const DEFAULT_PORTS = { "https:": 443, "http:": 80 } as const;
const ALLOWED_PORTS = [443, 80];
const NEVER_SENT = new Set(["cookie", "authorization", "proxy-authorization", "host", "content-length", "transfer-encoding", "connection", "accept-encoding"]);
const USER_AGENT = "AgentRegistry-Fetch/1.0 (+https://agentregistry.synergetics.ai)";

// ----------------------------------------------------------------------------------------------- address policy

const cidrs = (list: string[]) => list.map((c) => ipaddr.parseCIDR(c));

/** Special-purpose IPv4 (IANA registry) that must never be dialled. */
const V4_BLOCKED = cidrs([
  "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
  "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
  "255.255.255.255/32",
]);
/** IPv6 must be global unicast (2000::/3) and outside these special-purpose blocks inside it. */
const V6_GLOBAL = ipaddr.parseCIDR("2000::/3");
const V6_BLOCKED = cidrs([
  "2001::/23", // IETF protocol assignments: Teredo 2001::/32 (embeds an obfuscated IPv4), benchmarking, ORCHID, AMT, AS112
  "2001:db8::/32", // documentation
  "3fff::/20", // documentation (RFC 9637)
]);
/** IPv6 forms that carry an IPv4 address: the embedded one decides. */
const NAT64 = ipaddr.parseCIDR("64:ff9b::/96");
const SIX_TO_FOUR = ipaddr.parseCIDR("2002::/16");

const inAny = (ip: ipaddr.IPv4 | ipaddr.IPv6, list: [ipaddr.IPv4 | ipaddr.IPv6, number][]) =>
  list.some(([net, bits]) => net.kind() === ip.kind() && ip.match(net, bits));

const v4Blocked = (ip: ipaddr.IPv4) => inAny(ip, V4_BLOCKED);

/**
 * True unless `address` is a public unicast IP address. Anything that does not parse strictly as an IPv4 or IPv6
 * address is blocked. IPv4-mapped (::ffff:0:0/96), NAT64 (64:ff9b::/96) and 6to4 (2002::/16) addresses are judged by
 * the IPv4 address they embed.
 */
export function isBlockedAddress(address: string): boolean {
  const plain = address.split("%")[0]!; // zone id (fe80::1%eth0): link-local anyway
  const kind = isIP(plain);
  if (kind === 0) return true;
  let ip: ipaddr.IPv4 | ipaddr.IPv6;
  try { ip = ipaddr.parse(plain); } catch { return true; }
  if (ip.kind() === "ipv4") return kind !== 4 || v4Blocked(ip as ipaddr.IPv4);
  const v6 = ip as ipaddr.IPv6;
  if (v6.isIPv4MappedAddress()) return v4Blocked(v6.toIPv4Address());
  const bytes = v6.toByteArray();
  if (v6.match(NAT64)) return v4Blocked(new ipaddr.IPv4(bytes.slice(12, 16)));
  if (v6.match(SIX_TO_FOUR)) return v4Blocked(new ipaddr.IPv4(bytes.slice(2, 6)));
  if (!v6.match(V6_GLOBAL)) return true; // ::, ::1, ::/96 compat, fc00::/7, fe80::/10, ff00::/8, 100::/64, 5f00::/16, …
  return inAny(v6, V6_BLOCKED);
}

// ----------------------------------------------------------------------------------------------- fetch

/** Test hooks. Only safe-fetch-testing.ts passes them; the production safeFetch is built with none. */
export interface SafeFetchHooks {
  /** DNS resolution; default node:dns/promises lookup with `all: true` */
  resolve?: Resolver;
  /** extra allowed ports (the fixture server's) */
  ports?: number[];
  /**
   * Maps each validated, pinned address to the address actually dialled (tests point a public test address at their
   * 127.0.0.1 fixture). Runs after every check, at connect time; throwing simulates an unreachable address.
   */
  dial?: (validated: { address: string; family: number }) => { address: string; family: number };
}

type Addr = { address: string; family: number };
/** The hostname without IPv6 brackets and without a trailing dot (RFC 6066: SNI never carries one). */
const bareHost = (url: URL) => url.hostname.replace(/^\[(.*)\]$/, "$1").replace(/\.$/, "");

const systemResolver: Resolver = async (host) => dnsLookup(host, { all: true, verbatim: true });

/** Builds a safeFetch. Production code uses `safeFetch` from ./safe-fetch.js; hooks exist for tests only. */
export function buildSafeFetch(opts: SafeFetchHooks = {}): SafeFetch {
  const resolve = opts.resolve ?? systemResolver;
  const ports = new Set(opts.ports ? [...ALLOWED_PORTS, ...opts.ports] : ALLOWED_PORTS);

  return async function safeFetchImpl(input, init = {}) {
    const method = init.method ?? "GET";
    if (method !== "GET" && method !== "POST") throw new SafeFetchError("bad_method", "only GET and POST are allowed");
    if (method === "GET" && init.body !== undefined) throw new SafeFetchError("bad_method", "a GET has no body");
    if (init.body !== undefined && Buffer.byteLength(init.body) > 16_384) throw new SafeFetchError("too_large", "request body exceeds 16384 bytes");
    const maxBytes = init.maxBytes ?? SAFE_FETCH_DEFAULTS.maxBytes;
    const timeoutMs = init.timeoutMs ?? SAFE_FETCH_DEFAULTS.timeoutMs;
    const ac = new AbortController();
    let timer: NodeJS.Timeout | undefined;
    const deadline = new Promise<never>((_, reject) => {
      timer = setTimeout(() => {
        const err = new SafeFetchError("timeout", `no complete answer within ${timeoutMs} ms`);
        ac.abort(err);
        reject(err);
      }, timeoutMs);
    });
    deadline.catch(() => undefined);
    try {
      return await Promise.race([follow(input, init, maxBytes, ac.signal), deadline]);
    } finally {
      clearTimeout(timer);
    }
  };

  async function follow(input: string, init: SafeFetchInit, maxBytes: number, signal: AbortSignal): Promise<SafeFetchResponse> {
    let url = checkUrl(input, init.allowHttp === true);
    const origin = url.origin;
    for (let hop = 0; ; hop++) {
      const addrs = await validateHost(url);
      if (signal.aborted) throw signal.reason;
      const sameOrigin = url.origin === origin;
      const headers = headersFor(init.headers, sameOrigin);
      // every address passed the checks; try them in resolver order, each pinned (m3): no address is ever re-resolved
      let res: IncomingMessage | undefined;
      let lastErr: unknown;
      for (const a of addrs) {
        try { res = await send(url, a, headers, signal, init.method === "POST" ? init.body ?? "" : undefined); break; } catch (err) {
          if (signal.aborted || !(err instanceof SafeFetchError) || err.code !== "request_failed") throw err;
          lastErr = err;
        }
      }
      if (!res) throw lastErr;
      const location = res.headers.location;
      if (res.statusCode && res.statusCode >= 300 && res.statusCode < 400 && location && init.method !== "POST") {
        res.resume();
        res.destroy();
        if (hop >= SAFE_FETCH_DEFAULTS.maxRedirects) throw new SafeFetchError("too_many_redirects", `more than ${SAFE_FETCH_DEFAULTS.maxRedirects} redirects`);
        let next: URL;
        try { next = new URL(location, url); } catch { throw new SafeFetchError("bad_url", "redirect location is not a URL"); }
        url = checkUrl(next.href, init.allowHttp === true);
        continue;
      }
      const body = await readCapped(res, maxBytes, signal);
      const got = new Headers();
      for (const [k, v] of Object.entries(res.headers)) {
        if (v === undefined) continue;
        for (const one of Array.isArray(v) ? v : [v]) got.append(k, one);
      }
      return { status: res.statusCode ?? 0, headers: got, body, url: url.href };
    }
  }

  function checkUrl(raw: string, allowHttp: boolean): URL {
    let url: URL;
    try { url = new URL(raw); } catch { throw new SafeFetchError("bad_url", "not an absolute URL"); }
    if (url.protocol !== "https:" && !(allowHttp && url.protocol === "http:")) throw new SafeFetchError("bad_scheme", `${url.protocol} is not allowed`);
    url.username = "";
    url.password = "";
    url.hash = "";
    const port = url.port ? Number(url.port) : DEFAULT_PORTS[url.protocol as "https:" | "http:"];
    if (!ports.has(port)) throw new SafeFetchError("bad_port", `port ${port} is not allowed`);
    return url;
  }

  /** Resolves once and returns the addresses to connect to, in resolver order; every resolved address must be allowed. */
  async function validateHost(url: URL): Promise<Addr[]> {
    const host = bareHost(url);
    const literal = isIP(host);
    let addrs: { address: string; family: number }[];
    if (literal) addrs = [{ address: host, family: literal }];
    else {
      try { addrs = await resolve(host); } catch (err) { throw new SafeFetchError("dns_failed", `cannot resolve ${host}: ${(err as Error).message}`); }
    }
    if (!addrs.length) throw new SafeFetchError("dns_failed", `${host} has no addresses`);
    for (const a of addrs) if (isBlockedAddress(a.address)) throw new SafeFetchError("blocked_address", `${host} resolves to a disallowed address`);
    return addrs;
  }

  function headersFor(given: Record<string, string> | undefined, sameOrigin: boolean): Record<string, string> {
    const out: Record<string, string> = { "user-agent": USER_AGENT, accept: "*/*" };
    for (const [k, v] of Object.entries(given ?? {})) {
      const name = k.toLowerCase();
      if (NEVER_SENT.has(name)) continue;
      if (!sameOrigin && name !== "accept" && name !== "user-agent") continue;
      out[name] = v;
    }
    out["accept-encoding"] = "identity";
    return out;
  }

  function send(url: URL, pinned: Addr, headers: Record<string, string>, signal: AbortSignal, postBody?: string): Promise<IncomingMessage> {
    // Replaces the client's DNS lookup: the socket can only ever connect to the one address validated and pinned here.
    // Always answers on a later turn of the event loop, like dns.lookup. Answered synchronously, a connect that fails at
    // once (Linux: ENETUNREACH for an IPv6 address on a node without IPv6) emits its socket error before the request has
    // attached its listener: an unhandled 'error' event that ended the whole process (STG, 2026-11-26).
    const lookup: LookupFunction = (_host, options, cb) => setImmediate(() => {
      let target: Addr;
      try { target = opts.dial ? opts.dial(pinned) : pinned; } catch (err) { return cb(err as NodeJS.ErrnoException, "", 0); }
      if ((options as { all?: boolean }).all) (cb as unknown as (e: null, a: Addr[]) => void)(null, [target]);
      else cb(null, target.address, target.family);
    });
    const host = bareHost(url);
    const literal = isIP(host) !== 0;
    const hostHeader = `${literal && host.includes(":") ? `[${host}]` : host}${url.port ? `:${url.port}` : ""}`;
    const request = url.protocol === "https:" ? httpsRequest : httpRequest;
    let dialHost = host;
    if (literal && opts.dial) {
      try { dialHost = opts.dial(pinned).address; } catch (err) { return Promise.reject(new SafeFetchError("request_failed", (err as Error).message)); }
    }
    return new Promise((resolveRes, reject) => {
      const req = request({
        protocol: url.protocol, method: postBody === undefined ? "GET" : "POST",
        // a literal is dialled directly (it was validated); a name goes through `lookup` above
        host: dialHost,
        port: url.port || undefined, path: `${url.pathname}${url.search}`,
        headers: { ...headers, host: hostHeader, ...(postBody === undefined ? {} : { "content-length": String(Buffer.byteLength(postBody)) }) },
        lookup, agent: false, signal,
        ...(url.protocol === "https:" && !literal ? { servername: host } : {}),
      }, resolveRes);
      req.on("error", (err) => reject(signal.aborted ? signal.reason : new SafeFetchError("request_failed", err.message)));
      req.end(postBody);
    });
  }

  function readCapped(res: IncomingMessage, maxBytes: number, signal: AbortSignal): Promise<Uint8Array> {
    return new Promise((resolveBody, reject) => {
      const declared = Number(res.headers["content-length"]);
      if (Number.isFinite(declared) && declared > maxBytes) {
        res.destroy();
        return reject(new SafeFetchError("too_large", `body of ${declared} bytes exceeds ${maxBytes}`));
      }
      const chunks: Buffer[] = [];
      let size = 0;
      let settled = false;
      const fail = (err: unknown) => {
        if (settled) return;
        settled = true;
        res.destroy();
        reject(err);
      };
      res.on("data", (chunk: Buffer) => {
        if (settled) return;
        size += chunk.length;
        if (size > maxBytes) return fail(new SafeFetchError("too_large", `body exceeds ${maxBytes} bytes`));
        chunks.push(chunk);
      });
      res.on("end", () => {
        if (settled) return;
        settled = true;
        resolveBody(new Uint8Array(Buffer.concat(chunks)));
      });
      res.on("error", (err) => fail(signal.aborted ? signal.reason : new SafeFetchError("request_failed", err.message)));
      res.on("aborted", () => fail(signal.aborted ? signal.reason : new SafeFetchError("request_failed", "response aborted")));
      signal.addEventListener("abort", () => fail(signal.reason), { once: true });
    });
  }
}

