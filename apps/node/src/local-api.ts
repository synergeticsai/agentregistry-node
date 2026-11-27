import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { join } from "node:path";
import { HostedError, type HostedService } from "./hosted.js";
import type { Logger } from "./log.js";

/**
 * MVP A3: the node's local HTTP API for the agents it hosts. It is NOT the public resolver port: it has its own listener,
 * bound to LOCAL_API_HOST (default 127.0.0.1, loopback only) on LOCAL_API_PORT (default 8444).
 *
 *   GET    /v1/agents            { agents: [...] }
 *   POST   /v1/agents            { name, url, description?, capabilities? } -> 201 agent
 *   GET    /v1/agents/:id        agent
 *   PATCH  /v1/agents/:id        any of name, url, description, capabilities -> agent   (PUT is the same)
 *   DELETE /v1/agents/:id        { ok: true } (a tombstone is pushed to the hub)
 *
 * Auth: `Authorization: Bearer <token>` ALWAYS, also on loopback. The token is LOCAL_API_TOKEN, else DATA_DIR/local-api.token
 * (made at first start: 32 random bytes, mode 0600). Loopback alone is not enough: any local user, and any web page the
 * operator opens (a request to http://127.0.0.1 is allowed from a page), could otherwise add or remove agents; the bearer
 * header cannot be sent cross-origin without a CORS preflight this server never grants. Also refused: any request with an
 * Origin header (a browser), bodies over 64 KiB, non-JSON bodies. Errors never echo the request; the token is never logged.
 * Changing LOCAL_API_HOST to a public interface is the operator's call: the bearer then is the only protection (use TLS in front).
 */

export const LOCAL_API_TOKEN_FILE = "local-api.token";
export const LOCAL_API_DEFAULT_PORT = 8444;
const BODY_MAX = 64 * 1024;
export const MIN_TOKEN_LENGTH = 24;

/** The bearer token: the configured one, else the one in DATA_DIR (made when missing). */
export function localApiToken(dir: string, configured: string | undefined): string {
  if (configured) return configured;
  const file = join(dir, LOCAL_API_TOKEN_FILE);
  if (existsSync(file)) {
    const t = readFileSync(file, "utf8").trim();
    if (t.length >= MIN_TOKEN_LENGTH) return t;
  }
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const t = randomBytes(32).toString("base64url");
  writeFileSync(file, `${t}\n`, { mode: 0o600 });
  try { chmodSync(file, 0o600); } catch { /* not on every platform */ }
  return t;
}

const digest = (s: string) => createHash("sha256").update(s).digest();
const sameToken = (given: string, token: string) => timingSafeEqual(digest(given), digest(token));

export interface LocalApiOptions {
  host: string;
  port: number;
  token: string;
  agents: HostedService;
  log?: Pick<Logger, "warn" | "info">;
}
export interface LocalApi { host: string; port: number; url: string; close(): Promise<void> }

const send = (res: ServerResponse, status: number, body: unknown) => {
  const text = JSON.stringify(body);
  res.writeHead(status, { "content-type": "application/json", "cache-control": "no-store", "content-length": Buffer.byteLength(text), "x-content-type-options": "nosniff" });
  res.end(text);
};
const fail = (res: ServerResponse, status: number, error: string, message: string, fields?: Record<string, string>) => send(res, status, { error, message, ...(fields ? { fields } : {}) });

async function readJson(req: IncomingMessage): Promise<unknown> {
  const type = String(req.headers["content-type"] ?? "").split(";")[0]!.trim().toLowerCase();
  if (type !== "application/json") throw new HostedError("unsupported_media_type", "send JSON (content-type: application/json)");
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const c of req) {
    size += (c as Buffer).length;
    if (size > BODY_MAX) throw new HostedError("payload_too_large", "the request body is too large");
    chunks.push(c as Buffer);
  }
  try {
    const v: unknown = JSON.parse(Buffer.concat(chunks).toString("utf8"));
    if (!v || typeof v !== "object" || Array.isArray(v)) throw new Error("not an object");
    return v;
  } catch {
    throw new HostedError("invalid_json", "the body must be a JSON object");
  }
}

const STATUS: Record<string, number> = { invalid_input: 400, invalid_json: 400, invalid_card: 400, not_found: 404, no_registry: 409, too_many_agents: 409, payload_too_large: 413, unsupported_media_type: 415 };

export async function startLocalApi(o: LocalApiOptions): Promise<LocalApi> {
  if (o.token.length < MIN_TOKEN_LENGTH) throw new Error(`the local API token must be at least ${MIN_TOKEN_LENGTH} characters`);
  const server: Server = createServer((req, res) => {
    void (async () => {
      try {
        if (req.headers.origin !== undefined) return fail(res, 403, "forbidden", "browser requests are not accepted here");
        const m = /^Bearer ([^\s]+)$/.exec(String(req.headers.authorization ?? ""));
        if (!m || !sameToken(m[1]!, o.token)) {
          res.setHeader("www-authenticate", "Bearer");
          return fail(res, 401, "unauthorized", "send the local API token as a bearer token");
        }
        const path = new URL(req.url ?? "/", "http://local").pathname;
        const one = /^\/v1\/agents\/([a-z0-9-]{1,60})$/.exec(path);
        const method = req.method ?? "GET";
        if (path === "/v1/agents") {
          if (method === "GET") return send(res, 200, { agents: o.agents.list() });
          if (method === "POST") return send(res, 201, await o.agents.add((await readJson(req)) as Record<string, unknown>));
          res.setHeader("allow", "GET, POST");
          return fail(res, 405, "method_not_allowed", "use GET or POST");
        }
        if (one) {
          const id = one[1]!;
          if (method === "GET") {
            const a = o.agents.get(id);
            return a ? send(res, 200, a) : fail(res, 404, "not_found", "no such agent");
          }
          if (method === "PATCH" || method === "PUT") return send(res, 200, await o.agents.update(id, (await readJson(req)) as Record<string, unknown>));
          if (method === "DELETE") { o.agents.remove(id); return send(res, 200, { ok: true }); }
          res.setHeader("allow", "GET, PATCH, PUT, DELETE");
          return fail(res, 405, "method_not_allowed", "use GET, PATCH or DELETE");
        }
        return fail(res, 404, "not_found", "unknown path");
      } catch (e) {
        if (e instanceof HostedError) return fail(res, STATUS[e.code] ?? 400, e.code, e.message, e.fields);
        o.log?.warn({ err: e as Error }, "local API request failed");
        if (!res.headersSent) fail(res, 500, "internal", "internal error");
        else res.destroy();
      }
    })();
  });
  server.requestTimeout = 15_000;
  server.headersTimeout = 10_000;
  server.keepAliveTimeout = 2_000;
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(o.port, o.host, () => { server.off("error", reject); resolve(); });
  });
  const port = (server.address() as AddressInfo).port;
  const shown = o.host === "0.0.0.0" || o.host === "::" ? "127.0.0.1" : o.host;
  return {
    host: o.host, port, url: `http://${shown.includes(":") ? `[${shown}]` : shown}:${port}`,
    close: () => new Promise<void>((resolve) => { server.close(() => resolve()); server.closeAllConnections(); }),
  };
}
