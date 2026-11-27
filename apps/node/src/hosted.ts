import { randomBytes } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import type { KeyObject } from "node:crypto";
import { EXT, cardHash, signCard, withExtension, type AgentCard } from "@ar/card";
import { ApiError, createApiClient, readCapped, requestTarget } from "./api-client.js";
import type { Logger } from "./log.js";
import type { NodeStore } from "./store.js";

/**
 * MVP A3: the agents this node hosts. They live in the node's own store (hosted_agents, store.ts) and are pushed to the hub
 * registry the hub made for the node at join (a connector registry keyed by the node's Ed25519 key).
 *
 *  - Cards are built and SIGNED here, with the node key, kid `<registry onchain id>#<key version>` and the identity extension
 *    (did = `<didPrefix><agent id>`, registry = the registry id). The hub verifies them like any connector card.
 *  - Credentials: the hub hands the node a connector token (arc_...) over the node-signed POST /api/v1/nodes/registry. They
 *    are kept in DATA_DIR/registry.json (mode 0600), never printed or logged; a 401 from the sync fetches a fresh set.
 *  - Sync: POST /api/connector/sync with every live card plus the tombstones of removed agents (a batch is all or none on the
 *    hub). Run at start, on every change, and as a full re-push every few minutes (main.ts); a failure keeps every agent
 *    locally and retries with exponential backoff (HOSTED_BACKOFF_*). A card the hub refuses for good (422 with its index)
 *    is marked rejected and left out of the batch, so one bad card never blocks the others.
 *  - Status per agent (what `ar agent list` shows): synced (the hub holds exactly this card), pending (not pushed yet), error
 *    (the last push failed or the hub refused this card: the reason is kept, nothing leaks beyond the hub's own message).
 */

export const REGISTRY_FILE = "registry.json";
export const SYNC_PATH = "/api/connector/sync";
export const REGISTRY_PATH = "/api/v1/nodes/registry";
export const NAME_MAX = 80;
export const DESCRIPTION_MAX = 500;
export const URL_MAX = 300;
export const CAPABILITIES_MAX = 20;
export const CAPABILITY_MAX = 40;
/** at most this many agents per node locally (the hub's per-user cap is the real limit) */
export const AGENTS_MAX = 200;
export const HOSTED_BACKOFF_BASE_MS = 5_000;
export const HOSTED_BACKOFF_MAX_MS = 300_000;
const BATCH_MAX = 500;
const META_FAILS = "hosted_sync_fails";
const META_NEXT = "hosted_sync_next_at";

/** A refusal the person adding an agent can act on. Never carries a secret. */
export class HostedError extends Error {
  constructor(readonly code: string, message: string, readonly fields?: Record<string, string>) {
    super(message);
  }
}

export interface RegistryCreds { nodeId: string; registryId: string; slug: string; onchainId: string; kid: string; didPrefix: string; token: string }
export interface AgentInput { name?: unknown; url?: unknown; description?: unknown; capabilities?: unknown }
export interface CleanAgent { name: string; url: string; description: string; capabilities: string[] }
export type AgentStatus = "synced" | "pending" | "error";
export interface AgentView { id: string; name: string; url: string; description: string; capabilities: string[]; did: string; status: AgentStatus; error: string | null; updatedAt: string; syncedAt: string | null }

// ---------------------------------------------------------------- validation

const ch = (...codes: number[]) => codes.map((c) => String.fromCharCode(c)).join("");
/** C0 and C1 controls, DEL, and the two Unicode line separators: replaced by a space */
const CONTROL = new RegExp(`[${ch(0)}-${ch(0x1f)}${ch(0x7f)}-${ch(0x9f)}${ch(0x2028, 0x2029)}]`, "g");
const CAPABILITY = /^[A-Za-z0-9][A-Za-z0-9 _.:/-]{0,39}$/;

/** true when the text holds an unpaired UTF-16 surrogate (it cannot be stored as UTF-8 JSON) */
function hasLoneSurrogate(s: string): boolean {
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      const n = s.charCodeAt(i + 1);
      if (n >= 0xdc00 && n <= 0xdfff) i++;
      else return true;
    } else if (c >= 0xdc00 && c <= 0xdfff) return true;
  }
  return false;
}

const oneLine = (v: unknown, field: string, max: number, required: boolean): string => {
  if (v === undefined || v === null || v === "") {
    if (required) throw new HostedError("invalid_input", `${field} is required`, { [field]: "required" });
    return "";
  }
  if (typeof v !== "string") throw new HostedError("invalid_input", `${field} must be text`, { [field]: "must be text" });
  if (hasLoneSurrogate(v)) throw new HostedError("invalid_input", `${field} is not valid text`, { [field]: "not valid text" });
  const s = v.replace(CONTROL, " ").replace(/\s+/g, " ").trim();
  if (required && s === "") throw new HostedError("invalid_input", `${field} is required`, { [field]: "required" });
  if (Array.from(s).length > max) throw new HostedError("invalid_input", `${field} is too long (at most ${max} characters)`, { [field]: `at most ${max} characters` });
  return s;
};

/** The agent's public address: https (http only where allowHttp), no credentials, query or fragment (they would sit in every card). */
export function validateUrl(v: unknown, allowHttp: boolean): string {
  const raw = oneLine(v, "url", URL_MAX, true);
  const bad = (why: string) => new HostedError("invalid_input", `url ${why}`, { url: why });
  let u: URL;
  try { u = new URL(raw); } catch { throw bad("is not a web address"); }
  if (u.protocol !== "https:" && !(allowHttp && u.protocol === "http:")) throw bad(allowHttp ? "must start with https:// (or http://)" : "must start with https://");
  if (u.username || u.password) throw bad("must not hold a username or password");
  if (u.search || u.hash || /[?#]/.test(raw)) throw bad("must not have a query or a fragment");
  if (u.hostname === "") throw bad("has no host");
  return u.pathname === "/" ? u.origin : u.href;
}

export function validateAgent(i: AgentInput, allowHttp: boolean): CleanAgent {
  const name = oneLine(i.name, "name", NAME_MAX, true);
  const url = validateUrl(i.url, allowHttp);
  const description = oneLine(i.description, "description", DESCRIPTION_MAX, false) || name;
  let caps: unknown[] = [];
  if (i.capabilities !== undefined && i.capabilities !== null && i.capabilities !== "") {
    caps = Array.isArray(i.capabilities) ? i.capabilities : typeof i.capabilities === "string" ? i.capabilities.split(",") : [0];
  }
  const capabilities: string[] = [];
  for (const c of caps) {
    if (typeof c !== "string") throw new HostedError("invalid_input", "capabilities must be a list of short names", { capabilities: "must be a list of short names" });
    const s = c.replace(CONTROL, " ").replace(/\s+/g, " ").trim();
    if (s === "") continue;
    if (!CAPABILITY.test(s)) throw new HostedError("invalid_input", `a capability must be 1 to ${CAPABILITY_MAX} letters, digits, spaces or _ . : / -`, { capabilities: `1 to ${CAPABILITY_MAX} letters, digits, spaces or _ . : / -` });
    if (!capabilities.includes(s)) capabilities.push(s);
  }
  if (capabilities.length > CAPABILITIES_MAX) throw new HostedError("invalid_input", `at most ${CAPABILITIES_MAX} capabilities`, { capabilities: `at most ${CAPABILITIES_MAX}` });
  return { name, url, description, capabilities };
}

// ---------------------------------------------------------------- registry credentials

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const credsOf = (v: unknown): RegistryCreds | null => {
  const o = (v && typeof v === "object" ? v : {}) as Record<string, unknown>;
  const s = (k: string) => (typeof o[k] === "string" ? (o[k] as string) : "");
  const c = { nodeId: s("nodeId"), registryId: s("registryId"), slug: s("slug"), onchainId: s("onchainId"), kid: s("kid"), didPrefix: s("didPrefix"), token: s("token") };
  return UUID.test(c.nodeId) && UUID.test(c.registryId) && /^0x[0-9a-f]{64}$/.test(c.onchainId) && /^0x[0-9a-f]{64}#[1-9][0-9]*$/.test(c.kid)
    && c.didPrefix.startsWith("did:web:") && c.didPrefix.endsWith(":") && /^arc_[\w-]{20,80}$/.test(c.token) && c.slug !== "" ? c : null;
};

export function loadRegistry(dir: string): RegistryCreds | null {
  try {
    return credsOf(JSON.parse(readFileSync(join(dir, REGISTRY_FILE), "utf8")));
  } catch {
    return null;
  }
}

export function saveRegistry(dir: string, c: RegistryCreds): void {
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const tmp = join(dir, `${REGISTRY_FILE}.${randomBytes(4).toString("hex")}.tmp`);
  writeFileSync(tmp, JSON.stringify(c), { mode: 0o600 });
  try { chmodSync(tmp, 0o600); } catch { /* not on every platform */ }
  renameSync(tmp, join(dir, REGISTRY_FILE));
}

/** Asks the hub for the node's registry credentials (a new connector token; the hub makes the registry if there is none) and keeps them. */
export async function fetchRegistry(o: { dir: string; apiUrl: string; nodeId: string; ed25519: KeyObject; fetch?: typeof fetch }): Promise<RegistryCreds> {
  const api = createApiClient({ apiUrl: o.apiUrl, nodeId: o.nodeId, ed25519: o.ed25519, ...(o.fetch ? { fetch: o.fetch } : {}) });
  const r = (await api.post(REGISTRY_PATH, {})) as { registry?: Record<string, unknown>; connectorToken?: unknown };
  const c = credsOf({ nodeId: o.nodeId, registryId: r.registry?.id, slug: r.registry?.slug, onchainId: r.registry?.onchainId, kid: r.registry?.kid, didPrefix: r.registry?.didPrefix, token: r.connectorToken });
  if (!c) throw new ApiError(200, "invalid_response", "the hub's registry answer is not what this node expects");
  saveRegistry(o.dir, c);
  return c;
}

// ---------------------------------------------------------------- the local store of agents

interface Row {
  id: string; name: string; url: string; description: string; capabilities: string; did: string; card: string; card_hash: string;
  synced_hash: string | null; removed: number; rejected: number; error: string | null; updated_at: number; synced_at: number | null;
}
const rows = (store: NodeStore): Row[] => store.db.prepare("SELECT * FROM hosted_agents ORDER BY updated_at, id").all() as unknown as Row[];
const rowOf = (store: NodeStore, id: string): Row | undefined => store.db.prepare("SELECT * FROM hosted_agents WHERE id = ?").get(id) as unknown as Row | undefined;

function viewOf(r: Row): AgentView {
  const status: AgentStatus = r.error !== null || r.rejected === 1 ? "error" : r.synced_hash === r.card_hash ? "synced" : "pending";
  return {
    id: r.id, name: r.name, url: r.url, description: r.description, capabilities: JSON.parse(r.capabilities) as string[], did: r.did, status,
    error: r.error, updatedAt: new Date(r.updated_at).toISOString(), syncedAt: r.synced_at === null ? null : new Date(r.synced_at).toISOString(),
  };
}

const slug = (s: string) => s.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 40);

/** Builds the agent's A2A card and signs it with the node key (kid from the registry credentials). */
export async function buildCard(a: CleanAgent, id: string, creds: Pick<RegistryCreds, "didPrefix" | "onchainId" | "kid">, key: KeyObject): Promise<AgentCard> {
  const skills = a.capabilities.map((c, n) => ({ id: slug(c) || `skill-${n + 1}`, name: c, description: c, tags: [c.toLowerCase()] }));
  const draft: AgentCard = {
    name: a.name, description: a.description, version: "1",
    supportedInterfaces: [{ url: a.url, protocolBinding: "JSONRPC", protocolVersion: "1.0" }],
    capabilities: {}, defaultInputModes: ["text/plain"], defaultOutputModes: ["text/plain"], skills,
  };
  try {
    return await signCard(withExtension(draft, EXT.identity, { did: `${creds.didPrefix}${id}`, registry: creds.onchainId }), { privateKey: key, kid: creds.kid });
  } catch (e) {
    throw new HostedError("invalid_card", `the agent cannot be made into a card: ${(e as Error).message.slice(0, 160)}`);
  }
}

export interface HostedService {
  list(): AgentView[];
  get(id: string): AgentView | null;
  add(input: AgentInput): Promise<AgentView>;
  update(id: string, patch: AgentInput): Promise<AgentView>;
  remove(id: string): AgentView;
}

export interface HostedServiceOptions {
  store: NodeStore;
  /** the registry credentials (null: the node has no registry yet) */
  creds: () => RegistryCreds | null;
  /** the node's current Ed25519 private key */
  key: () => KeyObject;
  allowHttp: boolean;
  /** called after every change (the node pushes soon) */
  onChange?: () => void;
}

export function createHostedService(o: HostedServiceOptions): HostedService {
  const need = (): RegistryCreds => {
    const c = o.creds();
    if (!c) throw new HostedError("no_registry", "this node has no registry yet: join the hub first (ar node join) and let the node reach it");
    return c;
  };
  const exists = (id: string): Row => {
    const r = typeof id === "string" && /^[a-z0-9-]{1,60}$/.test(id) ? rowOf(o.store, id) : undefined;
    if (!r || r.removed === 1) throw new HostedError("not_found", "no such agent");
    return r;
  };
  const save = (id: string, c: CleanAgent, card: AgentCard, did: string, prev?: Row) => {
    const hash = cardHash(card);
    const unchanged = prev !== undefined && prev.card_hash === hash;
    o.store.db.prepare(
      `INSERT INTO hosted_agents (id, name, url, description, capabilities, did, card, card_hash, synced_hash, removed, rejected, error, updated_at, synced_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?)
       ON CONFLICT (id) DO UPDATE SET name = excluded.name, url = excluded.url, description = excluded.description, capabilities = excluded.capabilities, card = excluded.card,
         card_hash = excluded.card_hash, rejected = excluded.rejected, error = excluded.error, updated_at = excluded.updated_at`,
    ).run(id, c.name, c.url, c.description, JSON.stringify(c.capabilities), did, JSON.stringify(card), hash, prev?.synced_hash ?? null, unchanged ? prev.rejected : 0, unchanged ? prev.error : null, Date.now(), prev?.synced_at ?? null);
  };
  return {
    list: () => rows(o.store).filter((r) => r.removed === 0).map(viewOf),
    get: (id) => { const r = rowOf(o.store, id); return r && r.removed === 0 ? viewOf(r) : null; },
    async add(input) {
      const creds = need();
      const clean = validateAgent(input, o.allowHttp);
      if (rows(o.store).filter((r) => r.removed === 0).length >= AGENTS_MAX) throw new HostedError("too_many_agents", `a node hosts at most ${AGENTS_MAX} agents`);
      const id = `${slug(clean.name) || "agent"}-${randomBytes(3).toString("hex")}`;
      const card = await buildCard(clean, id, creds, o.key());
      o.store.transaction(() => save(id, clean, card, `${creds.didPrefix}${id}`));
      o.onChange?.();
      return viewOf(rowOf(o.store, id)!);
    },
    async update(id, patch) {
      const creds = need();
      const prev = exists(id);
      const clean = validateAgent({
        name: patch.name ?? prev.name, url: patch.url ?? prev.url,
        // a description that was only the name follows a renamed agent
        description: patch.description ?? (patch.name !== undefined && prev.description === prev.name ? undefined : prev.description),
        capabilities: patch.capabilities ?? (JSON.parse(prev.capabilities) as string[]),
      }, o.allowHttp);
      const card = await buildCard(clean, id, creds, o.key());
      o.store.transaction(() => save(id, clean, card, prev.did, prev));
      o.onChange?.();
      return viewOf(rowOf(o.store, id)!);
    },
    remove(id) {
      const prev = exists(id);
      // a tombstone, kept until the hub has acknowledged it (an agent the hub never saw is ignored there)
      o.store.db.prepare("UPDATE hosted_agents SET removed = 1, error = NULL, rejected = 0, updated_at = ? WHERE id = ?").run(Date.now(), id);
      o.onChange?.();
      return viewOf(prev);
    },
  };
}

// ---------------------------------------------------------------- sync

export interface SyncReport { status: "ok" | "idle" | "skipped" | "failed"; pushed: number; removed: number; error?: string; code?: string; nextAt?: number }
export interface SyncOptions {
  store: NodeStore;
  creds: RegistryCreds;
  apiUrl: string;
  fetch?: typeof fetch;
  now?: () => number;
  /** push even when a backoff is running (a change, the start, the periodic re-push) */
  force?: boolean;
  /** on a 401 the connector token is stale (rotated or revoked): fetch a fresh set; the sync then retries once */
  refreshCreds?: () => Promise<RegistryCreds>;
  log?: Pick<Logger, "warn" | "debug">;
}

const message = (e: unknown, fallback: string) => String((e as Error | undefined)?.message ?? fallback).replace(/\s+/g, " ").slice(0, 200);
const metaNum = (store: NodeStore, k: string) => Number(store.getMeta(k) ?? 0) || 0;

/** Pushes the live cards and the tombstones in one connector sync. Never throws: a failure is the report, the agents stay. */
export async function syncHosted(o: SyncOptions): Promise<SyncReport> {
  const now = (o.now ?? Date.now)();
  if (!o.force && metaNum(o.store, META_NEXT) > now) return { status: "skipped", pushed: 0, removed: 0, nextAt: metaNum(o.store, META_NEXT) };
  let creds = o.creds;
  let refreshed = false;
  for (let attempt = 0; attempt < 6; attempt++) {
    const all = rows(o.store);
    const live = all.filter((r) => r.removed === 0 && r.rejected === 0).slice(0, BATCH_MAX);
    const tombs = all.filter((r) => r.removed === 1).slice(0, BATCH_MAX);
    if (!live.length && !tombs.length) {
      o.store.setMeta(META_FAILS, "0");
      o.store.setMeta(META_NEXT, "0");
      return { status: "idle", pushed: 0, removed: 0 };
    }
    const res = await post(o, creds, { cards: live.map((r) => JSON.parse(r.card) as unknown), tombstones: tombs.map((r) => r.did) });
    if (res.ok) {
      const at = Date.now();
      o.store.transaction(() => {
        for (const r of live) o.store.db.prepare("UPDATE hosted_agents SET synced_hash = ?, synced_at = ?, error = NULL WHERE id = ? AND card_hash = ?").run(r.card_hash, at, r.id, r.card_hash);
        for (const r of tombs) o.store.db.prepare("DELETE FROM hosted_agents WHERE id = ? AND removed = 1").run(r.id);
        o.store.setMeta(META_FAILS, "0");
        o.store.setMeta(META_NEXT, "0");
      });
      return { status: "ok", pushed: live.length, removed: tombs.length };
    }
    if (res.status === 401 && !refreshed && o.refreshCreds) {
      refreshed = true;
      try {
        creds = await o.refreshCreds();
        continue;
      } catch (e) {
        return fail(o, now, "invalid_token", `the registry token is no longer valid and could not be renewed: ${message(e, "renewal failed")}`, live);
      }
    }
    // the hub refused ONE card for good (a bad card, a DID it does not allow): left out of the batch, the others go again
    const bad = res.index !== undefined ? live[res.index] : undefined;
    if (bad && (res.status === 422 || res.status === 413 || (res.status === 409 && res.code === "did_conflict"))) {
      o.store.db.prepare("UPDATE hosted_agents SET rejected = 1, error = ? WHERE id = ?").run(`the hub refused this agent (${res.code}): ${res.reason ?? res.message}`.slice(0, 300), bad.id);
      o.log?.warn({ agent: bad.id, code: res.code }, "the hub refused a hosted agent's card; it is kept locally and left out of the pushes until it is changed");
      continue;
    }
    return fail(o, now, res.code, res.message, live, res.retryAfterMs);
  }
  return fail(o, now, "too_many_refusals", "the hub refused several cards in a row", rows(o.store).filter((r) => r.removed === 0 && r.rejected === 0));
}

function fail(o: SyncOptions, now: number, code: string, msg: string, pending: Row[], retryAfterMs?: number): SyncReport {
  const fails = metaNum(o.store, META_FAILS) + 1;
  const wait = Math.max(retryAfterMs ?? 0, Math.min(HOSTED_BACKOFF_MAX_MS, HOSTED_BACKOFF_BASE_MS * 2 ** Math.min(fails - 1, 16)));
  const nextAt = now + wait;
  const text = `${code}: ${msg}`.slice(0, 300);
  o.store.transaction(() => {
    o.store.setMeta(META_FAILS, String(fails));
    o.store.setMeta(META_NEXT, String(nextAt));
    // every agent the hub does not hold yet carries the reason; none is lost or changed
    for (const r of pending) if (r.synced_hash !== r.card_hash) o.store.db.prepare("UPDATE hosted_agents SET error = ? WHERE id = ? AND rejected = 0").run(text, r.id);
  });
  o.log?.warn({ code, nextInMs: wait }, "pushing the hosted agents to the hub failed; they stay here and are retried");
  return { status: "failed", pushed: 0, removed: 0, error: text, code, nextAt };
}

interface PostResult { ok: boolean; status: number; code: string; message: string; index?: number; reason?: string; retryAfterMs?: number }

async function post(o: SyncOptions, creds: RegistryCreds, body: { cards: unknown[]; tombstones: string[] }): Promise<PostResult> {
  let url: string;
  try { url = requestTarget(o.apiUrl, SYNC_PATH).url; } catch (e) { return { ok: false, status: 0, code: "bad_api_url", message: message(e, "bad API address") }; }
  try {
    const res = await (o.fetch ?? fetch)(url, {
      method: "POST", redirect: "manual", signal: AbortSignal.timeout(45_000),
      headers: { "content-type": "application/json", accept: "application/json", authorization: `Bearer ${creds.token}` }, body: JSON.stringify(body),
    });
    let json: Record<string, unknown> = {};
    try { json = (JSON.parse(new TextDecoder().decode(await readCapped(res, 1024 * 1024))) ?? {}) as Record<string, unknown>; } catch { /* not JSON */ }
    if (res.ok) return { ok: true, status: res.status, code: "ok", message: "" };
    const ra = Number(res.headers.get("retry-after"));
    return {
      ok: false, status: res.status, code: typeof json.error === "string" ? json.error : `http_${res.status}`,
      message: typeof json.message === "string" ? json.message : `the hub answered ${res.status}`,
      ...(typeof json.index === "number" ? { index: json.index } : {}), ...(typeof json.reason === "string" ? { reason: json.reason } : {}),
      ...(Number.isFinite(ra) && ra > 0 ? { retryAfterMs: Math.min(ra, 300) * 1000 } : {}),
    };
  } catch {
    return { ok: false, status: 0, code: "unreachable", message: "the hub could not be reached" };
  }
}

export const registryExists = (dir: string) => existsSync(join(dir, REGISTRY_FILE));
