import { randomBytes, randomInt, randomUUID } from "node:crypto";
import { getAddress, isAddress, type Address, type Hex } from "viem";
import type { SafeFetch } from "@ar/api/safe-fetch";
import { RootAnchorAbi } from "@ar/chain";
import { ZERO } from "@ar/merkle";
import { drandRound } from "@ar/verify/quicknet";
import { resolveQueryKey, setRootOf } from "@ar/verify/selection";
import type { SyncLeaf } from "@ar/shared";
import { fromWire, type AnswerWire } from "../resolver/answer.js";
import type { VerifiedState } from "../sync/trees.js";
import { challengeFault, cleanAnswer, judge, readFaultView, type ChallengeContext, type ChallengeOutcome } from "./challenge.js";

/**
 * Watcher sampling (P4 Task 15, SECURITY-CRITICAL). sampleOnce():
 *  1. reads the head resolver set (GET /api/v1/network/resolvers) and accepts it only when it hashes to
 *     RootAnchor.resolverSetRootAt(epoch) on chain (the set the API serves is not taken on trust);
 *  2. picks a random member (never the watcher's own operator) and a random key: 10 % an absent key, else a random
 *     answerable leaf of the watcher's verified epoch. An absent key is an absent SIBLING of a random real agent id
 *     (absentSibling: the same DID method, host and path, the last segment redrawn in the same shape), under that agent's
 *     registry, checked absent against the own tree: it carries no marker, so a resolver cannot tell the probe from a
 *     client's lookup of an id that is not (or no longer) registered (P4-R32 I3);
 *  3. calls the member's /v1/resolve directly through safeFetch (resolver endpoints are operator-supplied: https only
 *     off the local chain, no private addresses, 5 s, 1 MB) with a fresh 32-byte requestId and drandRound(now);
 *  4. classifies the answer:
 *       timeout  the request timed out;
 *       error    anything else that is not a proven answer: a refusal or other non-200, a malformed body, a signature
 *                that does not recover canonically, an answer not to this request or not signed by the member's operator,
 *                an answer FaultVerifier would not admit;
 *       invalid  the member's signed answer to this request that is provably false (challenge.ts judge): it is
 *                challenged at once (challengeFault; `challenge` says how far that got: unfunded watchers report evidence
 *                only). A provable lie that is not the member's answer to this request is challenged as well but
 *                recorded as error "not_this_request"; one the simulation refused (or that is no longer admissible) as
 *                error "unconfirmed_<reason>";
 *       valid    an honest answer to this request, signed by a key bound to the member's operator.
 *     An answer for an epoch the watcher holds no tree of proves nothing either way and is not recorded.
 *  5. stores the sample (store kind "sample") for the reporter, with the epoch of the set (the report's epoch). An
 *     invalid sample whose challenge is still pending is stored as kind "sample_held": the reporter sends it once the
 *     challenge is final (or after HOLD_MS), so the report carries the mined transaction (M4).
 * evidenceOnce() reads the API's evidence feed (GET /api/v1/watch/evidence: signed answers the gateway rejected) and runs
 * each through challengeFault (both gates); the cursor is kept in meta "watch_evidence_cursor".
 */

export const SAMPLE_KIND = "sample";
/** an invalid sample whose challenge is not final yet (the reporter moves it to SAMPLE_KIND, reporter.ts) */
export const HELD_KIND = "sample_held";
export const ABSENT_KEY_SHARE = 0.1;
export const RESOLVER_TIMEOUT_MS = 5_000;
export const RESOLVER_MAX_BYTES = 1024 * 1024;
const EVIDENCE_CURSOR_META = "watch_evidence_cursor";
const EVIDENCE_PAGE = 100;
const LEAF_TRIES = 8;
const MAX_SET = 1_000;
const HEX32 = /^0x[0-9a-fA-F]{64}$/;
const UINT = /^(0|[1-9][0-9]{0,19})$/;

export type Verdict = "valid" | "invalid" | "timeout" | "error";

/** One stored sample (store kind "sample", data). */
export interface StoredSample {
  operator: string;
  requestId: Hex;
  round: string;
  verdict: Verdict;
  latencyMs: number;
  /** the resolver set's epoch (the posted head when sampled): the watch report's epoch */
  epoch: string;
  /** why the verdict is not "valid" (a short code) */
  reason?: string;
  /** invalid: the answer's EIP-712 digest and its recovered signer (the challenges row) and how far the challenge got */
  digest?: Hex;
  signer?: string;
  challenge?: ChallengeOutcome["status"];
}

export interface SamplerContext extends ChallengeContext {
  /** the signed API client (the current one: a key rotation replaces it) */
  api: { get<T = unknown>(path: string): Promise<T> };
  /** @ar/api/safe-fetch (tests: a safeFetch with fixture hooks) */
  fetch: SafeFetch;
  /** http resolver endpoints (local chain only) */
  allowHttp: boolean;
  /** uniform in [0, 1) */
  random: () => number;
  /** the watcher's own operator (never sampled), or "unbound" */
  self?: () => Promise<"unbound" | Address>;
}

export type SampleResult = StoredSample | { skipped: "not_synced" | "no_resolvers" | "set_unavailable" | "set_mismatch" | "inconclusive" };

interface Member { operator: Address; signer: Address; endpoint: string; weight: number | null }

const lower = (h: string) => h.toLowerCase() as Hex;
const rand32 = (): Hex => `0x${randomBytes(32).toString("hex")}`;
const isObj = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

/** verified resolver-set roots per epoch (a posted root never changes) */
const checkedSets = new WeakMap<object, Map<string, Hex>>();

async function headSet(ctx: SamplerContext): Promise<{ epoch: bigint; members: Member[] } | "set_unavailable" | "set_mismatch"> {
  let raw: unknown;
  try {
    raw = await ctx.api.get("/api/v1/network/resolvers");
  } catch (e) {
    ctx.log.warn({ err: e as Error }, "watcher: the resolver set could not be read");
    return "set_unavailable";
  }
  if (!isObj(raw) || typeof raw.epoch !== "string" || !UINT.test(raw.epoch) || !Array.isArray(raw.resolvers) || raw.resolvers.length > MAX_SET) return "set_unavailable";
  const members: Member[] = [];
  for (const r of raw.resolvers) {
    if (!isObj(r) || typeof r.operator !== "string" || !isAddress(r.operator, { strict: false }) || typeof r.signer !== "string" || !isAddress(r.signer, { strict: false }) || typeof r.endpoint !== "string") return "set_unavailable";
    // P7b-5: a v2 epoch's members carry their committed weights (all or none)
    const weight = r.weight === undefined || r.weight === null ? null : typeof r.weight === "number" && Number.isSafeInteger(r.weight) && r.weight >= 1 && r.weight <= 0xffff_ffff ? r.weight : NaN;
    if (Number.isNaN(weight)) return "set_unavailable";
    members.push({ operator: getAddress(r.operator), signer: getAddress(r.signer), endpoint: r.endpoint, weight });
  }
  const epoch = BigInt(raw.epoch);
  let root: string;
  try { root = setRootOf(members); } catch { return "set_unavailable"; }
  let cache = checkedSets.get(ctx.store);
  if (!cache) checkedSets.set(ctx.store, (cache = new Map()));
  let onChain = cache.get(raw.epoch);
  if (onChain === undefined) {
    try {
      onChain = lower((await ctx.publicClient.readContract({ address: ctx.deployment.contracts.RootAnchor, abi: RootAnchorAbi, functionName: "resolverSetRootAt", args: [epoch] })) as string);
    } catch (e) {
      ctx.log.warn({ err: e as Error }, "watcher: RootAnchor.resolverSetRootAt could not be read");
      return "set_unavailable";
    }
    if (onChain !== ZERO) {
      cache.set(raw.epoch, onChain);
      while (cache.size > 16) cache.delete(cache.keys().next().value!);
    }
  }
  if (onChain !== root) {
    ctx.log.error({ epoch: raw.epoch, served: root, anchored: onChain }, "watcher: the API's resolver set does not hash to the anchored resolverSetRoot; not sampled");
    return "set_mismatch";
  }
  return { epoch, members };
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const HEXSEG = /^[0-9a-f]+$/;
const pickChar = (set: string) => set[randomInt(0, set.length)]!;
/** a fresh value of the same shape: a v4 uuid for a uuid, hex for lowercase hex, else the same character class at each place */
function redraw(seg: string): string {
  if (UUID.test(seg)) return seg === seg.toUpperCase() ? randomUUID().toUpperCase() : randomUUID();
  const hex = HEXSEG.test(seg);
  return [...seg].map((ch) => {
    if (hex) return pickChar("0123456789abcdef");
    if (/[0-9]/.test(ch)) return pickChar("0123456789");
    if (/[a-z]/.test(ch)) return pickChar("abcdefghijklmnopqrstuvwxyz");
    if (/[A-Z]/.test(ch)) return pickChar("ABCDEFGHIJKLMNOPQRSTUVWXYZ");
    return ch;
  }).join("");
}

/**
 * An absent sibling of a real agent id (I3): the same id with its last segment redrawn in the same shape
 * (did:web:host:agents:<uuid> → another v4 uuid; did:web:host:registries:slug:<id> → another id of the same character
 * classes), or for a domain DID (did:web:<host>) its first host label. No fixed prefix, suffix or reserved name, so the
 * probe looks like a client's lookup of an id the network does not hold. The caller checks it is absent.
 */
export function absentSibling(agentId: string): string {
  const parts = agentId.split(":");
  for (let i = 0; i < 8; i++) {
    let out: string;
    if (parts.length === 3 && parts[0] === "did") {
      const labels = parts[2]!.split(".");
      labels[0] = redraw(labels[0]!);
      out = [parts[0], parts[1], labels.join(".")].join(":");
    } else {
      out = [...parts.slice(0, -1), redraw(parts.at(-1)!)].join(":");
    }
    if (out !== agentId) return out;
  }
  return `${agentId}${pickChar("0123456789")}`;
}

/** A random answerable leaf of the epoch, or null when none is found in LEAF_TRIES draws. */
function randomLeaf(ctx: SamplerContext, state: VerifiedState, n: number): { registryId: Hex; agentId: string; key: Hex } | null {
  for (let i = 0; i < LEAF_TRIES; i++) {
    const row = ctx.store.leafAt(Math.min(n - 1, Math.floor(ctx.random() * n)));
    if (!row) continue;
    const leaf: SyncLeaf | null = state.leaf(row.registryId, row.key);
    if (!leaf || leaf.card === null || typeof leaf.agentId !== "string" || leaf.agentId === "") continue;
    if (resolveQueryKey(lower(leaf.registryId), leaf.agentId) !== lower(leaf.key)) continue;
    return { registryId: lower(leaf.registryId), agentId: leaf.agentId, key: lower(leaf.key) };
  }
  return null;
}

/** A random key to ask: an answerable leaf of the epoch (90 %), else an absent sibling of one (see absentSibling). */
function pickTarget(ctx: SamplerContext, state: VerifiedState): { registryId: Hex; agentId: string; key: Hex } {
  const n = ctx.store.leafCount();
  const absent = n === 0 || ctx.random() < ABSENT_KEY_SHARE;
  const leaf = n > 0 ? randomLeaf(ctx, state, n) : null;
  if (leaf && !absent) return leaf;
  if (leaf) {
    for (let i = 0; i < LEAF_TRIES; i++) {
      const agentId = absentSibling(leaf.agentId);
      const key = resolveQueryKey(leaf.registryId, agentId);
      if (state.branch(leaf.registryId).get(key) === undefined) return { registryId: leaf.registryId, agentId, key };
    }
  }
  // no real id to model the lookup on (an empty epoch): a did:web with a random host under the root registry
  const registryId = lower(ctx.deployment.rootRegistryId);
  const agentId = `did:web:${randomBytes(5).toString("hex")}.com`;
  return { registryId, agentId, key: resolveQueryKey(registryId, agentId) };
}

function endpointOf(raw: string, allowHttp: boolean): string | null {
  try {
    const u = new URL(raw);
    if (u.protocol !== "https:" && !(allowHttp && u.protocol === "http:")) return null;
    if (u.username || u.password || u.search || u.hash) return null;
    return `${u.origin}${u.pathname.replace(/\/+$/, "")}`;
  } catch {
    return null;
  }
}

/** The first result's answer and signature of a /v1/resolve body, validated; null when malformed. */
function answerOf(body: unknown): { wire: AnswerWire; sig: Hex } | null {
  if (!isObj(body) || !Array.isArray(body.results) || body.results.length !== 1) return null;
  const r = body.results[0];
  if (!isObj(r) || !isObj(r.answer) || typeof r.answerSig !== "string") return null;
  const w = r.answer;
  for (const k of ["key", "registryId", "valueHash", "root", "requestId"] as const) if (typeof w[k] !== "string" || !HEX32.test(w[k] as string)) return null;
  for (const k of ["epoch", "drandRound"] as const) if (typeof w[k] !== "string" || !UINT.test(w[k] as string) || BigInt(w[k] as string) >= 1n << 64n) return null;
  if (typeof w.present !== "boolean") return null;
  const wire: AnswerWire = {
    key: lower(w.key as string), registryId: lower(w.registryId as string), present: w.present, valueHash: lower(w.valueHash as string),
    epoch: w.epoch as string, root: lower(w.root as string), drandRound: w.drandRound as string, requestId: lower(w.requestId as string),
  };
  return { wire, sig: r.answerSig as Hex };
}

/** One sample (see the module comment). Never throws for a resolver's behaviour; throws only when the chain cannot be read. */
export async function sampleOnce(ctx: SamplerContext): Promise<SampleResult> {
  const state = ctx.verified();
  if (!state) return { skipped: "not_synced" };
  const set = await headSet(ctx);
  if (typeof set === "string") return { skipped: set };
  const self = ctx.self ? await ctx.self() : "unbound";
  const members = set.members.filter((m) => self === "unbound" || m.operator !== self);
  if (!members.length) return { skipped: "no_resolvers" };
  const m = members[Math.min(members.length - 1, Math.floor(ctx.random() * members.length))]!;
  const target = pickTarget(ctx, state);
  const requestId = rand32();
  const now = ctx.now?.() ?? Date.now();
  const round = drandRound(now / 1000);
  const base: Omit<StoredSample, "verdict" | "latencyMs"> = { operator: m.operator.toLowerCase(), requestId, round: round.toString(), epoch: set.epoch.toString() };
  const record = (s: StoredSample): StoredSample => {
    // an invalid sample whose challenge is still pending waits for it (M4: the report must carry the mined transaction)
    ctx.store.addSample(s.verdict === "invalid" && s.challenge === "pending" ? HELD_KIND : SAMPLE_KIND, s, new Date(now));
    return s;
  };

  const endpoint = endpointOf(m.endpoint, ctx.allowHttp);
  if (!endpoint) return record({ ...base, verdict: "error", latencyMs: 0, reason: "bad_endpoint" });
  const qs = new URLSearchParams({ registry: target.registryId, agent: target.agentId, round: round.toString(), requestId });
  const t0 = performance.now();
  let status: number;
  let body: unknown = null;
  try {
    const res = await ctx.fetch(`${endpoint}/v1/resolve?${qs}`, { allowHttp: ctx.allowHttp, timeoutMs: RESOLVER_TIMEOUT_MS, maxBytes: RESOLVER_MAX_BYTES, headers: { accept: "application/json" } });
    status = res.status;
    try {
      body = JSON.parse(new TextDecoder().decode(res.body));
    } catch {
      body = null;
    }
  } catch (e) {
    const latencyMs = Math.round(performance.now() - t0);
    const code = (e as { code?: unknown })?.code;
    return record({ ...base, verdict: code === "timeout" ? "timeout" : "error", latencyMs, reason: typeof code === "string" ? code : "request_failed" });
  }
  const latencyMs = Math.min(0xffff_ffff, Math.round(performance.now() - t0));
  if (status !== 200) return record({ ...base, verdict: "error", latencyMs, reason: `http_${status}` });
  const got = answerOf(body);
  const answer = got ? cleanAnswer(fromWire(got.wire)) : null;
  if (!got || !answer) return record({ ...base, verdict: "error", latencyMs, reason: "malformed" });

  const view = await readFaultView(ctx, answer, got.sig);
  const j = judge(answer, got.sig, view);
  if ("inadmissible" in j) {
    if (j.inadmissible === "no_own_tree" || j.inadmissible === "own_tree_mismatch") return { skipped: "inconclusive" };
    return record({ ...base, verdict: "error", latencyMs, reason: j.inadmissible });
  }
  // the answer is to this request and signed by a key of the sampled member's operator (else it says nothing about m)
  const bound = answer.requestId === requestId && answer.drandRound === round && answer.key === target.key && answer.registryId === target.registryId && view.operator === m.operator;
  if (j.fault) {
    // a provable lie is challenged whoever signed it; it is m's invalid sample only when it is m's answer to this request
    // (the API credits a fault by the answer's requestId and the slashed operator) and the simulation did not refuse it
    const outcome = await challengeFault(ctx, answer, got.sig);
    const ids = { digest: view.digest, signer: view.signer!.toLowerCase() };
    if (!bound) return record({ ...base, verdict: "error", latencyMs, reason: "not_this_request", ...ids, challenge: outcome.status });
    if (outcome.status === "refused" || outcome.status === "inadmissible" || outcome.status === "honest") {
      return record({ ...base, verdict: "error", latencyMs, reason: `unconfirmed_${j.reason}`, ...ids, challenge: outcome.status });
    }
    return record({ ...base, verdict: "invalid", latencyMs, reason: j.reason, ...ids, challenge: outcome.status });
  }
  return record(bound ? { ...base, verdict: "valid", latencyMs } : { ...base, verdict: "error", latencyMs, reason: "not_this_request" });
}

/** One page of the evidence feed through challengeFault; returns how many items it read and their outcomes. */
export async function evidenceOnce(ctx: SamplerContext): Promise<{ read: number; outcomes: ChallengeOutcome[] }> {
  const cursor = ctx.store.getMeta(EVIDENCE_CURSOR_META);
  const page = await ctx.api.get<unknown>(`/api/v1/watch/evidence?limit=${EVIDENCE_PAGE}${cursor ? `&after=${encodeURIComponent(cursor)}` : ""}`);
  if (!isObj(page) || !Array.isArray(page.evidence)) throw new Error("the evidence feed answered something unexpected");
  const outcomes: ChallengeOutcome[] = [];
  for (const e of page.evidence.slice(0, EVIDENCE_PAGE)) {
    const got = isObj(e) ? answerOf({ results: [{ answer: e.answer, answerSig: e.answerSig }] }) : null;
    const answer = got ? cleanAnswer(fromWire(got.wire)) : null;
    if (got && answer) outcomes.push(await challengeFault(ctx, answer, got.sig));
  }
  if (typeof page.next === "string" && page.next.length <= 128) ctx.store.setMeta(EVIDENCE_CURSOR_META, page.next);
  return { read: page.evidence.length, outcomes };
}
