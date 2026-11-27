import type { IncomingMessage, ServerResponse } from "node:http";
import type { Address } from "viem";
import type { Hex } from "@ar/merkle";
import { resolveQueryKey, searchQueryKey } from "@ar/verify/selection";
import type { Logger } from "../log.js";
import type { VerifiedState } from "../sync/trees.js";
import { EPOCH_REFUSALS, toWire, type AnswerSigner, type AnswerWire, type SignRefusal, type Signed } from "./answer.js";
import { clientKey, parseTrustedProxies } from "./client-ip.js";
import { indexOf, search, termsOf, type IndexedLeaf } from "./search.js";

/**
 * The resolver's public endpoints (P4 Task 11, SECURITY-CRITICAL), served from the node's verified epoch:
 *
 *   GET /v1/resolve?registry=<bytes32>&agent=<DID> | ?id=<uuid>   [&epoch=] &round= &requestId=<bytes32>
 *   GET /v1/search?q=&minLevel=&limit<=20                         [&epoch=] &round= &requestId=<bytes32>
 *
 * 200: { query, epoch, root, drandRound, resolver: { operator, signer }, results: [{ agent: { id, did, registryId }, card,
 *        cardSignatureValid, kya, proof, answer: AnswerWire, answerSig }] }
 *   Every result carries its own EIP-712 Answer signed by the node's signer after the guard sequence (answer.ts); a search
 *   signs each result separately, all with the request's requestId. An absent agent (registry + DID) is answered with
 *   present:false, a non-inclusion proof and a signed answer; an unknown id gives no results.
 * 409 refusals (counted in ar_refused_total{reason=<error>}):
 *   unbound        OperatorStaking.operatorOfSigner(signer) is zero (or unknown): the node serves no answers
 *   not_synced     the node holds no verified epoch, or the asked-for epoch is newer than the one it holds
 *   epoch_refused  the epoch is unanchored, invalidated, refused by the sync, its root is not the node's, its own proof
 *                  does not verify, or it is older than the epoch the node serves
 *   unanswerable   the leaf is opaque (no verified card: counted in the tree, never answered)
 *   round_skew     |round − drandRound(now)| > 5
 *   sign_refused_conflict  the signing journal holds a different answer of this signer for this agent in this epoch
 *                  (or another root for this epoch): a second, different signature would be a double sign (Task 15B)
 * 503 signing_held (Task 15B; counted as signing_held): the node signs nothing right now: it is in its doppelganger wait
 *   after a start, cannot confirm with the API that it is the only live instance of its key, or another instance runs.
 *   An asked-for epoch other than the served one is refused from local state only (the sync's refusals, the served epoch):
 *   nothing is signed for it, so no chain is read for it (P4-R22 I3: no RPC amplification, no refusal side effects).
 * 400 invalid_query (also a search with no search term: every word stop-listed or under 3 characters), 405
 * method_not_allowed, 429 rate_limited (per client, default 600 a minute; counted as rate_limited). The client is the
 * socket peer, or behind a TRUSTED_PROXIES proxy the X-Forwarded-For client; IPv6 by its /64 (client-ip.ts).
 */

export const RATE_LIMIT_PER_MIN = 600;
export const MAX_SEARCH_LIMIT = 20;
const DEFAULT_SEARCH_LIMIT = 10;
const WINDOW_MS = 60_000;
const MAX_TRACKED_IPS = 100_000;
const EXPIRE_PER_CALL = 4;
const MAX_AGENT_ID = 2_048;
const MAX_QUERY = 256;
const MAX_MIN_LEVEL = 255;
const UINT64_MAX = (1n << 64n) - 1n;
const HEX32 = /^0x[0-9a-fA-F]{64}$/;
const UUID = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;
const UINT = /^(0|[1-9][0-9]{0,19})$/;

export interface ResolverDeps {
  /** the epoch the node serves (null before the first accepted epoch, or after it was dropped) */
  current(): VerifiedState | null;
  /** the sync's refusal of `epoch`, if it refused it */
  refusal(epoch: bigint): { reason: string } | undefined;
  /** OperatorStaking.operatorOfSigner(signer), cached by the caller */
  operator(): Promise<"unbound" | Address>;
  signer: Address;
  answers: AnswerSigner;
  metrics: { answered(result: string): void; refused(reason: string): void };
  log: Logger;
  /** requests per client per minute (default 600) */
  rateLimitPerMin?: number;
  /** proxies (IPs / CIDRs) whose X-Forwarded-For names the client (default none: the header is ignored) */
  trustedProxies?: readonly string[];
  /** ms since the Unix epoch (default Date.now) */
  now?: () => number;
}

type RouteHandler = (req: IncomingMessage, res: ServerResponse) => boolean | Promise<boolean>;

class Refusal extends Error {
  constructor(readonly status: number, readonly code: string, message: string, readonly headers: Record<string, string> = {}) {
    super(message);
  }
}
const invalid = (message: string) => new Refusal(400, "invalid_query", message);

const lower = (h: string) => h.toLowerCase() as Hex;

function send(res: ServerResponse, status: number, body: unknown, headers: Record<string, string> = {}) {
  const text = JSON.stringify(body);
  res.writeHead(status, { "content-type": "application/json", "cache-control": "no-store", "content-length": Buffer.byteLength(text), "x-content-type-options": "nosniff", ...headers });
  res.end(text);
}

/** One query parameter: absent → undefined; given twice → 400. */
function param(u: URL, name: string): string | undefined {
  const all = u.searchParams.getAll(name);
  if (all.length > 1) throw invalid(`${name} is given more than once`);
  return all[0];
}
function uint64(u: URL, name: string, required: true): bigint;
function uint64(u: URL, name: string, required: false): bigint | undefined;
function uint64(u: URL, name: string, required: boolean): bigint | undefined {
  const v = param(u, name);
  if (v === undefined) {
    if (required) throw invalid(`${name} is required`);
    return undefined;
  }
  if (!UINT.test(v) || BigInt(v) > UINT64_MAX) throw invalid(`${name} must be a uint64 in decimal`);
  return BigInt(v);
}
function bytes32(u: URL, name: string): Hex {
  const v = param(u, name);
  if (v === undefined || !HEX32.test(v)) throw invalid(`${name} must be 32-byte hex (0x + 64 hex digits)`);
  return lower(v);
}

/**
 * Fixed one-minute windows per client key, at most `maxTracked` of them (default 100 000). Besides the key → window Map, a
 * FIFO queue holds the windows in the order they started (an entry whose key has since started a new window is stale and
 * skipped). Each call drops at most a few expired or stale entries from the queue's head and, when the table is full,
 * evicts the oldest live window: amortised O(1) per request whatever the table holds (P4-R22 I1: never a sweep of the
 * table; nor a Map iteration from its head, which V8 makes walk the deleted slots).
 */
export function createRateLimiter(o: { perMin: number; now?: () => number; maxTracked?: number }): (key: string) => number | null {
  type Win = { key: string; start: number; n: number };
  const now = o.now ?? Date.now;
  const max = Math.max(1, o.maxTracked ?? MAX_TRACKED_IPS);
  const windows = new Map<string, Win>();
  let queue: Win[] = [];
  let head = 0;
  const live = (w: Win) => windows.get(w.key) === w;
  return (key) => {
    const t = now();
    for (let i = 0; i < EXPIRE_PER_CALL && head < queue.length; i++) {
      const w = queue[head]!;
      const isLive = live(w);
      if (isLive && t - w.start < WINDOW_MS) break;
      if (isLive) windows.delete(w.key);
      head++;
    }
    let w = windows.get(key);
    if (!w || t - w.start >= WINDOW_MS) {
      if (!w && windows.size >= max) {
        while (head < queue.length) {
          const old = queue[head++]!;
          if (live(old)) {
            windows.delete(old.key);
            break;
          }
        }
      }
      w = { key, start: t, n: 0 };
      windows.set(key, w);
      queue.push(w);
      if (head >= 1_024 && head * 2 >= queue.length) {
        queue = queue.slice(head);
        head = 0;
      }
    }
    w.n++;
    return w.n > o.perMin ? Math.max(1, Math.ceil((w.start + WINDOW_MS - t) / 1000)) : null;
  };
}

interface Result {
  agent: { id: string | null; did: string | null; registryId: Hex };
  card: Record<string, unknown> | null;
  cardSignatureValid: boolean;
  kya: { jwt: string; attestationUid: string | null } | null;
  proof: Signed["proof"];
  answer: AnswerWire;
  answerSig: Hex;
}

export function createResolverHandler(d: ResolverDeps): RouteHandler {
  const now = d.now ?? Date.now;
  const limited = createRateLimiter({ perMin: d.rateLimitPerMin ?? RATE_LIMIT_PER_MIN, now });
  const trusted = parseTrustedProxies(d.trustedProxies ?? []);

  const refuse = (status: number, code: string, message: string) => new Refusal(status, code, message);
  const fromSign = (r: SignRefusal): Refusal => {
    if (EPOCH_REFUSALS.has(r)) return refuse(409, "epoch_refused", `The epoch is not answerable (${r}).`);
    if (r === "opaque") return refuse(409, "unanswerable", "This agent's leaf has no verified card: it is counted in the tree but never answered.");
    if (r === "held") return refuse(503, "signing_held", "This node is not signing right now (it is starting up, or another instance of it may be running). Ask another resolver.");
    if (r === "conflict") return refuse(409, "sign_refused_conflict", "This node already signed a different answer for this agent in this epoch and never signs a second one.");
    return refuse(409, "round_skew", `round is more than 5 drand rounds from this node's clock.`);
  };

  /**
   * The state to answer from: the served epoch, if the asked-for epoch (if any) is that one; else the right refusal,
   * decided locally (no chain read: nothing is signed for an epoch that is not served).
   */
  function stateFor(asked: bigint | undefined): VerifiedState {
    const state = d.current();
    if (asked === undefined || (state && asked === state.epoch)) {
      if (!state) throw refuse(409, "not_synced", "This node holds no verified epoch yet.");
      return state;
    }
    const refused = d.refusal(asked);
    if (refused) throw refuse(409, "epoch_refused", `Epoch ${asked} was refused by this node (${refused.reason}).`);
    if (!state || asked > state.epoch) throw refuse(409, "not_synced", `This node has not verified epoch ${asked}${state ? ` (it serves ${state.epoch})` : ""}.`);
    throw refuse(409, "epoch_refused", `This node serves epoch ${state.epoch} only.`);
  }

  async function resultOf(state: VerifiedState, registryId: Hex, key: Hex, round: bigint, requestId: Hex, did: string | null): Promise<Result> {
    const signed = await d.answers.signFor(state, registryId, key, round, requestId);
    if ("refused" in signed) throw fromSign(signed.refused);
    const leaf = signed.answer.present ? state.leaf(registryId, key) : null;
    if (signed.answer.present && (!leaf || leaf.card === null)) throw fromSign("opaque"); // the leaf changed under us: never answer blind
    d.metrics.answered(signed.answer.present ? "present" : "absent");
    return {
      agent: { id: leaf?.id ?? null, did: leaf?.agentId ?? did, registryId },
      card: leaf?.card ?? null,
      cardSignatureValid: leaf !== null, // verified against RegistryDirectory.keyAt when the epoch was synced
      kya: leaf?.kya ?? null,
      proof: signed.proof,
      answer: toWire(signed.answer),
      answerSig: signed.answerSig,
    };
  }

  async function resolve(u: URL) {
    const registry = param(u, "registry");
    const agent = param(u, "agent");
    const id = param(u, "id");
    if ((id !== undefined) === (registry !== undefined || agent !== undefined)) throw invalid("give either registry and agent, or id");
    const epoch = uint64(u, "epoch", false);
    const round = uint64(u, "round", true);
    const requestId = bytes32(u, "requestId");
    let target: { registryId: Hex; key: Hex; did: string | null } | null = null;
    let query: Record<string, string>;
    if (id !== undefined) {
      if (!UUID.test(id)) throw invalid("id must be a uuid");
      query = { id: id.toLowerCase() };
    } else {
      const registryId = bytes32(u, "registry");
      if (agent === undefined || agent === "" || agent.length > MAX_AGENT_ID) throw invalid(`agent must be a DID of at most ${MAX_AGENT_ID} characters`);
      let key: Hex;
      try {
        key = resolveQueryKey(registryId, agent);
      } catch {
        throw invalid("agent is not a well-formed string");
      }
      target = { registryId, key, did: agent };
      query = { registry: registryId, agent, queryKey: key };
    }
    const { state, resolver } = await ready(epoch);
    if (target === null) {
      const hit = (await indexOf(state)).byId.get(query.id!);
      if (hit && !hit.answerable) throw fromSign("opaque");
      if (hit) target = { registryId: hit.registryId, key: hit.key, did: hit.did };
    }
    let results: Result[];
    if (target) {
      results = [await resultOf(state, target.registryId, target.key, round, requestId, target.did)];
    } else {
      const no = await d.answers.checkEpoch(state, round); // nothing to sign: still refuse an unanswerable epoch or round
      if (no) throw fromSign(no);
      results = [];
    }
    return { query, epoch: state.epoch.toString(), root: state.root, drandRound: round.toString(), resolver, results };
  }

  async function searchRoute(u: URL) {
    const q = param(u, "q");
    if (q === undefined || q.length > MAX_QUERY) throw invalid(`q is required (at most ${MAX_QUERY} characters)`);
    const minLevel = uint64(u, "minLevel", false) ?? 0n;
    if (minLevel > BigInt(MAX_MIN_LEVEL)) throw invalid(`minLevel must be at most ${MAX_MIN_LEVEL}`);
    const limit = uint64(u, "limit", false) ?? BigInt(DEFAULT_SEARCH_LIMIT);
    if (limit < 1n || limit > BigInt(MAX_SEARCH_LIMIT)) throw invalid(`limit must be 1..${MAX_SEARCH_LIMIT}`);
    const epoch = uint64(u, "epoch", false);
    const round = uint64(u, "round", true);
    const requestId = bytes32(u, "requestId");
    if (termsOf(q).length === 0) throw invalid("q needs at least one search term: a word of 3 or more letters or digits that is not a stop word");
    let queryKey: Hex;
    try {
      queryKey = searchQueryKey(q, Number(minLevel));
    } catch {
      throw invalid("q is not a well-formed string");
    }
    const { state, resolver } = await ready(epoch);
    const no = await d.answers.checkEpoch(state, round); // refused even when nothing matches
    if (no) throw fromSign(no);
    const hits: IndexedLeaf[] = search(await indexOf(state), q, Number(minLevel), Number(limit));
    const results: Result[] = [];
    for (const h of hits) results.push(await resultOf(state, h.registryId, h.key, round, requestId, h.did));
    return { query: { q, minLevel: Number(minLevel), limit: Number(limit), queryKey }, epoch: state.epoch.toString(), root: state.root, drandRound: round.toString(), resolver, results };
  }

  /** The node's operator binding (no answers while unbound), then the state for the asked-for epoch. */
  async function ready(epoch: bigint | undefined) {
    const operator = await d.operator();
    if (operator === "unbound") throw refuse(409, "unbound", "This node's signer is not bound to an operator on chain (OperatorStaking.registerSigner): it serves no answers.");
    const state = stateFor(epoch);
    return { state, resolver: { operator, signer: d.signer } };
  }

  return async (req, res) => {
    const u = new URL(req.url ?? "/", "http://node");
    const route = u.pathname === "/v1/resolve" ? resolve : u.pathname === "/v1/search" ? searchRoute : null;
    if (!route) return false;
    try {
      if (req.method !== "GET") throw new Refusal(405, "method_not_allowed", "Use GET.", { allow: "GET" });
      const xff = req.headers["x-forwarded-for"];
      const wait = limited(clientKey(req.socket.remoteAddress, Array.isArray(xff) ? xff.join(",") : xff, trusted));
      if (wait !== null) throw new Refusal(429, "rate_limited", "Too many requests from this client; slow down.", { "retry-after": String(wait) });
      send(res, 200, await route(u));
    } catch (e) {
      if (!(e instanceof Refusal)) {
        d.log.error({ err: e as Error, path: u.pathname }, "resolver request failed");
        d.metrics.refused("internal");
        send(res, 500, { error: "internal", message: "The node could not answer this request." });
        return true;
      }
      if (e.status === 409 || e.status === 429 || e.status === 503) d.metrics.refused(e.code);
      send(res, e.status, { error: e.code, message: e.message }, e.headers);
    }
    return true;
  };
}
