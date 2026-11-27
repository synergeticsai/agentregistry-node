import type { IncomingMessage, ServerResponse } from "node:http";
import type { Hex } from "@ar/merkle";
import { resolveQueryKey } from "@ar/verify/selection";
import type { Logger } from "../log.js";
import { OpaqueLeafError, type VerifiedState } from "../sync/trees.js";
import { proofVerifies, type AnswerSigner } from "./answer.js";
import { clientKey, parseTrustedProxies } from "./client-ip.js";
import { indexOf, search, termsOf } from "./search.js";
import { MAX_SEARCH_LIMIT, RATE_LIMIT_PER_MIN, createRateLimiter } from "./server.js";

/**
 * The node's public proof lookup (MVP A4): GET /v1/lookup, served from the node's verified anchored tree. Unlike the signed
 * /v1/resolve it needs no round, no request id and no operator binding: a joined node of the open testnet has no stake, so
 * it cannot sign answers, but every result carries the Merkle proof of its leaf, and a caller checks that proof against
 * RootAnchor.rootAt(epoch) on chain itself (@ar/verify verifyAgentResult with { trustLevel, card, proof }): the node is
 * not trusted for anything.
 *
 *   GET /v1/lookup?registry=<bytes32>&agent=<DID>      one agent of a registry
 *   GET /v1/lookup?id=<uuid>                           one agent by the hub's agent id
 *   GET /v1/lookup?q=&minLevel=&limit<=20              search (name, description, skills)
 *
 * 200 { status, epoch, root, anchor, results, absence?, message? }
 *   status "ok"            results: [{ agent: { id, did, registryId }, trustLevel, card, cardSignatureValid, kya, proof }]
 *   status "not_anchored"  the agent is not in the latest anchored epoch (the hub anchors new agents on its anchor interval
 *                          and the node mirrors the next epoch within a minute of it): results [], `absence` the
 *                          non-inclusion proof (registry + DID form), and a message. Ask the hub for the live record.
 *   status "unverifiable"  the leaf is in the tree but this node holds no verified card for it
 * 503 { status: "not_synced" }    the node holds no verified epoch yet
 * 503 { status: "proof_invalid" }  the node's own proof did not verify against the epoch root (answer.ts proofVerifies, signing guard 4): nothing is served, logged
 * 409 { status: "epoch_refused" } the epoch is not (or no longer) answerable: unanchored, invalidated, or its root is not the chain's
 * 400 invalid_query, 405, 429 rate_limited. Read-only, public, CORS open.
 */

export interface LookupHandlerDeps {
  current(): VerifiedState | null;
  answers: Pick<AnswerSigner, "checkEpoch">;
  log: Logger;
  rateLimitPerMin?: number;
  trustedProxies?: readonly string[];
  now?: () => number;
}

const HEX32 = /^0x[0-9a-fA-F]{64}$/;
const UUID = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;
const MAX_AGENT_ID = 2_048;
const MAX_QUERY = 256;
const NOT_ANCHORED_MESSAGE = "This agent is not in the latest anchored epoch yet. New agents are anchored on the hub's anchor interval; this node answers only from the anchored tree. Ask the hub for the live record.";

class Bad extends Error {
  constructor(readonly status: number, readonly code: string, message: string, readonly headers: Record<string, string> = {}, readonly extra: Record<string, unknown> = {}) {
    super(message);
  }
}
const invalid = (m: string) => new Bad(400, "invalid_query", m);

function send(res: ServerResponse, status: number, body: unknown, headers: Record<string, string> = {}) {
  const text = JSON.stringify(body);
  res.writeHead(status, { "content-type": "application/json", "cache-control": "no-store", "content-length": Buffer.byteLength(text), "x-content-type-options": "nosniff", "access-control-allow-origin": "*", ...headers });
  res.end(text);
}

function param(u: URL, name: string): string | undefined {
  const all = u.searchParams.getAll(name);
  if (all.length > 1) throw invalid(`${name} is given more than once`);
  return all[0];
}

export function createLookupHandler(d: LookupHandlerDeps): (req: IncomingMessage, res: ServerResponse) => Promise<boolean> {
  const limited = createRateLimiter({ perMin: d.rateLimitPerMin ?? RATE_LIMIT_PER_MIN, ...(d.now ? { now: d.now } : {}) });
  const trusted = parseTrustedProxies(d.trustedProxies ?? []);

  /** the guard answer signing runs (answer.ts proofVerifies): a proof that does not verify against the epoch's root is never served */
  function badProof(state: VerifiedState, registryId: Hex, key: Hex, cause?: unknown): Bad {
    d.log.error({ epoch: state.epoch.toString(), registryId, key, ...(cause ? { err: cause as Error } : {}) }, "lookup: this node's own proof does not verify against the epoch root; not served");
    return new Bad(503, "proof_invalid", "This node could not produce a verifying proof for this request. Try again shortly, or ask the hub.", {}, { status: "proof_invalid" });
  }
  function checkProof(state: VerifiedState, proof: Parameters<typeof proofVerifies>[0], registryId: Hex, key: Hex): void {
    if (!proofVerifies(proof, { epoch: state.epoch, root: state.root.toLowerCase() as Hex, registryId, key })) throw badProof(state, registryId, key);
  }

  function resultOf(state: VerifiedState, registryId: Hex, key: Hex, did: string | null) {
    const leaf = state.leaf(registryId, key);
    if (!leaf) return null;
    let proof;
    try {
      proof = state.prove(registryId, key);
    } catch (e) {
      if (e instanceof OpaqueLeafError) return "opaque" as const;
      throw badProof(state, registryId, key, e);
    }
    checkProof(state, proof, registryId, key);
    if (leaf.card === null) return "opaque" as const;
    return { agent: { id: leaf.id, did: leaf.agentId ?? did, registryId }, trustLevel: leaf.tier ?? 0, card: leaf.card, cardSignatureValid: true, kya: leaf.kya, proof };
  }

  async function route(u: URL) {
    const registry = param(u, "registry");
    const agent = param(u, "agent");
    const id = param(u, "id");
    const q = param(u, "q");
    const forms = [registry !== undefined || agent !== undefined, id !== undefined, q !== undefined].filter(Boolean).length;
    if (forms !== 1) throw invalid("give exactly one of: registry and agent, id, or q");
    // validate before touching any state, so a bad request never depends on the sync
    let target: { registryId: Hex; key: Hex; did: string } | null = null;
    let searchArgs: { q: string; minLevel: number; limit: number } | null = null;
    if (id !== undefined) {
      if (!UUID.test(id)) throw invalid("id must be a uuid");
    } else if (q !== undefined) {
      if (q.length > MAX_QUERY) throw invalid(`q must be at most ${MAX_QUERY} characters`);
      if (termsOf(q).length === 0) throw invalid("q needs at least one search term: a word of 3 or more letters or digits that is not a stop word");
      const minLevel = param(u, "minLevel") ?? "0";
      const limit = param(u, "limit") ?? "10";
      if (!/^[0-4]$/.test(minLevel)) throw invalid("minLevel must be 0 to 4");
      if (!/^[1-9][0-9]?$/.test(limit) || Number(limit) > MAX_SEARCH_LIMIT) throw invalid(`limit must be 1..${MAX_SEARCH_LIMIT}`);
      searchArgs = { q, minLevel: Number(minLevel), limit: Number(limit) };
    } else {
      if (registry === undefined || !HEX32.test(registry)) throw invalid("registry must be 32-byte hex (0x + 64 hex digits)");
      if (agent === undefined || agent === "" || agent.length > MAX_AGENT_ID) throw invalid(`agent must be a DID of at most ${MAX_AGENT_ID} characters`);
      const registryId = registry.toLowerCase() as Hex;
      try {
        target = { registryId, key: resolveQueryKey(registryId, agent), did: agent };
      } catch {
        throw invalid("agent is not a well-formed string");
      }
    }

    const state = d.current();
    if (!state) throw new Bad(503, "not_synced", "This node has not mirrored an anchored epoch from the hub yet. Try again shortly, or ask the hub.", {}, { status: "not_synced" });
    const refused = await d.answers.checkEpoch(state);
    if (refused) throw new Bad(409, "epoch_refused", `This node's epoch is not answerable (${refused}).`, {}, { status: "epoch_refused" });
    const head = { epoch: state.epoch.toString(), root: state.root, anchor: state.anchor };

    if (searchArgs) {
      const hits = search(await indexOf(state), searchArgs.q, searchArgs.minLevel, searchArgs.limit);
      const results = hits.flatMap((h) => {
        const r = resultOf(state, h.registryId, h.key, h.did);
        return r && r !== "opaque" ? [r] : [];
      });
      return { status: "ok", ...head, results };
    }
    if (id !== undefined) {
      const hit = (await indexOf(state)).byId.get(id.toLowerCase());
      if (!hit) return { status: "not_anchored", ...head, results: [], message: NOT_ANCHORED_MESSAGE };
      target = { registryId: hit.registryId, key: hit.key, did: hit.did ?? "" };
    }
    const r = resultOf(state, target!.registryId, target!.key, target!.did || null);
    if (r === null) {
      // not in the epoch: a non-inclusion proof, checked against the same root (the caller verifies it)
      let absence;
      try {
        absence = state.prove(target!.registryId, target!.key);
      } catch (e) {
        throw badProof(state, target!.registryId, target!.key, e);
      }
      checkProof(state, absence, target!.registryId, target!.key);
      return { status: "not_anchored", ...head, results: [], absence, message: NOT_ANCHORED_MESSAGE };
    }
    if (r === "opaque") return { status: "unverifiable", ...head, results: [], message: "The leaf is in the anchored tree but this node holds no verified card for it." };
    return { status: "ok", ...head, results: [r] };
  }

  return async (req, res) => {
    const u = new URL(req.url ?? "/", "http://node");
    if (u.pathname !== "/v1/lookup") return false;
    try {
      if (req.method === "OPTIONS") {
        res.writeHead(204, { "access-control-allow-origin": "*", "access-control-allow-methods": "GET", "access-control-max-age": "600" });
        res.end();
        return true;
      }
      if (req.method !== "GET") throw new Bad(405, "method_not_allowed", "Use GET.", { allow: "GET" });
      const xff = req.headers["x-forwarded-for"];
      const wait = limited(clientKey(req.socket.remoteAddress, Array.isArray(xff) ? xff.join(",") : xff, trusted));
      if (wait !== null) throw new Bad(429, "rate_limited", "Too many requests from this client; slow down.", { "retry-after": String(wait) });
      send(res, 200, await route(u));
    } catch (e) {
      if (e instanceof Bad) send(res, e.status, { error: e.code, message: e.message, ...e.extra }, e.headers);
      else {
        d.log.error({ err: e as Error, path: u.pathname }, "lookup request failed");
        send(res, 500, { error: "internal", message: "The node could not answer this request." });
      }
    }
    return true;
  };
}
