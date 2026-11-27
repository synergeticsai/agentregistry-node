import { randomBytes } from "node:crypto";
import { keccak256, type Hex } from "viem";
import type { SafeFetch } from "@ar/api/safe-fetch";
import { measurementTypedData } from "@ar/verify/measurement";
import type { SyncLeaf } from "@ar/shared";
import type { Logger } from "../log.js";
import type { NodeStore } from "../store.js";
import type { VerifiedState } from "../sync/trees.js";

/**
 * Watcher endpoint probes (P4 Task 16). probeOnce() picks up to PROBES_PER_MIN random ANSWERABLE, LISTED agents of the
 * watcher's verified epoch (a leaf with its verified card and status 1), GETs the first interface of the card
 * (`supportedInterfaces[0].url`) through safeFetch (never a private, loopback or link-local address, https only off the
 * local chain, 5 s, 16 KB; the request is safeFetch's plain GET: no header of ours, nothing that marks it as a probe) and
 * signs what it saw as an EIP-712 Measurement (@ar/verify) with the watcher's SIGNER key, probeId = keccak256(32 random
 * bytes). The signed measurement is stored (store kind "measurement") for the reporter (reporter.ts), which sends it to
 * POST /api/v1/watch/reports in the epoch the probe was made for.
 *
 *   up        any HTTP status below 500 (a 404 is a server that answered);
 *   down      a 5xx, a timeout, an unresolvable host, a connection that failed, too many redirects: httpStatus 0 when no
 *             status came back, latencyMs the time until the answer (or until the failure);
 *   no claim  an endpoint safeFetch refuses (private address, bad URL or scheme or port, a redirect into a private address) and
 *             one whose body is over the cap (safeFetch throws before it tells the status, so it is not known to be below
 *             500 from here: a LIMITATION, such an agent earns no units): nothing is signed. A watcher never signs a claim
 *             about a request it did not make. The attempt IS recorded (store kind "probe_skip", agent and origin) so the
 *             agent and its origin wait out the window like any other: an agent cannot make watchers re-request a URL every round.
 *
 * Rates, all counted from the store (a restart keeps them; the API stores at most 1 200 measurements per node per hour, so
 * the node stays under it): one probe (or attempt) per agent per PROBE_INTERVAL_MS (10 min); one per ORIGIN (scheme, host,
 * port) per PROBE_INTERVAL_MS however many agents point at it, a redirect's final origin included, and never two probes of one
 * origin in one round; at most PROBES_PER_HOUR measurements per rolling hour; at most REQUESTS_PER_RUN requests per round
 * where a probe that was redirected (or failed in a redirect chain) costs 1 + REDIRECT_EXTRA. The agent's own account is not
 * known here: the API refuses a measurement of the watcher's own agents. The request is safeFetch's plain GET: its
 * User-Agent and the watcher's address identify the watcher, an agent can tell (not hidden). latencyMs is the time until the
 * response was read (DNS, redirects and the body of up to 16 KB included), not the time to the first byte.
 */

export const MEASUREMENT_KIND = "measurement";
/** an attempt that made no claim (refused, oversize, could not be signed): it only holds the agent and origin windows */
export const SKIP_KIND = "probe_skip";
export const PROBES_PER_MIN = 30;
export const PROBE_INTERVAL_MS = 10 * 60_000;
/** the node's own bound, below the API's WATCH_ITEMS_STORED_PER_HOUR (1 200) */
export const PROBES_PER_HOUR = 1_000;
export const PROBE_TIMEOUT_MS = 5_000;
export const PROBE_MAX_BYTES = 16 * 1024;
/** the most requests one round makes; a redirect hop counts (safeFetch follows at most 3) */
export const REQUESTS_PER_RUN = 40;
export const REDIRECT_EXTRA = 3;
const CONCURRENCY = 10;
/** random draws per probe wanted (draws repeat; leaves are drawn at random, not listed) */
const DRAWS_PER_PROBE = 10;
const HOUR_MS = 3_600_000;

/** One stored measurement (store kind "measurement", data): the wire form of the signed Measurement. */
export interface StoredMeasurement {
  agentKey: Hex;
  /** the verified epoch the leaf was read from (the report's epoch); decimal string */
  epoch: string;
  /** unix seconds; decimal string */
  observedAt: string;
  up: boolean;
  httpStatus: number;
  latencyMs: number;
  probeId: Hex;
  /** the origin requested and, when a redirect led elsewhere, the origin that answered (node-side only: not reported) */
  origin?: string;
  finalOrigin?: string;
  /** the watcher signer's EIP-712 signature (65 bytes, canonical) */
  sig: Hex;
}

export interface ProbeContext {
  store: NodeStore;
  verified(): Pick<VerifiedState, "epoch" | "leaf"> | null;
  /** @ar/api/safe-fetch (tests: a safeFetch with fixture hooks) */
  fetch: SafeFetch;
  /** http endpoints (local chain only) */
  allowHttp: boolean;
  /** uniform in [0, 1) */
  random: () => number;
  log: Logger;
  /** the watcher's SIGNER account (the key the API binds measurements to), not the challenger */
  account: { address: string; signTypedData(args: ReturnType<typeof measurementTypedData>): Promise<Hex> };
  chainId: number;
  now?: () => number;
  /** tests: a shorter timeout (default PROBE_TIMEOUT_MS) */
  timeoutMs?: number;
}

export interface ProbeRun {
  /** requests made and signed */
  probed: number;
  /** of them: down */
  down: number;
  /** picked, but not probed: safeFetch refused the endpoint or the body was over the cap (nothing signed) */
  unprobeable: number;
}
export type ProbeResult = ProbeRun | { skipped: "not_synced" };

/** the origin (scheme, host, port) of a url; the raw string when it has none (it is then refused anyway) */
const originOf = (u: string): string => {
  try { const o = new URL(u).origin; return o === "null" ? u : o; } catch { return u; }
};

/** safeFetch failures that mean the endpoint did not answer: down. The others (blocked, malformed, too large) make no claim. */
const DOWN_CODES = new Set(["timeout", "dns_failed", "request_failed", "too_many_redirects"]);

interface Target { key: Hex; url: string; origin: string }
type Outcome = { measured: StoredMeasurement; cost: number } | { skipped: true; cost: number };

/** The first interface url of a listed, answerable leaf, or null. */
function endpointOf(leaf: SyncLeaf | null): string | null {
  if (!leaf || leaf.card === null || leaf.status !== 1) return null;
  const ifaces = leaf.card.supportedInterfaces;
  const first = Array.isArray(ifaces) ? (ifaces[0] as { url?: unknown } | undefined) : undefined;
  return typeof first?.url === "string" && first.url !== "" ? first.url : null;
}

/** One round of probes (see the module comment). Never throws for an endpoint's behaviour. */
export async function probeOnce(ctx: ProbeContext): Promise<ProbeResult> {
  const state = ctx.verified();
  if (!state) return { skipped: "not_synced" };
  const run: ProbeRun = { probed: 0, down: 0, unprobeable: 0 };
  const now = ctx.now?.() ?? Date.now();

  // the budgets: this hour's stored measurements, and the agents probed in the last PROBE_INTERVAL_MS
  const lastHour = ctx.store.samples(MEASUREMENT_KIND, { since: new Date(now - HOUR_MS) });
  const budget = Math.min(PROBES_PER_MIN, PROBES_PER_HOUR - lastHour.length);
  if (budget <= 0) return run;
  // the agents and origins attempted in the window (measurements and attempts that made no claim)
  const recent = new Set<string>();
  const recentOrigins = new Set<string>();
  const windowStart = new Date(now - PROBE_INTERVAL_MS);
  for (const s of [...lastHour.filter((m) => m.at > windowStart), ...ctx.store.samples(SKIP_KIND, { since: windowStart }).filter((m) => m.at > windowStart)]) {
    const d = s.data as Partial<StoredMeasurement>;
    if (typeof d.agentKey === "string") recent.add(d.agentKey);
    if (typeof d.origin === "string") recentOrigins.add(d.origin);
    if (typeof d.finalOrigin === "string") recentOrigins.add(d.finalOrigin);
  }

  const n = ctx.store.leafCount();
  const picks = new Map<Hex, Target>();
  for (let i = 0; n > 0 && i < budget * DRAWS_PER_PROBE && picks.size < budget; i++) {
    const row = ctx.store.leafAt(Math.min(n - 1, Math.floor(ctx.random() * n)));
    if (!row || picks.has(row.key) || recent.has(row.key)) continue;
    const url = endpointOf(state.leaf(row.registryId, row.key));
    if (!url) continue;
    const origin = originOf(url);
    if (recentOrigins.has(origin)) continue;
    recentOrigins.add(origin); // one probe per origin per round too
    picks.set(row.key, { key: row.key, url, origin });
  }

  const queue = [...picks.values()];
  let requests = 0;
  const worker = async () => {
    for (let p = queue.shift(); p; p = queue.shift()) {
      if (requests >= REQUESTS_PER_RUN) return;
      requests++;
      const r = await probe(ctx, state.epoch, p);
      requests += r.cost - 1;
      if ("skipped" in r) run.unprobeable++;
      else {
        run.probed++;
        if (!r.measured.up) run.down++;
      }
    }
  };
  await Promise.all(Array.from({ length: Math.min(CONCURRENCY, queue.length) }, worker));
  return run;
}

/** One probe: the request, then the signed measurement stored. */
async function probe(ctx: ProbeContext, epoch: bigint, p: Target): Promise<Outcome> {
  const skip = (cost: number): Outcome => {
    ctx.store.addSample(SKIP_KIND, { agentKey: p.key, origin: p.origin }, new Date(ctx.now?.() ?? Date.now()));
    return { skipped: true, cost };
  };
  const startedAt = ctx.now?.() ?? Date.now();
  const t0 = performance.now();
  let httpStatus = 0;
  let finalOrigin = p.origin;
  let cost = 1;
  try {
    const res = await ctx.fetch(p.url, { allowHttp: ctx.allowHttp, timeoutMs: ctx.timeoutMs ?? PROBE_TIMEOUT_MS, maxBytes: PROBE_MAX_BYTES });
    httpStatus = res.status;
    finalOrigin = originOf(res.url);
    if (finalOrigin !== p.origin) cost += REDIRECT_EXTRA; // a redirect: up to that many more requests
  } catch (e) {
    const code = (e as { code?: unknown })?.code;
    // a redirect chain (also one that ended in a refused hop) may have made REDIRECT_EXTRA more requests
    if (code === "too_many_redirects" || code === "blocked_address" || code === "bad_url" || code === "bad_scheme" || code === "bad_port") cost += REDIRECT_EXTRA;
    if (typeof code !== "string" || !DOWN_CODES.has(code)) {
      ctx.log.debug({ agentKey: p.key, code: typeof code === "string" ? code : "unknown" }, "watcher: endpoint not probed");
      return skip(cost);
    }
  }
  const latencyMs = Math.min(0xffff_ffff, Math.max(0, Math.round(performance.now() - t0)));
  const m = {
    agentKey: p.key, epoch, observedAt: BigInt(Math.floor(startedAt / 1000)), up: httpStatus > 0 && httpStatus < 500, httpStatus: Math.min(0xffff, httpStatus),
    latencyMs, probeId: keccak256(randomBytes(32)),
  };
  let sig: Hex;
  try {
    sig = await ctx.account.signTypedData(measurementTypedData(m, { chainId: ctx.chainId }));
  } catch (e) {
    ctx.log.warn({ err: e as Error }, "watcher: a measurement could not be signed");
    return skip(cost);
  }
  const out: StoredMeasurement = {
    agentKey: m.agentKey, epoch: epoch.toString(), observedAt: m.observedAt.toString(), up: m.up, httpStatus: m.httpStatus, latencyMs, probeId: m.probeId, origin: p.origin, ...(finalOrigin !== p.origin ? { finalOrigin } : {}), sig,
  };
  ctx.store.addSample(MEASUREMENT_KIND, out, new Date(startedAt));
  return { measured: out, cost };
}
