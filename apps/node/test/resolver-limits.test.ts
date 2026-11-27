import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer, type IncomingHttpHeaders } from "node:http";
import type { AddressInfo } from "node:net";
import { setFlagsFromString } from "node:v8";
import { runInNewContext } from "node:vm";
import { getAddress, type Address, type PublicClient } from "viem";
import { loadConfig } from "../src/config.js";
import type { PinnedDeployment } from "../src/deployment.js";
import { NodeMetrics, NodeState } from "../src/main.js";
import { createOperatorLookup } from "../src/operator.js";
import { createAnswerSigner } from "../src/resolver/answer.js";
import { clientKey, parseTrustedProxies } from "../src/resolver/client-ip.js";
import { search, indexOf, buildIndex, termsOf, INDEX_CAPS, type EpochIndex, type IndexedLeaf } from "../src/resolver/search.js";
import { createRateLimiter, createResolverHandler, type ResolverDeps } from "../src/resolver/server.js";
import type { VerifiedState } from "../src/sync/trees.js";

/** an open gate and a journal that accepts everything (the double-sign protection is tested in journal.test.ts) */
const UNPROTECTED = { journal: { record: () => "ok" as const }, gate: { allowed: () => true } };

/**
 * P4 Task 11 fix round 1 (P4-R22): the resolver's limits, without a chain.
 *   I1 the rate limit keys on the client (X-Forwarded-For only behind a configured trusted proxy; IPv6 by /64) and evicts
 *      in O(1);
 *   I2 search needs a real term, keeps only the best `limit` (no full sort) and matches through a prebuilt term index;
 *   I3 an epoch the node does not serve is refused locally: no chain read, no refusal side effects;
 *   m4 the operator lookup fails closed; m6 the guard cache expires and an invalidation seen by a read is final.
 */

const silent = { debug() {}, info() {}, warn() {}, error() {} };
const R = `0x${"ab".repeat(32)}` as const;
const OP = getAddress("0x00000000000000000000000000000000000000a1") as Address;
const SIGNER = "0x00000000000000000000000000000000000000b2" as Address;
const deployment = { chainId: 31337, contracts: { RootAnchor: "0x00000000000000000000000000000000000000c3", FaultVerifier: "0x00000000000000000000000000000000000000d4" } } as unknown as PinnedDeployment;

/** a fake RootAnchor: counts reads; rootAt answers R, isInvalidated answers `inv` */
function fakeChain() {
  const c = { reads: 0, inv: false, fail: false };
  const publicClient = {
    readContract: async (a: { functionName: string }) => {
      c.reads++;
      if (c.fail) throw new Error("rpc down");
      return a.functionName === "rootAt" ? R : c.inv;
    },
  } as unknown as PublicClient;
  return { c, publicClient };
}

function handlerWith(over: Partial<ResolverDeps>) {
  const refused: string[] = [];
  const { publicClient } = fakeChain();
  const deps: ResolverDeps = {
    current: () => null, refusal: () => undefined, operator: async () => OP, signer: SIGNER,
    answers: createAnswerSigner({ publicClient, deployment, account: { signTypedData: async () => "0x" }, ...UNPROTECTED }),
    metrics: { answered() {}, refused: (r) => void refused.push(r) }, log: silent, ...over,
  };
  return { handler: createResolverHandler(deps), refused };
}

async function serve(handler: ReturnType<typeof createResolverHandler>) {
  const server = createServer((req, res) => void (async () => { if (!(await handler(req, res))) { res.writeHead(404); res.end(); } })());
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  return {
    get: async (path: string, headers: IncomingHttpHeaders = {}) => {
      const res = await fetch(`${base}${path}`, { headers: headers as Record<string, string> });
      return { status: res.status, body: (await res.json()) as { error: string; message: string } };
    },
    close: () => new Promise<void>((r) => server.close(() => r())),
  };
}

const RID = `0x${"01".repeat(32)}`;
const resolveQ = (extra: Record<string, string> = {}) => `/v1/resolve?${new URLSearchParams({ registry: R, agent: "did:web:a.example", round: "1", requestId: RID, ...extra })}`;

// ------------------------------------------------------------------------------------------------ I1 rate limit

test("I1: the client key ignores X-Forwarded-For unless the socket peer is a trusted proxy", () => {
  const none = parseTrustedProxies([]);
  assert.equal(clientKey("203.0.113.9", "198.51.100.1", none), "203.0.113.9");
  const trusted = parseTrustedProxies(["10.0.0.0/8", "127.0.0.1", "fd00::/8"]);
  // the rightmost hop that is not a trusted proxy is the client
  assert.equal(clientKey("10.1.2.3", "198.51.100.1, 203.0.113.7", trusted), "203.0.113.7");
  assert.equal(clientKey("10.1.2.3", "198.51.100.1, 203.0.113.7, 10.9.9.9", trusted), "203.0.113.7");
  assert.equal(clientKey("::ffff:127.0.0.1", "203.0.113.8", trusted), "203.0.113.8", "an IPv4-mapped peer is its IPv4 address");
  assert.equal(clientKey("fd00::5", "2001:db8:1:2::77", trusted), "2001:db8:1:2::/64");
  // an untrusted peer's header is the client's own claim: ignored
  assert.equal(clientKey("198.51.100.200", "203.0.113.7", trusted), "198.51.100.200");
  // only trusted hops, or a malformed hop: the last trusted hop is the key (never the client's free text)
  assert.equal(clientKey("10.1.2.3", "10.4.4.4", trusted), "10.4.4.4");
  assert.equal(clientKey("10.1.2.3", "not-an-ip, 10.4.4.4", trusted), "10.4.4.4");
  assert.equal(clientKey("10.1.2.3", undefined, trusted), "10.1.2.3");
  assert.throws(() => parseTrustedProxies(["10.0.0.0/33"]), /TRUSTED_PROXIES/);
  assert.throws(() => parseTrustedProxies(["proxy.example"]), /TRUSTED_PROXIES/);
});

test("I1: IPv6 clients are keyed by their /64", () => {
  const none = parseTrustedProxies([]);
  assert.equal(clientKey("2001:db8:1:2:aaaa::1", undefined, none), clientKey("2001:db8:1:2:bbbb:cccc:dddd:2", undefined, none));
  assert.notEqual(clientKey("2001:db8:1:2::1", undefined, none), clientKey("2001:db8:1:3::1", undefined, none));
  assert.equal(clientKey("::ffff:192.0.2.4", undefined, none), "192.0.2.4");
  assert.equal(clientKey(undefined, undefined, none), "unknown");
});

test("I1: TRUSTED_PROXIES is an explicit setting (default: none)", () => {
  const base = { MODE: "resolver", API_URL: "https://api.example", CHAIN_RPC_URL: "https://rpc.example" };
  assert.deepEqual(loadConfig(base).TRUSTED_PROXIES, []);
  assert.deepEqual(loadConfig({ ...base, TRUSTED_PROXIES: " 10.0.0.0/8, 127.0.0.1 " }).TRUSTED_PROXIES, ["10.0.0.0/8", "127.0.0.1"]);
  assert.throws(() => loadConfig({ ...base, TRUSTED_PROXIES: "10.0.0.0/8, nope" }), /TRUSTED_PROXIES/);
});

test("I1: behind a trusted proxy each forwarded client has its own budget; without one the header is ignored", async () => {
  const proxied = handlerWith({ rateLimitPerMin: 2, trustedProxies: ["127.0.0.1", "::1"] });
  const s = await serve(proxied.handler);
  try {
    const as = (ip: string) => s.get(resolveQ(), { "x-forwarded-for": ip });
    assert.deepEqual([(await as("198.51.100.1")).status, (await as("198.51.100.1")).status, (await as("198.51.100.1")).status], [409, 409, 429]);
    assert.equal((await as("198.51.100.2")).status, 409, "another client behind the proxy is not limited by the first");
  } finally {
    await s.close();
  }
  const direct = handlerWith({ rateLimitPerMin: 2 });
  const d = await serve(direct.handler);
  try {
    const codes = [];
    for (const ip of ["198.51.100.1", "198.51.100.2", "198.51.100.3"]) codes.push((await d.get(resolveQ(), { "x-forwarded-for": ip })).status);
    assert.deepEqual(codes, [409, 409, 429], "a client cannot pick its own bucket");
  } finally {
    await d.close();
  }
});

test("I1: the limiter evicts in O(1): oldest window first, no sweep of the table", () => {
  let t = 0;
  const small = createRateLimiter({ perMin: 1, now: () => t, maxTracked: 3 });
  for (const k of ["a", "b", "c"]) assert.equal(small(k), null);
  assert.notEqual(small("a"), null, "a is limited");
  assert.equal(small("d"), null); // the table is full: the oldest window (a) goes
  assert.equal(small("a"), null, "a's window was evicted, so it starts again");
  t = 61_000;
  assert.equal(small("b"), null, "an expired window starts again");

  // 100k live windows, then 100k new addresses: a sweep per new address would be 10^10 steps
  let now = 1_000;
  const big = createRateLimiter({ perMin: 600, now: () => now });
  for (let i = 0; i < 100_000; i++) big(`k${i}`);
  const t0 = performance.now();
  for (let i = 0; i < 100_000; i++) big(`n${i}`);
  const ms = performance.now() - t0;
  assert.ok(ms < 3_000, `100k new addresses at capacity took ${ms.toFixed(0)} ms`);
  now += 61_000;
  assert.equal(big("k1"), null);
});

// ------------------------------------------------------------------------------------------------ I2 search

const WORDS = ["weather", "oracle", "translation", "desk", "invoice", "parser", "legal", "review", "travel", "planner", "code", "audit", "music", "tutor", "health", "triage", "market", "data", "image", "caption"];

/** a synthetic epoch: `n` listed, answerable leaves (one registry) with pseudo-random names and descriptions */
function syntheticState(n: number, opaqueEvery = 0): VerifiedState {
  const reg = `0x${"11".repeat(32)}`;
  let seed = 7;
  const rnd = () => (seed = (seed * 1_103_515_245 + 12_345) % 2_147_483_648) / 2_147_483_648;
  const pick = () => WORDS[Math.floor(rnd() * WORDS.length)]!;
  const leaves = new Map<string, unknown>();
  for (let i = 0; i < n; i++) {
    const key = `0x${i.toString(16).padStart(64, "0")}`;
    const opaque = opaqueEvery > 0 && i % opaqueEvery === 0;
    leaves.set(key, {
      id: `00000000-0000-4000-8000-${i.toString(16).padStart(12, "0")}`, agentId: `did:web:a${i}.example`, status: 1, tier: i % 4,
      kyaCredHash: R, updatedEpoch: "1",
      card: opaque ? null : { name: `${pick()} ${pick()} ${i}`, description: `${pick()}-${pick()} ${pick()}bot x${i % 97}`, skills: [{ name: pick() }] },
    });
  }
  return {
    registries: [reg],
    branch: () => ({ entries: () => [...leaves.keys()].map((k) => [k, R]) }),
    leaf: (_r: string, k: string) => leaves.get(k) ?? null,
  } as unknown as VerifiedState;
}

/** the previous implementation: score every leaf by substring, sort them all (the reference ranking) */
function reference(state: VerifiedState, q: string, minLevel: number, limit: number) {
  const terms = termsOf(q);
  const all: { did: string; tier: number; reg: string; key: string; score: number }[] = [];
  for (const [key] of state.branch(state.registries[0]!).entries()) {
    const l = state.leaf(state.registries[0]!, key)!;
    if (l.card === null || l.tier! < minLevel) continue;
    const card = l.card as { name: string; description: string; skills: { name: string }[] };
    const hay = `${card.name} ${card.description} ${card.skills.map((s) => s.name).join(" ")}`.toLowerCase().slice(0, 2_048);
    const score = terms.filter((t) => hay.includes(t)).length;
    if (score > 0) all.push({ did: l.agentId!, tier: l.tier!, reg: state.registries[0]!, key, score });
  }
  all.sort((x, y) => y.score - x.score || y.tier - x.tier || (x.reg < y.reg ? -1 : x.reg > y.reg ? 1 : x.key < y.key ? -1 : x.key > y.key ? 1 : 0));
  return all.slice(0, limit).map((x) => x.did);
}

const QUERIES: [string, number, number][] = [
  ["weather oracle", 0, 20], ["eath", 0, 10], ["bot", 2, 20], ["translation desk legal", 1, 5], ["weather weather music", 0, 20],
  ["x13", 0, 20], ["planner-travel", 3, 1], ["nothingmatches", 0, 20], ["code", 0, 20],
];

test("I2: search on a large epoch ranks exactly as before, without sorting the matches", async () => {
  const state = syntheticState(60_000, 50);
  const index = await indexOf(state);
  assert.equal(await indexOf(state), index, "built once per epoch");
  const realSort = Array.prototype.sort;
  let bigSorts = 0;
  Array.prototype.sort = function (this: unknown[], ...a: [((x: unknown, y: unknown) => number)?]) {
    if (this.length > 20) bigSorts++;
    return realSort.apply(this, a) as never;
  };
  let got: string[][];
  try {
    got = QUERIES.map(([q, min, limit]) => search(index, q, min, limit).map((l: IndexedLeaf) => l.did!));
  } finally {
    Array.prototype.sort = realSort;
  }
  assert.equal(bigSorts, 0, "no sort of the matching leaves");
  QUERIES.forEach(([q, min, limit], i) => assert.deepEqual(got[i], reference(state, q, min, limit), `q=${q} minLevel=${min} limit=${limit}`));
  assert.ok(got[0]!.length === 20 && got[7]!.length === 0);
});

test("I2: leaves past the index caps are still found (matched by scanning their text)", async () => {
  const state = syntheticState(3_000);
  const capped: EpochIndex = await buildIndex(state, { ...INDEX_CAPS, tokens: 40, postings: 2_000 });
  assert.ok(capped.overflow.length > 0, "the caps were hit");
  for (const [q, min, limit] of QUERIES) assert.deepEqual(search(capped, q, min, limit).map((l) => l.did), reference(state, q, min, limit), `q=${q}`);
});

/** an epoch of `cards` (in key order), one registry, every leaf listed and answerable */
function stateOf(cards: { name: string; description: string; skills: { name: string }[] }[]): VerifiedState {
  const reg = `0x${"22".repeat(32)}`;
  const leaves = new Map<string, unknown>();
  cards.forEach((card, i) => {
    leaves.set(`0x${i.toString(16).padStart(64, "0")}`, {
      id: `00000000-0000-4000-8000-${i.toString(16).padStart(12, "0")}`, agentId: `did:web:c${i}.example`, status: 1, tier: 1,
      kyaCredHash: R, updatedEpoch: "1", card,
    });
  });
  return {
    registries: [reg],
    branch: () => ({ entries: () => [...leaves.keys()].map((k) => [k, R]) }),
    leaf: (_r: string, k: string) => leaves.get(k) ?? null,
  } as unknown as VerifiedState;
}

/** `n` distinct 4-character [a-z0-9] tokens, never repeated across calls (base 36 from 36^3 up) */
let junkNext = 36 ** 3;
const junkTokens = (n: number) => Array.from({ length: n }, () => (junkNext++).toString(36));

test("R2-I1: oversized cards ahead in key order go to overflow alone; an honest leaf after them stays indexed", async () => {
  // ~3k cards of 409 distinct 4-character tokens each (≈ 2 KB): 1.2M tokens, past the old first-come 1M-token cap
  type Card = { name: string; description: string; skills: { name: string }[] };
  const cards: Card[] = Array.from({ length: 3_000 }, () => ({ name: "junk", description: junkTokens(409).join(" "), skills: [] }));
  // then small cards that top up whatever room a global first-come cap had left (≤ 409 tokens) so it is exactly full
  for (let k = 0; k < 100; k++) cards.push({ name: "junk", description: junkTokens(10).join(" "), skills: [] });
  cards.push({ name: "honest weather oracle", description: "forecasts for sailors", skills: [{ name: "tides" }] });
  const state = stateOf(cards);
  const index = await buildIndex(state);
  const honest = index.searchable.length - 1;
  assert.equal(index.searchable[honest]!.did, "did:web:c3100.example");
  assert.ok(!index.overflow.some((o) => o.i === honest), "the honest leaf is in the token index, not the overflow scan");
  assert.ok(index.postings.get("weather")?.includes(honest), "found through postings");
  assert.equal(index.overflow.length, 3_000, "overflow holds only the oversized cards");
  assert.ok(index.postings.size <= 1_100, `the oversized cards put no tokens in the index (${index.postings.size})`);
  assert.deepEqual(search(index, "weather oracle", 0, 20).map((l) => l.did), ["did:web:c3100.example"]);
  assert.deepEqual(search(index, "tides", 0, 20).map((l) => l.did), ["did:web:c3100.example"]);
  // an oversized card is still found (by scanning its text)
  const probe = cards[0]!.description.slice(0, 4);
  assert.deepEqual(search(index, probe, 0, 20).map((l) => l.did), ["did:web:c0.example"]);
});

test("R2-I1: the per-leaf budget is the leaf's own size, not what came before it", async () => {
  const at = junkTokens(128).join(" "); // 128 distinct tokens, cost 128 + 2*128 = 384: within budget
  const over = junkTokens(129).join(" "); // 129 distinct tokens: over budget
  const index = await buildIndex(stateOf([
    { name: "", description: over, skills: [] },
    { name: "", description: at, skills: [] },
  ]));
  assert.deepEqual(index.overflow.map((o) => o.i), [0]);
  assert.equal(index.postings.size, 128);
});

/** a full GC (exposed through V8 for this measurement only) */
const fullGc = (() => {
  setFlagsFromString("--expose-gc");
  return runInNewContext("gc") as () => void;
})();

test("R3-I1: the default index caps are fixed memory bounds, not proportional to the leaf limit", () => {
  assert.ok(INDEX_CAPS.tokens <= 4_000_000, `tokens cap ${INDEX_CAPS.tokens}`);
  assert.ok(INDEX_CAPS.postings <= 40_000_000, `postings cap ${INDEX_CAPS.postings}`);
  assert.ok(INDEX_CAPS.leafTokens <= INDEX_CAPS.tokens && INDEX_CAPS.leafCost <= INDEX_CAPS.postings);
});

test("R3-I1: 60k within-budget junk cards stay under the index bound; honest leaves with common tokens stay indexed", async () => {
  type Card = { name: string; description: string; skills: { name: string }[] };
  // 120 distinct 8-character tokens unique to the card: cost 120 + 6*120 = 840, within the leaf budget
  let next = 36 ** 7;
  const junk = (n: number): Card => ({ name: "", description: Array.from({ length: n }, () => (next++).toString(36)).join(" "), skills: [] });
  const honest = (i: number): Card => ({ name: `weather oracle ${["north", "south", "east", "west"][i % 4]}`, description: "forecasts for sailors", skills: [{ name: "tides" }] });
  const cards: Card[] = [];
  for (let i = 0; i < 20; i++) cards.push(honest(i)); // the common vocabulary, indexed before the budget is spent
  for (let i = 0; i < 60_000; i++) cards.push(junk(120));
  for (let i = 0; i < 200; i++) cards.push(junk(1)); // tops up whatever token room the big cards left: the budget is spent
  cards.push(honest(1)); // only known tokens: indexed whatever came before
  cards.push({ name: "weather zephyrine", description: "", skills: [] }); // a token new after the budget: scanned, still found
  const caps = { ...INDEX_CAPS, tokens: 50_000, postings: 600_000 };
  const state = stateOf(cards);
  fullGc();
  const heap0 = process.memoryUsage().heapUsed;
  const index = await buildIndex(state, caps);
  fullGc();
  const grew = process.memoryUsage().heapUsed - heap0;

  // the size bound: distinct tokens and entries never pass the caps, and `entries` is the real count
  let real = 0;
  for (const p of index.postings.values()) real += p.length;
  for (const g of index.grams.values()) real += g.length;
  assert.equal(index.entries, real, "entries counts every token → leaf and trigram → token entry");
  assert.ok(index.postings.size <= caps.tokens, `tokens ${index.postings.size}`);
  assert.ok(index.entries <= caps.postings, `entries ${index.entries}`);
  // the heap bound: the token index is at most ~caps; the overflow keeps a ≤ 2 KB text per scanned leaf (the cards themselves
  // are held by the epoch already). 60k such cards under the r2 caps grew the heap by ~2 GB.
  const overflowText = index.overflow.reduce((n, o) => n + o.hay.length, 0);
  assert.ok(grew < overflowText + 64 * 2 ** 20, `heap grew ${(grew / 2 ** 20).toFixed(0)} MB (overflow text ${(overflowText / 2 ** 20).toFixed(0)} MB)`);

  const last = index.searchable.length - 1;
  const commonLeaf = last - 1;
  assert.ok(!index.overflow.some((o) => o.i === commonLeaf), "a leaf of known tokens is in the token index");
  assert.ok(index.postings.get("weather")?.includes(commonLeaf), "found through postings");
  assert.ok(index.overflow.some((o) => o.i === last), "a leaf needing a new token after the budget is scanned");
  assert.ok(index.overflow.length > 50_000, `the junk past the budget is scanned (${index.overflow.length})`);
  assert.deepEqual(search(index, "zephyrine", 0, 20).map((l) => l.did), [`did:web:c${cards.length - 1}.example`]);
  assert.equal(search(index, "south weather", 0, 20)[0]!.did, "did:web:c1.example");
  assert.ok(search(index, "tides", 0, 50).some((l) => l.did === `did:web:c${cards.length - 2}.example`));
});

test("R3-I1: /metrics reports the search index size and its overflow", () => {
  const m = new NodeMetrics();
  const st = new NodeState();
  for (const name of ["ar_search_index_tokens", "ar_search_index_entries", "ar_search_overflow_leaves"]) {
    assert.match(m.render(st), new RegExp(`^# TYPE ${name} gauge$`, "m"), name);
    assert.match(m.render(st), new RegExp(`^${name} NaN$`, "m"), `${name} before the first index`);
  }
  m.searchIndex({ tokens: 12, entries: 345, overflow: 6 });
  const text = m.render(st);
  assert.match(text, /^ar_search_index_tokens 12$/m);
  assert.match(text, /^ar_search_index_entries 345$/m);
  assert.match(text, /^ar_search_overflow_leaves 6$/m);
});

test("I2: a search without a real term is 400, before anything is read", async () => {
  const state = { epoch: 1n, root: R } as unknown as VerifiedState;
  const { handler } = handlerWith({ current: () => state });
  const s = await serve(handler);
  try {
    for (const q of ["", "  ", "the and agents", "ab cd", "--"]) {
      const r = await s.get(`/v1/search?${new URLSearchParams({ q, round: "1", requestId: RID })}`);
      assert.equal(r.status, 400, `q=${JSON.stringify(q)}`);
      assert.equal(r.body.error, "invalid_query");
    }
  } finally {
    await s.close();
  }
});

// ------------------------------------------------------------------------------------------------ I3 epochs

test("I3: an epoch the node does not serve is refused locally: no chain read, no refusal recorded", async () => {
  const { c, publicClient } = fakeChain();
  const invalidations: bigint[] = [];
  const answers = createAnswerSigner({ publicClient, deployment, account: { signTypedData: async () => "0x" }, ...UNPROTECTED, onInvalidated: (e) => void invalidations.push(e) });
  let current: VerifiedState | null = { epoch: 100n, root: R } as unknown as VerifiedState;
  const refusals = new Map([["7", { reason: "root_mismatch" }], ["150", { reason: "invalidated" }]]);
  const { handler, refused } = handlerWith({ current: () => current, refusal: (e) => refusals.get(e.toString()), answers });
  const s = await serve(handler);
  try {
    const codes = new Map<string, number>();
    const ask = async (e: bigint) => {
      const r = await s.get(resolveQ({ epoch: String(e) }));
      assert.equal(r.status, 409, `epoch ${e}`);
      codes.set(r.body.error, (codes.get(r.body.error) ?? 0) + 1);
      return r.body.error;
    };
    for (let e = 1n; e <= 40n; e++) await ask(e); // older: 39 refused as older, 7 refused by the sync
    for (let e = 101n; e <= 140n; e++) assert.equal(await ask(e), "not_synced");
    assert.equal(await ask(150n), "epoch_refused", "a newer epoch the sync refused");
    assert.equal(await ask(7n), "epoch_refused");
    const search = await s.get(`/v1/search?${new URLSearchParams({ q: "weather", epoch: "3", round: "1", requestId: RID })}`);
    assert.equal(search.body.error, "epoch_refused");
    current = null; // nothing served (dropped): any asked epoch is not_synced, unless the sync refused it
    assert.equal(await ask(99n), "not_synced");
    assert.equal(await ask(150n), "epoch_refused");
    assert.equal(c.reads, 0, "no RootAnchor read for an epoch that is not served");
    assert.deepEqual(invalidations, [], "and nothing is marked or dropped");
    assert.ok(refused.every((r) => r === "epoch_refused" || r === "not_synced"));
  } finally {
    await s.close();
  }
});

// ------------------------------------------------------------------------------------------------ m6 guard cache

test("m6: the guard cache expires after cacheMs; an invalidation seen by a read is final and reported once", async () => {
  const { c, publicClient } = fakeChain();
  let now = 1_000_000;
  const seen: bigint[] = [];
  const answers = createAnswerSigner({ publicClient, deployment, account: { signTypedData: async () => "0x" }, ...UNPROTECTED, cacheMs: 1_000, now: () => now, onInvalidated: (e) => void seen.push(e) });
  const state = { epoch: 5n, root: R } as unknown as VerifiedState;
  assert.equal(await answers.checkEpoch(state), null);
  assert.equal(c.reads, 2);
  now += 999;
  assert.equal(await answers.checkEpoch(state), null);
  assert.equal(c.reads, 2, "cached within cacheMs");
  c.inv = true; // governance invalidates the epoch
  now += 1;
  assert.equal(await answers.checkEpoch(state), "invalidated", "the cache expired: the next read sees it");
  assert.equal(c.reads, 4);
  await new Promise((r) => setImmediate(r));
  assert.deepEqual(seen, [5n]);
  c.inv = false; // whatever a later read says, the invalidation stands
  now += 5_000;
  assert.equal(await answers.checkEpoch(state), "invalidated");
  await new Promise((r) => setImmediate(r));
  assert.deepEqual(seen, [5n], "reported once");
  // a failed read is not cached and never passes
  c.fail = true;
  now += 5_000;
  await assert.rejects(answers.checkEpoch({ epoch: 6n, root: R } as unknown as VerifiedState), /rpc down/);
  c.fail = false;
  assert.equal(await answers.checkEpoch({ epoch: 6n, root: R } as unknown as VerifiedState), null);
});

// ------------------------------------------------------------------------------------------------ m4 operator

test("m4: the operator lookup fails closed: an RPC error is unbound, not the last binding", async () => {
  let now = 0;
  let answer: string | Error = OP;
  const ok: boolean[] = [];
  const operator = createOperatorLookup({
    read: async () => { if (answer instanceof Error) throw answer; return answer; }, cacheMs: 5_000, now: () => now, onChainOk: (v) => void ok.push(v),
  });
  assert.equal(await operator(), OP);
  answer = new Error("rpc down");
  now += 1_000;
  assert.equal(await operator(), OP, "a fresh cached binding is used");
  now += 5_000;
  assert.equal(await operator(), "unbound", "the cache expired and the read failed");
  answer = `0x${"0".repeat(40)}`;
  assert.equal(await operator(), "unbound", "a failure is not cached: the next request reads again");
  answer = OP.toLowerCase();
  now += 5_000;
  assert.equal(await operator(), OP, "bound again once the chain says so");
  assert.deepEqual(ok, [true, false, true, true]);
});
