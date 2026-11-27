import { after, test } from "node:test";
import assert from "node:assert/strict";
import { createPublicKey, generateKeyPairSync } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { PublicClient } from "viem";
import { EXT, cardHash, signCard, type AgentCard } from "@ar/card";
import { SparseMerkleTree, ZERO, agentKey, agentValueHash, branchValueHash, type Hex } from "@ar/merkle";
import type { SyncLeaf } from "@ar/shared";
import { ApiError } from "../src/api-client.js";
import type { PinnedDeployment } from "../src/deployment.js";
import { openStore, type NodeStore } from "../src/store.js";
import { createSyncContext, syncOnce, type SyncContext } from "../src/sync/sync.js";

/**
 * P4 Task 10 fix round 1 (P4-R21): what an untrusted API (or a flaky RPC) can make the node spend before an epoch is
 * refused. A fake chain (counted reads) and a fake API: no local chain needed.
 *  - I1: junk signatures (signatures are outside cardHash) must not turn into unbounded keyAt reads;
 *  - I2: leaf intake is bounded by RootAnchor.anchorAt(epoch).leafCount, and the built trees must hold exactly that many;
 *  - M3: a key the chain answers that cannot be imported is "no key" (a clean refusal), never a thrown run;
 *  - M8: one "invalid params" answer to the finalized tag does not downgrade the node for good.
 */

const REG = `0x${"1a".repeat(32)}` as Hex;
const signer = generateKeyPairSync("ed25519");
const RAW = `0x${createPublicKey(signer.privateKey).export({ format: "der", type: "spki" }).subarray(-32).toString("hex")}` as Hex;
const KID = `${REG}#1`;
const EPOCH = 7n;

const dirs: string[] = [];
const stores: NodeStore[] = [];
after(() => {
  for (const s of stores) { try { s.close(); } catch { /* closed */ } }
  for (const d of dirs) rmSync(d, { recursive: true, force: true });
});
const store = () => { const d = mkdtempSync(join(tmpdir(), "ar-node-bounds-")); dirs.push(d); const s = openStore(d); stores.push(s); return s; };
const silent = { debug() {}, info() {}, warn() {}, error() {} };
const logged: string[] = [];
const log = { ...silent, warn: (o: object, m: string) => void logged.push(`warn ${m} ${JSON.stringify(o, (_k, v) => (typeof v === "bigint" ? v.toString() : v))}`), error: (o: object, m: string) => void logged.push(`error ${m} ${JSON.stringify(o, (_k, v) => (typeof v === "bigint" ? v.toString() : v))}`) };

const card = (did: string): AgentCard => ({
  name: "Agent", description: "d", supportedInterfaces: [{ url: "https://example.org/a2a", protocolBinding: "JSONRPC", protocolVersion: "1.0" }], version: "1",
  capabilities: { extensions: [{ uri: EXT.identity, params: { did, registry: REG } }] }, defaultInputModes: ["text/plain"], defaultOutputModes: ["text/plain"], skills: [],
} as unknown as AgentCard);
const junkSig = (version: number) => ({ protected: Buffer.from(JSON.stringify({ alg: "EdDSA", kid: `${REG}#${version}` })).toString("base64url"), signature: Buffer.alloc(64, version % 256).toString("base64url") });

/** an honest leaf of REG (card signed with keyAt(REG, 1)), plus junk signatures with kids REG#v for each v in `junk` */
async function leafOf(did: string, junk: number[] = []): Promise<SyncLeaf> {
  const signed = await signCard(card(did), { privateKey: signer.privateKey, kid: KID });
  const withJunk = { ...signed, signatures: [...signed.signatures!, ...junk.map(junkSig)] };
  const hash = cardHash(withJunk); // signatures are not hashed
  return {
    registryId: REG, key: agentKey(REG, did), valueHash: agentValueHash({ cardHash: hash, tier: 1, status: 1, kyaCredHash: ZERO, updatedEpoch: 1n }),
    agentId: did, id: null, card: withJunk as unknown as Record<string, unknown>, cardHash: hash, tier: 1, status: 1, kyaCredHash: ZERO, updatedEpoch: "1", kya: null,
  };
}
const opaque = (i: number): SyncLeaf => ({
  registryId: REG, key: `0x${i.toString(16).padStart(64, "0")}` as Hex, valueHash: `0x${(i + 1).toString(16).padStart(64, "0")}` as Hex,
  agentId: null, id: null, card: null, cardHash: null, tier: null, status: null, kyaCredHash: null, updatedEpoch: null, kya: null,
});

/** the epoch the leaves make (REG only) */
function epochOf(leaves: SyncLeaf[], epoch = EPOCH) {
  const branch = new SparseMerkleTree();
  for (const l of leaves) branch.set(l.key as Hex, l.valueHash as Hex);
  const rootTree = new SparseMerkleTree();
  rootTree.set(REG, branchValueHash(branch.root, BigInt(branch.size), epoch));
  return { root: rootTree.root, branchRoot: branch.root, size: branch.size };
}

interface FakeChain {
  calls: string[];
  anchors: Map<bigint, { root: Hex; leafCount: bigint }>;
  keyVersion: number;
  keys: Map<number, string>;
  /** chain id of the deployment (31337 = local: latest − CONFIRMATIONS, no finalized tag) */
  chainId?: number;
  /** answers getBlock({ blockTag: "finalized" }) */
  finalized?: () => bigint;
}
function fakeClient(c: FakeChain): PublicClient {
  return {
    async getBlock({ blockTag }: { blockTag: string }) { c.calls.push(`getBlock:${blockTag}`); return { number: c.finalized ? c.finalized() : 90n }; },
    async getBlockNumber() { c.calls.push("getBlockNumber"); return 100n; },
    async readContract({ functionName, args }: { functionName: string; args: unknown[] }) {
      c.calls.push(functionName);
      const a = c.anchors.get(args[0] as bigint);
      switch (functionName) {
        case "anchorAt": return { root: a?.root ?? ZERO, resolverSetRoot: ZERO, leafCount: a?.leafCount ?? 0n, postedAt: a ? 1n : 0n };
        case "rootAt": return a?.root ?? ZERO;
        case "isInvalidated": return false;
        case "getRegistry": return { parentId: ZERO, controller: "0x0000000000000000000000000000000000000001", signingKey: c.keys.get(c.keyVersion) ?? ZERO, keyVersion: c.keyVersion, domainHash: ZERO, kind: 1, status: 1, level: 0, createdAt: 1n };
        case "keyAt": return (args[0] as string) === REG ? (c.keys.get(args[1] as number) ?? ZERO) : ZERO;
        default: throw new Error(`unexpected read ${functionName}`);
      }
    },
  } as unknown as PublicClient;
}
const deployment = (chainId = 31337): PinnedDeployment => ({
  chainId, rootRegistryId: REG,
  contracts: { RootAnchor: "0x00000000000000000000000000000000000000a1", RegistryDirectory: "0x00000000000000000000000000000000000000a2" } as unknown as PinnedDeployment["contracts"],
});

/**
 * A fake sync API serving `head` and pages of `leaves` (`limit` per page). `stream` instead serves leaves without end
 * (stopping after `maxPages` pages). `gets` counts every request by kind.
 */
interface FakeApi { head: { epoch: bigint; root: Hex } | null; leaves?: SyncLeaf[]; stream?: (i: number) => SyncLeaf; maxPages?: number; registry: { branchRoot: Hex; leafCount: number }; deltas?: boolean; gets: string[] }
function fakeApi(f: FakeApi) {
  return {
    async get(path: string): Promise<unknown> {
      const u = new URL(path, "http://api.test");
      f.gets.push(u.pathname.split("/").pop()!);
      if (u.pathname.endsWith("/head")) return f.head ? { epoch: f.head.epoch.toString(), root: f.head.root, txHash: null } : null;
      if (u.pathname.endsWith("/deltas") && !f.deltas) throw new ApiError(404, "not_found", "no deltas");
      const limit = Number(u.searchParams.get("limit"));
      const from = Number(u.searchParams.get("cursor") ?? "0");
      const page = f.stream
        ? Array.from({ length: limit }, (_, i) => f.stream!(from + i))
        : (f.leaves ?? []).slice(from, from + limit);
      const end = f.stream ? (from / limit + 1 >= (f.maxPages ?? 100)) : from + limit >= (f.leaves ?? []).length;
      return {
        epoch: f.head!.epoch.toString(), root: f.head!.root,
        registries: [{ registryId: REG, branchRoot: f.registry.branchRoot, leafCount: String(f.registry.leafCount), keys: [{ kid: KID, publicKey: Buffer.from(RAW.slice(2), "hex").toString("base64url"), retired: false }] }],
        leaves: page, nextCursor: end ? null : String(from + limit),
      };
    },
  };
}

function ctxOf(chain: FakeChain, api: FakeApi, o: { pageLimit?: number; finalizedReprobeMs?: number } = {}): SyncContext {
  return createSyncContext({
    api: fakeApi(api), publicClient: fakeClient(chain), deployment: deployment(chain.chainId), store: store(), log, confirmations: 2,
    retryRefusedMs: 0, pageLimit: o.pageLimit ?? 2, ...(o.finalizedReprobeMs !== undefined ? { finalizedReprobeMs: o.finalizedReprobeMs } : {}),
  } as Parameters<typeof createSyncContext>[0]);
}
const count = (calls: string[], fn: string) => calls.filter((c) => c === fn).length;

test("I1: junk signatures cost no keyAt reads above the registry's keyVersion, and one read per kid per run", async () => {
  // under the cap: 1 real signature + 7 junk kids REG#2..#8, none of which exists on chain (keyVersion 1)
  const leaves = [await leafOf("did:web:a.example:1", [2, 3, 4, 5, 6, 7, 8]), await leafOf("did:web:a.example:2", [2, 3, 4, 5, 6, 7, 8])].sort((x, y) => (x.key < y.key ? -1 : 1));
  const e = epochOf(leaves);
  const chain: FakeChain = { calls: [], anchors: new Map([[EPOCH, { root: e.root, leafCount: 2n }]]), keyVersion: 1, keys: new Map([[1, RAW]]) };
  const api: FakeApi = { head: { epoch: EPOCH, root: e.root }, leaves, registry: { branchRoot: e.branchRoot, leafCount: e.size }, gets: [] };
  const c = ctxOf(chain, api, { pageLimit: 1 });
  assert.deepEqual(await syncOnce(c), { epoch: EPOCH, applied: 2 }, logged.join(" | "));
  assert.equal(count(chain.calls, "keyAt"), 1, `only REG#1 is read (calls: ${chain.calls.join(",")})`);
  assert.equal(count(chain.calls, "getRegistry"), 1, "the registry's key version is read once per run");

  // a kid at or below keyVersion that the chain answers ZERO for (not possible on RegistryDirectory, defensive) is read
  // once per run, not once per page
  const chain2: FakeChain = { calls: [], anchors: chain.anchors, keyVersion: 3, keys: new Map([[1, RAW]]) };
  const leaves2 = [await leafOf("did:web:a.example:1", [2, 3]), await leafOf("did:web:a.example:2", [2, 3])].sort((x, y) => (x.key < y.key ? -1 : 1));
  const e2 = epochOf(leaves2);
  chain2.anchors = new Map([[EPOCH, { root: e2.root, leafCount: 2n }]]);
  const c2 = ctxOf(chain2, { head: { epoch: EPOCH, root: e2.root }, leaves: leaves2, registry: { branchRoot: e2.branchRoot, leafCount: e2.size }, gets: [] }, { pageLimit: 1 });
  assert.deepEqual(await syncOnce(c2), { epoch: EPOCH, applied: 2 }, logged.join(" | "));
  assert.equal(count(chain2.calls, "keyAt"), 3, `REG#1, #2, #3 once each (calls: ${chain2.calls.join(",")})`);
});

test("I1: a card with more signatures than the cap fails before any key is read", async () => {
  const junk = Array.from({ length: 50 }, (_, i) => i + 2);
  const leaves = [await leafOf("did:web:a.example:1", junk)];
  const e = epochOf(leaves);
  const chain: FakeChain = { calls: [], anchors: new Map([[EPOCH, { root: e.root, leafCount: 1n }]]), keyVersion: 100, keys: new Map([[1, RAW]]) };
  const c = ctxOf(chain, { head: { epoch: EPOCH, root: e.root }, leaves, registry: { branchRoot: e.branchRoot, leafCount: e.size }, gets: [] });
  logged.length = 0;
  assert.deepEqual(await syncOnce(c), { refused: EPOCH, reason: "verify_failed" });
  assert.ok(logged.some((l) => l.startsWith("error EPOCH REFUSED") && /signatures/.test(l)), logged.join(" | "));
  assert.equal(count(chain.calls, "keyAt"), 0, `no key read for an over-signed card (calls: ${chain.calls.join(",")})`);
});

test("I2: a snapshot with more leaves than anchorAt(epoch).leafCount is refused as soon as it exceeds it", async () => {
  const e = epochOf([opaque(1), opaque(2), opaque(3)]);
  const chain: FakeChain = { calls: [], anchors: new Map([[EPOCH, { root: e.root, leafCount: 3n }]]), keyVersion: 1, keys: new Map([[1, RAW]]) };
  const api: FakeApi = { head: { epoch: EPOCH, root: e.root }, stream: (i) => opaque(i + 1), maxPages: 200, registry: { branchRoot: e.branchRoot, leafCount: 3 }, gets: [] };
  const c = ctxOf(chain, api);
  logged.length = 0;
  assert.deepEqual(await syncOnce(c), { refused: EPOCH, reason: "verify_failed" });
  assert.ok(logged.some((l) => l.startsWith("error EPOCH REFUSED") && /leafCount/.test(l)), logged.join(" | "));
  // limit 2, leafCount 3: the second page already exceeds it; two runs (the first and the one more snapshot)
  assert.ok(count(api.gets, "snapshot") <= 4, `stopped early: ${count(api.gets, "snapshot")} snapshot pages`);
  assert.equal(c.current, null);
});

test("I2: deltas that put more leaves than anchorAt(epoch).leafCount are refused early too", async () => {
  const first = [opaque(1)];
  const e1 = epochOf(first);
  const e2 = epochOf([opaque(1), opaque(2)], EPOCH + 1n);
  const chain: FakeChain = { calls: [], anchors: new Map([[EPOCH, { root: e1.root, leafCount: 1n }], [EPOCH + 1n, { root: e2.root, leafCount: 2n }]]), keyVersion: 1, keys: new Map([[1, RAW]]) };
  const api: FakeApi = { head: { epoch: EPOCH, root: e1.root }, leaves: first, registry: { branchRoot: e1.branchRoot, leafCount: 1 }, gets: [] };
  const c = ctxOf(chain, api);
  assert.deepEqual(await syncOnce(c), { epoch: EPOCH, applied: 1 }, logged.join(" | "));
  // the next epoch: an endless delta stream (and an endless snapshot after it)
  Object.assign(api, { head: { epoch: EPOCH + 1n, root: e2.root }, leaves: undefined, stream: (i: number) => opaque(i + 10), maxPages: 200, deltas: true, registry: { branchRoot: e2.branchRoot, leafCount: 2 } });
  api.gets.length = 0;
  logged.length = 0;
  assert.deepEqual(await syncOnce(c), { refused: EPOCH + 1n, reason: "verify_failed" });
  assert.ok(count(api.gets, "deltas") <= 2, `deltas stopped early: ${count(api.gets, "deltas")} pages`);
  assert.ok(count(api.gets, "snapshot") <= 2, `snapshot stopped early: ${count(api.gets, "snapshot")} pages`);
  assert.equal(c.current!.epoch, EPOCH, "the previous epoch keeps serving");
});

test("I2: the built trees must hold exactly anchorAt(epoch).leafCount leaves", async () => {
  const leaves = [opaque(1)];
  const e = epochOf(leaves);
  // the root matches, but the anchor claims another total
  const chain: FakeChain = { calls: [], anchors: new Map([[EPOCH, { root: e.root, leafCount: 2n }]]), keyVersion: 1, keys: new Map([[1, RAW]]) };
  const c = ctxOf(chain, { head: { epoch: EPOCH, root: e.root }, leaves, registry: { branchRoot: e.branchRoot, leafCount: e.size }, gets: [] });
  logged.length = 0;
  assert.deepEqual(await syncOnce(c), { refused: EPOCH, reason: "root_mismatch" });
  assert.ok(logged.some((l) => l.startsWith("error EPOCH REFUSED") && /leafCount/.test(l)), logged.join(" | "));
});

test("M3: an on-chain key that cannot be imported is no key: the epoch is refused, the run does not throw", async () => {
  const leaves = [await leafOf("did:web:a.example:1")];
  const e = epochOf(leaves);
  const chain: FakeChain = { calls: [], anchors: new Map([[EPOCH, { root: e.root, leafCount: 1n }]]), keyVersion: 1, keys: new Map([[1, "0x12"]]) };
  const c = ctxOf(chain, { head: { epoch: EPOCH, root: e.root }, leaves, registry: { branchRoot: e.branchRoot, leafCount: e.size }, gets: [] });
  logged.length = 0;
  assert.deepEqual(await syncOnce(c), { refused: EPOCH, reason: "verify_failed" });
  assert.ok(logged.some((l) => l.startsWith("error EPOCH REFUSED") && /card_signature|key_mismatch/.test(l)), logged.join(" | "));
  assert.equal(c.keyCache.size, 0, "nothing cached for the kid");
});

test("M8: one 'invalid params' answer to the finalized tag does not downgrade the node", async () => {
  const unsupported = () => Object.assign(new Error("invalid params"), { code: -32602 });
  // a flaky provider: -32602 once, then the finalized block
  let n = 0;
  const flaky: FakeChain = { calls: [], anchors: new Map(), keyVersion: 1, keys: new Map(), chainId: 8453, finalized: () => { if (n++ === 0) throw unsupported(); return 90n; } };
  const api: FakeApi = { head: { epoch: EPOCH, root: `0x${"11".repeat(32)}` as Hex }, leaves: [], registry: { branchRoot: ZERO, leafCount: 0 }, gets: [] };
  const c = ctxOf(flaky, api);
  assert.deepEqual(await syncOnce(c), { epoch: 0n, applied: 0 }, "the epoch is not anchored on the fake chain");
  assert.equal(c.finalized, true, `still on the finalized tag (calls: ${flaky.calls.join(",")})`);
  assert.equal(count(flaky.calls, "getBlockNumber"), 0, "latest − CONFIRMATIONS was not used");
  await syncOnce(c);
  assert.equal(count(flaky.calls, "getBlock:finalized"), 3, "and the next run asks for the finalized block again");

  // an RPC without the tag: downgraded after repeated answers, and probed again later (here: every run)
  let supported = false;
  const none: FakeChain = { calls: [], anchors: new Map(), keyVersion: 1, keys: new Map(), chainId: 8453, finalized: () => { if (!supported) throw unsupported(); return 90n; } };
  const c2 = ctxOf(none, { ...api, gets: [] }, { finalizedReprobeMs: 0 });
  await syncOnce(c2);
  assert.equal(c2.finalized, false);
  assert.equal(count(none.calls, "getBlockNumber"), 1, "latest − CONFIRMATIONS");
  supported = true;
  none.calls.length = 0;
  await syncOnce(c2);
  assert.equal(c2.finalized, true, "the finalized tag is taken back once the RPC serves it");
  assert.equal(count(none.calls, "getBlockNumber"), 0);
});
