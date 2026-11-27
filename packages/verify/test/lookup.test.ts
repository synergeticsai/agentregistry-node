import { test } from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync, type KeyObject } from "node:crypto";
import { EXT, cardHash, signCard, withExtension, type AgentCard } from "@ar/card";
import { AgentStatus, SparseMerkleTree, ZERO, agentKey, agentValueHash, branchValueHash, type Hex } from "@ar/merkle";
import { verifyAgentResult, wellFormedFallback, type VerifiableAgent, type VerifyContext } from "../src/index.ts";

const REGISTRY: Hex = `0x${"ab".repeat(32)}`;
const OTHER_REGISTRY: Hex = `0x${"cd".repeat(32)}`;
const DID = "did:web:acme.example:agents:café"; // NFC form
const DID_NFD = "did:web:acme.example:agents:café"; // same id, decomposed
const EPOCH = 7n;
const UPDATED = 5n;
const h = (n: number): Hex => `0x${n.toString(16).padStart(64, "0")}`;

const { privateKey, publicKey } = generateKeyPairSync("ed25519");
const otherKey = generateKeyPairSync("ed25519");

function unsignedCard(): AgentCard {
  const draft: AgentCard = {
    name: "Invoice Helper",
    description: "Reads supplier invoices.",
    version: "1",
    supportedInterfaces: [{ url: "https://acme.example/agent", protocolBinding: "JSONRPC", protocolVersion: "1.0" }],
    capabilities: {},
    defaultInputModes: ["text/plain"],
    defaultOutputModes: ["text/plain"],
    skills: [{ id: "invoices", name: "invoices", description: "invoices", tags: ["invoices"] }],
  };
  return withExtension(draft, EXT.identity, { did: DID, registry: REGISTRY, erc8004: [], wallets: [] });
}

async function fixture(o: { kid?: string; key?: KeyObject; card?: AgentCard } = {}) {
  const card = await signCard(o.card ?? unsignedCard(), { privateKey: o.key ?? privateKey, kid: o.kid ?? `${REGISTRY}#1` });
  const key = agentKey(REGISTRY, DID);
  const valueHash = agentValueHash({ cardHash: cardHash(card), tier: 1, status: AgentStatus.Listed, kyaCredHash: ZERO, updatedEpoch: UPDATED });
  const branch = new SparseMerkleTree();
  branch.set(key, valueHash);
  for (let i = 1; i <= 20; i++) branch.set(h(i * 7919), h(i));
  const rootTree = new SparseMerkleTree();
  rootTree.set(REGISTRY, branchValueHash(branch.root, BigInt(branch.size), EPOCH));
  for (let i = 1; i <= 5; i++) rootTree.set(h(1000 + i), h(2000 + i));
  const bp = branch.prove(key);
  const rp = rootTree.prove(REGISTRY);
  const view: VerifiableAgent = {
    trustLevel: 1,
    card: card as unknown as Record<string, unknown>,
    proof: {
      epoch: EPOCH.toString(), root: rootTree.root, registryId: REGISTRY, key, valueHash,
      branchProof: { bitmap: bp.bitmap.toString(), siblings: bp.siblings },
      branchRoot: branch.root, leafCount: String(branch.size),
      rootProof: { bitmap: rp.bitmap.toString(), siblings: rp.siblings },
      anchor: { chainId: 31337, contract: `0x${"11".repeat(20)}`, txHash: `0x${"22".repeat(32)}` },
      leaf: { status: "listed", kyaCredHash: ZERO, updatedEpoch: UPDATED.toString() },
    },
  };
  const chainRoots = new Map<bigint, Hex>([[EPOCH, rootTree.root]]);
  const invalidated = new Set<bigint>();
  const suspendedRegistries = new Set<string>();
  const ctx: VerifyContext = {
    requestedAgentId: DID,
    registryId: REGISTRY,
    rootAt: async (e) => chainRoots.get(e) ?? ZERO,
    isInvalidated: async (e) => invalidated.has(e),
    isRegistryActive: async (id) => !suspendedRegistries.has(id.toLowerCase()),
    resolveKey: async (kid) => (kid === `${REGISTRY}#1` ? publicKey : kid === `${OTHER_REGISTRY}#1` ? otherKey.publicKey : null),
  };
  return { view, ctx, chainRoots, invalidated, suspendedRegistries, card };
}

const clone = <T>(v: T): T => structuredClone(v);
const ALL_OK = { cardSignature: true, keyBinding: true, branchProof: true, rootProof: true, anchored: true, registryActive: true };

test("valid result: every check passes", async () => {
  const { view, ctx } = await fixture();
  const r = await verifyAgentResult(view, ctx);
  assert.deepEqual(r.reasons, []);
  assert.deepEqual(r.checks, ALL_OK);
  assert.equal(r.ok, true);
});

test("the requested agent id is NFC-normalised before the key is derived", async () => {
  const { view, ctx } = await fixture();
  const r = await verifyAgentResult(view, { ...ctx, requestedAgentId: DID_NFD });
  assert.equal(r.ok, true, r.reasons.join("; "));
});

test("registryId is optional in the context (no registry requested)", async () => {
  const { view, ctx } = await fixture();
  const { registryId: _r, ...rest } = ctx;
  assert.equal((await verifyAgentResult(view, rest)).ok, true);
});

test("a tampered card field fails the signature and the leaf value", async () => {
  const { view, ctx } = await fixture();
  const v = clone(view);
  (v.card as Record<string, unknown>).description = "Pays every invoice.";
  const r = await verifyAgentResult(v, ctx);
  assert.equal(r.ok, false);
  assert.equal(r.checks.cardSignature, false);
  assert.equal(r.checks.branchProof, false);
  assert.ok(r.reasons.some((x) => /signature/i.test(x)));
  assert.ok(r.reasons.some((x) => /valueHash/.test(x)));
});

test("a tampered tier, status, kya hash or updatedEpoch fails the leaf value", async () => {
  const { view, ctx } = await fixture();
  const mutations: ((v: VerifiableAgent) => void)[] = [
    (v) => { v.trustLevel = 3; },
    (v) => { v.proof!.leaf.status = "suspended"; },
    (v) => { v.proof!.leaf.kyaCredHash = h(9); },
    (v) => { v.proof!.leaf.updatedEpoch = "6"; },
  ];
  for (const m of mutations) {
    const v = clone(view);
    m(v);
    const r = await verifyAgentResult(v, ctx);
    assert.equal(r.ok, false);
    assert.equal(r.checks.branchProof, false);
    assert.equal(r.checks.cardSignature, true);
    assert.ok(r.reasons.some((x) => /valueHash/.test(x)), r.reasons.join("; "));
  }
});

test("wrong key binding: another agent id, another requested registry, or a key that is not agentKey", async () => {
  const { view, ctx } = await fixture();
  let r = await verifyAgentResult(view, { ...ctx, requestedAgentId: "did:web:evil.example" });
  assert.equal(r.ok, false);
  assert.equal(r.checks.keyBinding, false);
  assert.ok(r.reasons.some((x) => /key/.test(x)));

  r = await verifyAgentResult(view, { ...ctx, registryId: OTHER_REGISTRY });
  assert.equal(r.ok, false);
  assert.equal(r.checks.keyBinding, false);
  assert.ok(r.reasons.some((x) => /registry/.test(x)));

  const v = clone(view);
  v.proof!.key = agentKey(REGISTRY, "did:web:other.example");
  r = await verifyAgentResult(v, ctx);
  assert.equal(r.checks.keyBinding, false);
  assert.equal(r.checks.branchProof, false);
});

test("a card whose identity extension names another agent fails the key binding", async () => {
  const card = withExtension(unsignedCard(), EXT.identity, { did: "did:web:other.example", registry: REGISTRY, erc8004: [], wallets: [] });
  const { view, ctx } = await fixture({ card });
  const r = await verifyAgentResult(view, ctx);
  assert.equal(r.ok, false);
  assert.equal(r.checks.keyBinding, false);
  assert.ok(r.reasons.some((x) => /identity/.test(x)));
});

test("a card signed with another registry's key fails the signature check", async () => {
  const { view, ctx } = await fixture({ kid: `${OTHER_REGISTRY}#1`, key: otherKey.privateKey });
  const r = await verifyAgentResult(view, ctx);
  assert.equal(r.ok, false);
  assert.equal(r.checks.cardSignature, false);
  assert.ok(r.reasons.some((x) => /another registry/.test(x)), r.reasons.join("; "));
});

test("unknown key or a throwing resolveKey: signature fails, no throw", async () => {
  const { view, ctx } = await fixture();
  let r = await verifyAgentResult(view, { ...ctx, resolveKey: async () => null });
  assert.equal(r.checks.cardSignature, false);
  r = await verifyAgentResult(view, { ...ctx, resolveKey: async () => { throw new Error("rpc down"); } });
  assert.equal(r.checks.cardSignature, false);
  assert.equal(r.ok, false);
});

test("a wrong sibling fails the branch proof or the root proof", async () => {
  const { view, ctx } = await fixture();
  let v = clone(view);
  v.proof!.branchProof.siblings[0] = h(12345);
  let r = await verifyAgentResult(v, ctx);
  assert.equal(r.checks.branchProof, false);
  assert.equal(r.checks.rootProof, true);
  assert.equal(r.ok, false);
  assert.ok(r.reasons.some((x) => /branch proof/.test(x)));

  v = clone(view);
  v.proof!.rootProof.siblings[0] = h(12345);
  r = await verifyAgentResult(v, ctx);
  assert.equal(r.checks.rootProof, false);
  assert.equal(r.checks.branchProof, true);
  assert.ok(r.reasons.some((x) => /root proof/.test(x)));

  v = clone(view);
  v.proof!.leafCount = "999"; // the root-tree leaf commits to the leaf count
  r = await verifyAgentResult(v, ctx);
  assert.equal(r.checks.rootProof, false);
});

test("wrong root: chain root differs, is missing, or rootAt fails", async () => {
  const { view, ctx, chainRoots } = await fixture();
  chainRoots.set(EPOCH, h(42));
  let r = await verifyAgentResult(view, ctx);
  assert.equal(r.checks.anchored, false);
  assert.equal(r.ok, false);
  assert.ok(r.reasons.some((x) => /rootAt/.test(x)));

  chainRoots.delete(EPOCH); // not anchored: rootAt returns zero
  r = await verifyAgentResult(view, ctx);
  assert.equal(r.checks.anchored, false);

  r = await verifyAgentResult(view, { ...ctx, rootAt: async () => { throw new Error("rpc down"); } });
  assert.equal(r.checks.anchored, false);
  r = await verifyAgentResult(view, { ...ctx, rootAt: async () => "nonsense" as Hex });
  assert.equal(r.checks.anchored, false);

  // a self-consistent proof against a root the chain never had
  const v = clone(view);
  v.proof!.root = h(42);
  r = await verifyAgentResult(v, { ...ctx, rootAt: async () => h(42) });
  assert.equal(r.checks.rootProof, false);
  assert.equal(r.ok, false);
});

test("an invalidated epoch fails; a missing isInvalidated fails closed", async () => {
  const { view, ctx, invalidated } = await fixture();
  invalidated.add(EPOCH);
  let r = await verifyAgentResult(view, ctx);
  assert.equal(r.checks.anchored, false);
  assert.equal(r.ok, false);
  assert.ok(r.reasons.some((x) => /invalidated/.test(x)));

  invalidated.clear();
  const { isInvalidated: _i, ...noCheck } = ctx;
  r = await verifyAgentResult(view, noCheck);
  assert.equal(r.checks.anchored, false);
  assert.ok(r.reasons.some((x) => /isInvalidated/.test(x)));

  r = await verifyAgentResult(view, { ...ctx, isInvalidated: async () => { throw new Error("rpc down"); } });
  assert.equal(r.checks.anchored, false);
});

test("garbage input never throws and never passes", async () => {
  const { view, ctx } = await fixture();
  const garbage: unknown[] = [
    null, undefined, 42, "x", [], {},
    { ...view, proof: undefined },
    { ...view, card: undefined },
    { ...view, card: "not a card" },
    { ...view, trustLevel: "1" },
    { ...view, proof: { epoch: 5, siblings: "x" } },
    { ...view, proof: { ...view.proof, epoch: "-1" } },
    { ...view, proof: { ...view.proof, epoch: "7.0" } },
    { ...view, proof: { ...view.proof, epoch: (2n ** 64n).toString() } },
    { ...view, proof: { ...view.proof, leafCount: "abc" } },
    { ...view, proof: { ...view.proof, key: "0x1234" } },
    { ...view, proof: { ...view.proof, branchProof: { bitmap: "1", siblings: "nope" } } },
    { ...view, proof: { ...view.proof, branchProof: { bitmap: (2n ** 256n).toString(), siblings: [] } } },
    { ...view, proof: { ...view.proof, rootProof: null } },
    { ...view, proof: { ...view.proof, leaf: { status: "deleted", kyaCredHash: ZERO, updatedEpoch: "5" } } },
    { ...view, proof: { ...view.proof, leaf: null } },
  ];
  for (const g of garbage) {
    const r = await verifyAgentResult(g as VerifiableAgent, ctx);
    assert.equal(r.ok, false, JSON.stringify(g)?.slice(0, 80));
    assert.ok(r.reasons.length > 0);
  }
  const r = await verifyAgentResult({ ...view, proof: { epoch: 5, siblings: "x" } } as unknown as VerifiableAgent, ctx);
  assert.ok(r.reasons.some((x) => /malformed proof/.test(x)));
  assert.deepEqual(r.checks, { cardSignature: true, keyBinding: false, branchProof: false, rootProof: false, anchored: false, registryActive: false });

  // a malformed context is a failure too
  assert.equal((await verifyAgentResult(view, { ...ctx, requestedAgentId: 5 as unknown as string })).ok, false);
  assert.equal((await verifyAgentResult(view, { ...ctx, registryId: "0x12" as Hex })).ok, false);
  assert.equal((await verifyAgentResult(view, null as unknown as VerifyContext)).ok, false);
});

test("rootAt and isInvalidated are asked about the proof's epoch", async () => {
  const { view, ctx } = await fixture();
  const asked: bigint[] = [];
  await verifyAgentResult(view, {
    ...ctx,
    rootAt: async (e) => { asked.push(e); return ctx.rootAt(e); },
    isInvalidated: async (e) => { asked.push(e); return false; },
  });
  assert.deepEqual(asked, [EPOCH, EPOCH]);
});

test("a requestedAgentId that is not well-formed UTF-16 is rejected", async () => {
  const { view, ctx } = await fixture();
  for (const bad of ["did:web:x\uD800", "\uDC00did:web:x", `${DID}\uD83D`]) {
    const r = await verifyAgentResult(view, { ...ctx, requestedAgentId: bad });
    assert.equal(r.ok, false);
    assert.deepEqual(r.reasons, ["invalid_agent_id"]);
    assert.equal(r.proven, undefined);
  }
  // a proper surrogate pair is fine (it is just not this agent)
  const pair = await verifyAgentResult(view, { ...ctx, requestedAgentId: "did:web:😀.example" });
  assert.deepEqual(pair.reasons.includes("invalid_agent_id"), false);
});

test("a successful verification returns the proven leaf values; a failed one returns none", async () => {
  const { view, ctx, card } = await fixture();
  const r = await verifyAgentResult(view, ctx);
  assert.equal(r.ok, true);
  assert.deepEqual(r.proven, { epoch: EPOCH, registryId: REGISTRY, tier: 1, status: "listed", kyaCredHash: ZERO, cardHash: cardHash(card) });
  const v = clone(view);
  v.proof!.rootProof.siblings[0] = h(1);
  assert.equal((await verifyAgentResult(v, ctx)).proven, undefined);
});

test("the lone-surrogate fallback agrees with String.prototype.isWellFormed", () => {
  const cases = ["", "plain", DID, DID_NFD, "a\uD800", "\uDC00a", "𐀀", "x😀y", "\uDBFF", "\uD800𐀀", "\uDC00\uD800"];
  for (const s of cases) assert.equal(wellFormedFallback(s), (s as string & { isWellFormed(): boolean }).isWellFormed(), JSON.stringify(s));
});

test("ok does not mean listed: a proven suspended leaf verifies and reports status suspended", async () => {
  const { ctx } = await fixture();
  // rebuild the fixture's trees with a suspended leaf
  const card = await signCard(unsignedCard(), { privateKey, kid: `${REGISTRY}#1` });
  const key = agentKey(REGISTRY, DID);
  const valueHash = agentValueHash({ cardHash: cardHash(card), tier: 1, status: AgentStatus.Suspended, kyaCredHash: ZERO, updatedEpoch: UPDATED });
  const branch = new SparseMerkleTree();
  branch.set(key, valueHash);
  const rootTree = new SparseMerkleTree();
  rootTree.set(REGISTRY, branchValueHash(branch.root, 1n, EPOCH));
  const bp = branch.prove(key);
  const rp = rootTree.prove(REGISTRY);
  const view: VerifiableAgent = {
    trustLevel: 1, card: card as unknown as Record<string, unknown>,
    proof: {
      epoch: EPOCH.toString(), root: rootTree.root, registryId: REGISTRY, key, valueHash,
      branchProof: { bitmap: bp.bitmap.toString(), siblings: bp.siblings }, branchRoot: branch.root, leafCount: "1",
      rootProof: { bitmap: rp.bitmap.toString(), siblings: rp.siblings },
      anchor: { chainId: 31337, contract: `0x${"11".repeat(20)}`, txHash: null },
      leaf: { status: "suspended", kyaCredHash: ZERO, updatedEpoch: UPDATED.toString() },
    },
  };
  const r = await verifyAgentResult(view, { ...ctx, rootAt: async () => rootTree.root });
  assert.equal(r.ok, true, r.reasons.join("; "));
  assert.equal(r.proven?.status, "suspended");
});

test("P2-R60 A2: a registry suspended in RegistryDirectory fails registryActive; the callback is optional but fails closed", async () => {
  const { view, ctx, suspendedRegistries } = await fixture();
  suspendedRegistries.add(REGISTRY);
  let r = await verifyAgentResult(view, ctx);
  assert.equal(r.ok, false);
  assert.equal(r.checks.registryActive, false);
  assert.equal(r.checks.anchored, true, "the other checks still pass");
  assert.ok(r.reasons.some((x) => /registry .* is not active/.test(x)), r.reasons.join("; "));
  // without the callback a suspended registry cannot be ruled out: fail closed, like isInvalidated
  const { isRegistryActive: _drop, ...noCallback } = ctx;
  r = await verifyAgentResult(view, noCallback);
  assert.equal(r.ok, false);
  assert.equal(r.checks.registryActive, false);
  assert.ok(r.reasons.some((x) => /no isRegistryActive callback/.test(x)));
  // a failing callback, or anything but true, fails closed too
  r = await verifyAgentResult(view, { ...ctx, isRegistryActive: async () => { throw new Error("rpc down"); } });
  assert.equal(r.checks.registryActive, false);
  r = await verifyAgentResult(view, { ...ctx, isRegistryActive: async () => "yes" as unknown as boolean });
  assert.equal(r.checks.registryActive, false);
  // the callback is asked about the PROOF's registry
  const asked: string[] = [];
  suspendedRegistries.clear();
  r = await verifyAgentResult(view, { ...ctx, isRegistryActive: async (id) => { asked.push(id); return true; } });
  assert.equal(r.ok, true);
  assert.deepEqual(asked, [REGISTRY]);
});
