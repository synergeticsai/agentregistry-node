// SPDX-License-Identifier: Apache-2.0
// Deterministic proof bundle for the SDK examples and the pack smoke test (P8 Task 17).
// One good lookup result and tampered copies of it, plus the chain state a verifier reads (RootAnchor.rootAt,
// RootAnchor.isInvalidated, RegistryDirectory.isActive / keyAt). Keys come from fixed TEST seeds (never real keys),
// so the output is byte-for-byte reproducible: `examples/fixtures/proof-bundle.json` is checked against it.
import { createPrivateKey, type KeyObject } from "node:crypto";
import { EXT, cardHash, signCard, withExtension, type AgentCard } from "@ar/card";
import { AgentStatus, SparseMerkleTree, ZERO, agentKey, agentValueHash, branchValueHash, type Hex } from "@ar/merkle";
import type { VerifiableAgent } from "../../src/index.ts";

const REGISTRY: Hex = `0x${"ab".repeat(32)}`;
const AGENT_ID = "did:web:acme.example:agents:invoice-helper";
const EPOCH = 7n;
const UPDATED = 5n;
const h = (n: number): Hex => `0x${n.toString(16).padStart(64, "0")}`;

/** An Ed25519 TEST key from a 32-byte seed (PKCS#8 v1 wrapping). Never use these outside tests. */
function testKey(seedByte: number): KeyObject {
  const der = Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), Buffer.alloc(32, seedByte)]);
  return createPrivateKey({ key: der, format: "der", type: "pkcs8" });
}
const rawPub = (k: KeyObject): Hex => `0x${Buffer.from(String(k.export({ format: "jwk" }).x), "base64url").toString("hex")}`;

const REGISTRY_KEY = testKey(0x11);
const ATTACKER_KEY = testKey(0x22);

function draft(name = "Invoice Helper"): AgentCard {
  const card: AgentCard = {
    name,
    description: "Reads supplier invoices.",
    version: "1",
    supportedInterfaces: [{ url: "https://acme.example/agent", protocolBinding: "JSONRPC", protocolVersion: "1.0" }],
    capabilities: {},
    defaultInputModes: ["text/plain"],
    defaultOutputModes: ["text/plain"],
    skills: [{ id: "invoices", name: "invoices", description: "invoices", tags: ["invoices"] }],
  };
  return withExtension(card, EXT.identity, { did: AGENT_ID, registry: REGISTRY, erc8004: [], wallets: [] });
}

function trees(card: AgentCard, extraRootLeaf = false) {
  const key = agentKey(REGISTRY, AGENT_ID);
  const valueHash = agentValueHash({ cardHash: cardHash(card), tier: 1, status: AgentStatus.Listed, kyaCredHash: ZERO, updatedEpoch: UPDATED });
  const branch = new SparseMerkleTree();
  branch.set(key, valueHash);
  for (let i = 1; i <= 20; i++) branch.set(h(i * 7919), h(i));
  const rootTree = new SparseMerkleTree();
  rootTree.set(REGISTRY, branchValueHash(branch.root, BigInt(branch.size), EPOCH));
  for (let i = 1; i <= 5; i++) rootTree.set(h(1000 + i), h(2000 + i));
  if (extraRootLeaf) rootTree.set(h(9999), h(9999)); // a root the gateway made up: self-consistent, never anchored
  const bp = branch.prove(key);
  const rp = rootTree.prove(REGISTRY);
  return {
    root: rootTree.root,
    proof: {
      epoch: EPOCH.toString(), root: rootTree.root, registryId: REGISTRY, key, valueHash,
      branchProof: { bitmap: bp.bitmap.toString(), siblings: bp.siblings },
      branchRoot: branch.root, leafCount: String(branch.size),
      rootProof: { bitmap: rp.bitmap.toString(), siblings: rp.siblings },
      anchor: { chainId: 31337, contract: `0x${"11".repeat(20)}` as `0x${string}`, txHash: `0x${"22".repeat(32)}` as Hex },
      leaf: { status: "listed" as const, kyaCredHash: ZERO, updatedEpoch: UPDATED.toString() },
    },
  };
}

export interface TamperedCase {
  name: string;
  /** what was changed, for humans */
  what: string;
  view: VerifiableAgent;
  /** the first VerifyChecks entry that must be false */
  failedCheck: "cardSignature" | "keyBinding" | "branchProof" | "rootProof" | "anchored" | "registryActive";
}

export interface ProofBundle {
  note: string;
  agentId: string;
  registryId: Hex;
  /** what a chain reader returns: RootAnchor.rootAt / isInvalidated, RegistryDirectory.isActive / keyAt (raw Ed25519) */
  chain: { roots: Record<string, Hex>; invalidated: string[]; inactiveRegistries: Hex[]; keys: Record<string, Hex> };
  good: VerifiableAgent;
  tampered: TamperedCase[];
  /** cases that need verifier code not on this branch yet; each names what it waits for */
  pending: { name: string; needs: string }[];
}

const clone = <T>(v: T): T => JSON.parse(JSON.stringify(v)) as T;

export async function makeProofBundle(): Promise<ProofBundle> {
  const kid = `${REGISTRY}#1`;
  const card = await signCard(draft(), { privateKey: REGISTRY_KEY, kid });
  const t = trees(card);
  const good: VerifiableAgent = { trustLevel: 1, card: card as unknown as Record<string, unknown>, proof: t.proof };

  const tamperedCard = clone(good);
  (tamperedCard.card as { name: string }).name = "Invoice Helper (evil)";

  const tamperedSiblings = clone(good);
  const sib = tamperedSiblings.proof!.branchProof.siblings;
  sib[0] = `0x${(sib[0]!.slice(2, 3) === "f" ? "e" : "f")}${sib[0]!.slice(3)}` as Hex;

  // the gateway serves a root of its own: the proof is self-consistent but rootAt(epoch) on chain differs
  const forged = trees(card, true);
  const tamperedRoot: VerifiableAgent = { trustLevel: 1, card: card as unknown as Record<string, unknown>, proof: forged.proof };

  // the card is signed under the registry's kid, but by a key that is not RegistryDirectory.keyAt(registry, 1)
  const evilCard = await signCard(draft(), { privateKey: ATTACKER_KEY, kid });
  const tamperedSigner: VerifiableAgent = { trustLevel: 1, card: evilCard as unknown as Record<string, unknown>, proof: trees(evilCard).proof };

  return {
    note: "TEST fixture generated by packages/verify/test/fixtures/proof-bundle.ts from fixed test seeds. Not real keys, not a real registry.",
    agentId: AGENT_ID,
    registryId: REGISTRY,
    chain: { roots: { [EPOCH.toString()]: t.root }, invalidated: [], inactiveRegistries: [], keys: { [kid]: rawPub(REGISTRY_KEY) } },
    good,
    tampered: [
      { name: "card", what: "card name changed after signing", view: tamperedCard, failedCheck: "cardSignature" },
      { name: "siblings", what: "one branch-proof sibling flipped", view: tamperedSiblings, failedCheck: "branchProof" },
      { name: "root", what: "self-consistent proof under a root that is not anchored", view: tamperedRoot, failedCheck: "anchored" },
      { name: "signer", what: "card signed by a key that is not the registry's on-chain key", view: tamperedSigner, failedCheck: "cardSignature" },
    ],
    pending: [
      { name: "selectionRank", needs: "verifySelection / rankResolvers from P4 Task 2 (signed resolver answers, drand selection); not on this branch" },
    ],
  };
}
