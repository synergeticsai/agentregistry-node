import { test } from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync, type KeyObject } from "node:crypto";
import { keccak256, stringToHex } from "viem";
import { EXT, cardHash, signCard, type AgentCard } from "@ar/card";
import { ZERO, agentKey, agentValueHash, type Hex } from "@ar/merkle";
import type { SyncLeaf } from "@ar/shared";
import { MAX_CARD_SIGNATURES, cardKids, parseKid, verifyLeaf } from "../src/sync/verify-leaves.js";

/** P4 Task 10: every check of verifyLeaf, one forged field at a time (the sync test covers it end to end on a chain). */

const REG = `0x${"1a".repeat(32)}` as Hex;
const OTHER = `0x${"2b".repeat(32)}` as Hex;
const DID = "did:web:example.org:café"; // NFC
const key = generateKeyPairSync("ed25519");
const otherKey = generateKeyPairSync("ed25519");
const kid = `${REG}#1`;

const baseCard = (did = DID, registry: string = REG): AgentCard => ({
  name: "Agent", description: "d", supportedInterfaces: [{ url: "https://example.org/a2a", protocolBinding: "JSONRPC", protocolVersion: "1.0" }], version: "1",
  capabilities: { extensions: [{ uri: EXT.identity, params: { did, registry } }] }, defaultInputModes: ["text/plain"], defaultOutputModes: ["text/plain"], skills: [],
} as unknown as AgentCard);

async function leafOf(o: { card?: AgentCard; signWith?: { privateKey: KeyObject; kid: string }; tier?: number; status?: number; kyaJwt?: string; updatedEpoch?: bigint } = {}): Promise<SyncLeaf> {
  const card = await signCard(o.card ?? baseCard(), o.signWith ?? { privateKey: key.privateKey, kid });
  const kyaCredHash = o.kyaJwt ? keccak256(stringToHex(o.kyaJwt)) : ZERO;
  const tier = (o.tier ?? 1) as 0 | 1 | 2 | 3 | 4;
  const status = o.status ?? 1;
  const updatedEpoch = o.updatedEpoch ?? 5n;
  const hash = cardHash(card);
  return {
    registryId: REG, key: agentKey(REG, DID), valueHash: agentValueHash({ cardHash: hash, tier, status, kyaCredHash, updatedEpoch }),
    agentId: DID, id: "6f1c0d7e-0000-4000-8000-000000000001", card: card as unknown as Record<string, unknown>, cardHash: hash, tier, status, kyaCredHash,
    updatedEpoch: updatedEpoch.toString(), kya: o.kyaJwt ? { jwt: o.kyaJwt, attestationUid: null } : null,
  };
}
const keys = new Map([[kid, key.publicKey]]);
const reason = async (l: SyncLeaf, k: ReadonlyMap<string, KeyObject> = keys, o: Parameters<typeof verifyLeaf>[2] = { epoch: 10n }) => {
  const r = await verifyLeaf(l, k, o);
  return r.ok ? "ok" : r.reason;
};

test("an honest leaf verifies; opaque leaves verify without a card", async () => {
  const l = await leafOf();
  assert.equal(await reason(l), "ok");
  assert.equal(await reason({ ...l, agentId: DID.normalize("NFD") }), "ok", "the key is derived from the NFC form");
  assert.equal(await reason({ ...await leafOf({ kyaJwt: "a.b.c" }) }), "ok");
  // opaque: no stored version at all, or inputs (and the agent id) without a card
  const none: SyncLeaf = { ...l, agentId: null, id: null, card: null, cardHash: null, tier: null, status: null, kyaCredHash: null, updatedEpoch: null, kya: null };
  assert.equal(await reason(none), "ok");
  assert.equal(await reason({ ...l, card: null }), "ok");
  assert.equal(await reason({ ...l, card: null, agentId: null, id: null }), "ok");
});

test("a forged field fails the leaf", async () => {
  const l = await leafOf();
  const other = await leafOf({ card: { ...baseCard(), name: "Someone else" } as AgentCard });
  assert.match(await reason({ ...l, card: other.card }), /^card_hash/, "a validly signed card that is not the anchored one");
  assert.match(await reason({ ...l, tier: 4 }), /^value_hash/);
  assert.match(await reason({ ...l, status: 2 }), /^value_hash/);
  assert.match(await reason(await leafOf({ updatedEpoch: 11n })), /^value_hash: updatedEpoch 11 is after/);
  assert.match(await reason({ ...l, agentId: "did:web:example.org:other" }), /^key_binding: key is not agentKey/);
  assert.match(await reason({ ...l, card: null, agentId: "did:web:example.org:other" }), /^key_binding/, "an opaque leaf's agent id is checked too");
  assert.match(await reason({ ...l, agentId: null }), /^key_binding: a card without the agent id/);
  assert.match(await reason({ ...l, agentId: "did:web:x\uD800" }), /^key_binding: agentId is not a well-formed/);
  assert.match(await reason({ ...l, tier: null }), /^malformed: leaf inputs are partly missing/);
  assert.match(await reason({ ...l, valueHash: ZERO }), /^malformed: a zero value/);
  assert.match(await reason({ ...l, key: l.key.toUpperCase().replace("0X", "0x") }), /^malformed: key/);
  assert.match(await reason({ ...l, cardHash: null, tier: null, status: null, kyaCredHash: null, updatedEpoch: null }), /^malformed: an agent or card without leaf inputs/);
  // the card's identity extension must name this agent and this registry
  const wrongDid = await leafOf({ card: baseCard("did:web:example.org:other") });
  assert.match(await reason(wrongDid), /^key_binding: the card's identity extension names another agent/);
  const wrongReg = await leafOf({ card: baseCard(DID, OTHER) });
  assert.match(await reason(wrongReg), /^key_binding: the card's identity extension names another registry/);
  // the credential must be the one the leaf commits to
  const withKya = await leafOf({ kyaJwt: "a.b.c" });
  assert.match(await reason({ ...withKya, kya: { jwt: "x.y.z", attestationUid: null } }), /^kya/);
  assert.match(await reason({ ...l, kya: { jwt: "a.b.c", attestationUid: null } }), /^kya/, "a credential on a leaf that commits to none");
});

test("the card must verify with an on-chain key of the leaf's own registry", async () => {
  const l = await leafOf();
  assert.match(await reason(l, new Map()), /^card_signature: no key for kid/, "no key on chain for the kid");
  assert.match(await reason(l, new Map([[kid, otherKey.publicKey]])), /^card_signature/, "the chain's key is another");
  assert.match(await reason(l, new Map([[kid, otherKey.publicKey]]), { mismatched: new Set([kid]) }), /^key_mismatch/, "the API listed a key the chain does not hold");
  // signed with another registry's key: never accepted, even when that key is known
  const foreign = await leafOf({ signWith: { privateKey: otherKey.privateKey, kid: `${OTHER}#1` } });
  assert.match(await reason(foreign, new Map([[kid, key.publicKey], [`${OTHER}#1`, otherKey.publicKey]])), /^card_signature: signed by 0x2b.*not a key of registry/);
  // signatures are outside cardHash: a card carrying more than MAX_CARD_SIGNATURES fails, even with a valid first one (P4-R21)
  const junk = Array.from({ length: 8 }, (_, i) => ({ protected: Buffer.from(JSON.stringify({ alg: "EdDSA", kid: `${REG}#${i + 2}` })).toString("base64url"), signature: "AA" }));
  const sigs = l.card!.signatures as unknown[];
  assert.equal(await reason({ ...l, card: { ...l.card!, signatures: [...sigs, ...junk.slice(1)] } }), "ok", "at the cap");
  assert.match(await reason({ ...l, card: { ...l.card!, signatures: [...sigs, ...junk] } }), /^card_signature: more than 8 signatures/);
  assert.equal(MAX_CARD_SIGNATURES, 8);
  // cardKids / parseKid
  assert.deepEqual(cardKids(foreign.card), [`${OTHER}#1`]);
  assert.deepEqual(cardKids({ signatures: [{ protected: "!!", signature: "x" }] }), []);
  assert.deepEqual(parseKid(`${REG}#7`), { registryId: REG, version: 7 });
  assert.equal(parseKid(`${REG}#0`), null);
  assert.equal(parseKid(`${REG}#4294967296`), null, "versions are uint32");
  assert.equal(parseKid(`${REG.toUpperCase()}#1`), null);
});
