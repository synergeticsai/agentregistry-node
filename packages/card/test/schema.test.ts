import { test } from "node:test";
import assert from "node:assert/strict";
import { agentCardSchema, EXT, withExtension, getExtension, normalizeCard } from "../src/index.ts";
import { sampleCard } from "./fixture.ts";

test("sample card parses", () => {
  assert.deepEqual(agentCardSchema.parse(sampleCard()), sampleCard());
});

test("rejects unknown top-level field", () => {
  assert.throws(() => agentCardSchema.parse({ ...sampleCard(), extra: 1 }));
});

test("rejects missing required fields", () => {
  const { skills: _s, ...rest } = sampleCard();
  assert.throws(() => agentCardSchema.parse(rest));
});

test("rejects float/number money in intent and payments", () => {
  const c = sampleCard();
  assert.throws(() => withExtension(c, EXT.intent, { purpose: "x", spendingLimits: { currency: "USD", maxPerTx: 5000.5 } }));
  assert.throws(() =>
    withExtension(c, EXT.payments, { rails: ["x402"], pricing: [{ skill: "a", amount: 0.05, currency: "USD", unit: "call" }] }),
  );
  const bad = structuredClone(sampleCard());
  (bad.capabilities.extensions![1]!.params as any).spendingLimits.maxPerTx = 5;
  assert.throws(() => agentCardSchema.parse(bad));
});

test("rejects malformed money strings, accepts valid ones", () => {
  const pay = (amount: string) =>
    withExtension(sampleCard(), EXT.payments, { rails: ["x402"], pricing: [{ skill: "a", amount, currency: "USD", unit: "call" }] });
  for (const amount of ["5.", ".5", "-1", "1e3", "1.1234567", "0x10", " 1", ""]) assert.throws(() => pay(amount), amount);
  for (const amount of ["0", "5", "5.1", "0.000001", "123456.123456"]) pay(amount);
});

test("unknown extension uris pass through with arbitrary params", () => {
  const c = withExtension(sampleCard(), "https://example.com/ext/x/v1", { anything: [1, 2.5, null] });
  assert.deepEqual(getExtension(c, "https://example.com/ext/x/v1"), { anything: [1, 2.5, null] });
});

test("withExtension replaces same uri; getExtension null when absent; input not mutated", () => {
  const c = withExtension(sampleCard(), EXT.intent, { purpose: "new" });
  assert.equal(c.capabilities.extensions!.filter((e) => e.uri === EXT.intent).length, 1);
  assert.deepEqual(getExtension(c, EXT.intent), { purpose: "new" });
  const { capabilities: _c, ...rest } = sampleCard();
  const bare = { ...rest, capabilities: {} };
  assert.equal(getExtension(bare, EXT.identity), null);
  const added = withExtension(bare, EXT.identity, { did: "did:web:a.b", registry: "0x01" });
  assert.equal(added.capabilities.extensions!.length, 1);
  assert.equal(bare.capabilities.extensions, undefined);
});

test("rejects duplicate extension uris", () => {
  const c = structuredClone(sampleCard());
  c.capabilities.extensions!.push({ ...c.capabilities.extensions![0]! });
  assert.equal(agentCardSchema.safeParse(c).success, false);
  const d = structuredClone(sampleCard());
  d.capabilities.extensions = [{ uri: "https://e/x" }, { uri: "https://e/x", params: { a: 1 } }];
  assert.equal(agentCardSchema.safeParse(d).success, false);
});

test("getExtension returns null (never throws) for invalid params", () => {
  const c = structuredClone(sampleCard());
  (c.capabilities.extensions![0]!.params as any).did = 5;
  assert.equal(getExtension(c, EXT.identity), null);
  assert.equal(getExtension<{ registry: string }>(sampleCard(), EXT.identity)!.registry.startsWith("0x"), true);
});

test("withExtension drops stale signatures", () => {
  const c = { ...sampleCard(), signatures: [{ protected: "a", signature: "b" }] };
  assert.equal(withExtension(c, EXT.intent, { purpose: "p" }).signatures, undefined);
});

test("normalizeCard strips A2A defaults only", () => {
  const c = structuredClone(sampleCard());
  c.capabilities.streaming = false;
  c.capabilities.extendedAgentCard = false;
  c.capabilities.extensions![0]!.required = false;
  c.capabilities.extensions![0]!.description = "";
  c.capabilities.extensions![1]!.required = true;
  c.supportedInterfaces[0]!.tenant = "";
  c.skills[0]!.inputModes = [];
  c.skills[0]!.outputModes = [];
  c.skills[0]!.securityRequirements = [{ schemes: { s: { list: [] } } }, { schemes: {} }];
  c.securitySchemes = {};
  c.securityRequirements = [];
  c.signatures = [];
  const n = normalizeCard(c);
  // optional fields keep an explicit false (A2A 8.4.1 presence)
  assert.equal(n.capabilities.streaming, false);
  assert.equal(n.capabilities.pushNotifications, false);
  assert.equal(n.capabilities.extendedAgentCard, false);
  assert.deepEqual(n.skills[0]!.securityRequirements, [{ schemes: { s: {} } }, {}]);
  assert.equal("required" in n.capabilities.extensions![0]!, false);
  assert.equal("description" in n.capabilities.extensions![0]!, false);
  assert.equal(n.capabilities.extensions![1]!.required, true);
  assert.equal("tenant" in n.supportedInterfaces[0]!, false);
  for (const k of ["inputModes", "outputModes"]) assert.equal(k in n.skills[0]!, false);
  for (const k of ["securitySchemes", "securityRequirements", "signatures"]) assert.equal(k in n, false);
  // required arrays stay even when empty
  const e = normalizeCard({ ...sampleCard(), defaultInputModes: [], skills: [{ id: "a", name: "a", description: "a", tags: [] }] });
  assert.deepEqual(e.defaultInputModes, []);
  assert.deepEqual(e.skills[0]!.tags, []);
  // idempotent, does not mutate, no-op on an already normalized card
  assert.deepEqual(normalizeCard(n), n);
  assert.equal(c.capabilities.streaming, false);
  assert.deepEqual(normalizeCard(sampleCard()), sampleCard());
});
