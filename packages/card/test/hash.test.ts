import { test } from "node:test";
import assert from "node:assert/strict";
import { verify } from "node:crypto";
import canonicalize from "canonicalize";
import { keccak_256 } from "@noble/hashes/sha3.js";
import { bytesToHex } from "@noble/hashes/utils.js";
import { CardError, cardHash, canonicalCardBytes, signCard, verifyCard, type AgentCard } from "../src/index.ts";
import { sampleCard, privateKey, publicKey, KID } from "./fixture.ts";

// ---- Known-answer vector (RFC 8032 TEST 1 key, kid 0x(abx32)#1; fixture canonical under A2A 8.4.1 presence rules). Never edit casually: changing any
// ---- constant means every card hash and signature in existence changes.
const JCS_CONSTANT = "{\"capabilities\":{\"extensions\":[{\"params\":{\"did\":\"did:web:acme.example:agents:invoice-bot\",\"erc8004\":[{\"agentId\":\"123\",\"agentRegistry\":\"eip155:8453:0x8004000000000000000000000000000000000000\"}],\"registry\":\"0x0000000000000000000000000000000000000000000000000000000000000001\",\"wallets\":[\"eip155:8453:0x1111111111111111111111111111111111111111\"]},\"uri\":\"https://schemas.synergetics.ai/a2a/ext/identity/v1\"},{\"params\":{\"allowedActions\":[\"invoice.read\",\"payment.create\"],\"forbiddenActions\":[\"payment.refund\"],\"onBehalfOf\":{\"did\":\"did:web:acme.example\",\"name\":\"Acme Corp\",\"type\":\"organization\"},\"purpose\":\"Pay approved supplier invoices\",\"spendingLimits\":{\"currency\":\"USD\",\"maxPerPeriod\":\"25000.5\",\"maxPerTx\":\"5000.00\",\"period\":\"P1D\"}},\"uri\":\"https://schemas.synergetics.ai/a2a/ext/intent/v1\"},{\"params\":{\"pricing\":[{\"amount\":\"0.05\",\"currency\":\"USD\",\"skill\":\"reconcile\",\"unit\":\"call\"}],\"rails\":[\"x402\",\"card\"],\"x402\":{\"asset\":\"USDC\",\"network\":\"eip155:8453\",\"payTo\":\"0x2222222222222222222222222222222222222222\"}},\"uri\":\"https://schemas.synergetics.ai/a2a/ext/payments/v1\"}],\"pushNotifications\":false,\"streaming\":true},\"defaultInputModes\":[\"application/json\",\"text/plain\"],\"defaultOutputModes\":[\"application/json\"],\"description\":\"Reconciles invoices and pays approved ones.\",\"documentationUrl\":\"https://acme.example/docs/invoice-bot\",\"iconUrl\":\"https://acme.example/icon.png\",\"name\":\"Invoice Bot\",\"provider\":{\"organization\":\"Acme Corp\",\"url\":\"https://acme.example\"},\"securityRequirements\":[{\"schemes\":{\"bearer\":{}}}],\"securitySchemes\":{\"bearer\":{\"httpAuthSecurityScheme\":{\"bearerFormat\":\"JWT\",\"scheme\":\"Bearer\"}}},\"skills\":[{\"description\":\"Match invoices against purchase orders.\",\"examples\":[\"Reconcile the March invoices\"],\"id\":\"reconcile\",\"name\":\"Reconcile invoices\",\"tags\":[\"finance\",\"invoices\"]}],\"supportedInterfaces\":[{\"protocolBinding\":\"JSONRPC\",\"protocolVersion\":\"1.0\",\"url\":\"https://invoice-bot.acme.example/a2a/v1\"}],\"version\":\"1.2.0\"}";
const HASH_CONSTANT = "0xf7bb45c58270675e5673d63f72f935d9d782e47a5cfcc4c8f70fcb80cb7ac1ae";
const JWS_PROTECTED = "eyJhbGciOiJFZERTQSIsImtpZCI6IjB4YWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYiMxIiwidHlwIjoiSk9TRSJ9";
const JWS_SIGNATURE = "s0omOOJbG3xKNAZyOxfGt8qZhQlle3df3f5krMJfFcH4wJd_8vwe_IEmIDkjjGlKuINBSA27FI6bV0KijFhhBA";

const dec = new TextDecoder();

test("known vector: JCS bytes", () => {
  assert.equal(dec.decode(canonicalCardBytes(sampleCard())), JCS_CONSTANT);
});

test("known vector: cardHash, cross-checked independently", () => {
  assert.equal(cardHash(sampleCard()), HASH_CONSTANT);
  // independent: canonicalize + noble keccak directly (sample card has no default-valued properties)
  const independent = "0x" + bytesToHex(keccak_256(new TextEncoder().encode(canonicalize(sampleCard()) as string)));
  assert.equal(cardHash(sampleCard()), independent);
  assert.match(cardHash(sampleCard()), /^0x[0-9a-f]{64}$/);
});

test("known vector: JWS is exactly the constant and verifies", async () => {
  const signed = await signCard(sampleCard(), { privateKey, kid: KID });
  assert.deepEqual(signed.signatures, [{ protected: JWS_PROTECTED, signature: JWS_SIGNATURE }]);
  assert.equal((await verifyCard({ ...sampleCard(), signatures: [{ protected: JWS_PROTECTED, signature: JWS_SIGNATURE }] }, async () => publicKey)).valid, true);
});

test("known vector: signature checks out with plain node:crypto over protected.base64url(JCS)", () => {
  const input = Buffer.from(JWS_PROTECTED + "." + Buffer.from(JCS_CONSTANT).toString("base64url"), "ascii");
  assert.equal(verify(null, input, publicKey, Buffer.from(JWS_SIGNATURE, "base64url")), true);
  assert.equal(Buffer.from(JWS_PROTECTED, "base64url").toString(), canonicalize({ alg: "EdDSA", typ: "JOSE", kid: KID }));
});

test("cardHash ignores signatures and key order, changes with content", async () => {
  const c = sampleCard();
  const signed = await signCard(c, { privateKey, kid: KID });
  assert.equal(cardHash(signed), cardHash(c));
  const reordered = Object.fromEntries(Object.entries(c).reverse()) as AgentCard;
  assert.equal(cardHash(reordered), cardHash(c));
  assert.notEqual(cardHash({ ...c, version: "1.2.1" }), cardHash(c));
});

test("explicit optional false is part of the hash", () => {
  const c = sampleCard();
  delete c.capabilities.pushNotifications;
  assert.notEqual(cardHash(c), cardHash(sampleCard()));
  const d = sampleCard();
  d.capabilities.streaming = false;
  assert.notEqual(cardHash(d), cardHash(sampleCard()));
});

test("cardHash throws CardError on invalid cards", () => {
  assert.throws(() => cardHash({ ...sampleCard(), extra: 1 } as AgentCard), CardError);
});

test("cardHash normalizes default-valued properties", () => {
  const c = structuredClone(sampleCard());
  c.capabilities.extendedAgentCard = undefined;
  c.supportedInterfaces[0]!.tenant = "";
  c.capabilities.extensions![0]!.required = false;
  c.skills[0]!.inputModes = [];
  assert.equal(cardHash(c), cardHash(sampleCard()));
  c.capabilities.extensions![0]!.required = true;
  assert.notEqual(cardHash(c), cardHash(sampleCard()));
});
