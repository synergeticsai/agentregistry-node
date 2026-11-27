import { test } from "node:test";
import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";
import canonicalize from "canonicalize";
import {
  signCard, verifyCard, canonicalCardBytes, cardHash, checkCard, withExtension, agentCardSchema, CardError, type AgentCard,
} from "../src/index.ts";
import { sampleCard, privateKey, publicKey, KID } from "./fixture.ts";

const OTHER_KID = "0x" + "cd".repeat(32) + "#9";
const KID2 = "0x" + "ef".repeat(32) + "#1";

const resolver = (kid: string) => Promise.resolve(kid === KID ? publicKey : null);
const dec = (s: string) => JSON.parse(Buffer.from(s, "base64url").toString("utf8"));

test("sign then verify", async () => {
  const signed = await signCard(sampleCard(), { privateKey, kid: KID });
  assert.equal(signed.signatures!.length, 1);
  assert.deepEqual(await verifyCard(signed, resolver), { valid: true, kid: KID });
});

test("protected header is exactly alg/typ/kid, JCS-encoded; signature is detached", async () => {
  const sig = (await signCard(sampleCard(), { privateKey, kid: KID })).signatures![0]!;
  assert.deepEqual(Object.keys(sig).sort(), ["protected", "signature"]);
  assert.equal(Buffer.from(sig.protected, "base64url").toString("utf8"), canonicalize({ alg: "EdDSA", typ: "JOSE", kid: KID }));
  assert.deepEqual(dec(sig.protected), { alg: "EdDSA", typ: "JOSE", kid: KID });
  assert.equal(Buffer.from(sig.signature, "base64url").length, 64);
});

test("tampering any field invalidates", async () => {
  const signed = await signCard(sampleCard(), { privateKey, kid: KID });
  const t1 = structuredClone(signed);
  t1.name = "Evil Bot";
  assert.equal((await verifyCard(t1, resolver)).valid, false);
  const t2 = structuredClone(signed);
  (t2.capabilities.extensions![1]!.params as any).spendingLimits.maxPerTx = "999999";
  assert.equal((await verifyCard(t2, resolver)).valid, false);
});

test("wrong kid / unknown key / wrong key", async () => {
  const signed = await signCard(sampleCard(), { privateKey, kid: OTHER_KID });
  const r = await verifyCard(signed, resolver);
  assert.equal(r.valid, false);
  assert.match(r.reason!, /key/i);
  // header kid swapped to a kid that resolves to a different key
  const good = await signCard(sampleCard(), { privateKey, kid: KID });
  const other = await webcrypto.subtle.generateKey("Ed25519", true, ["sign", "verify"]);
  assert.equal((await verifyCard(good, async () => other.publicKey)).valid, false);
});

test("resolveKey that throws does not make verifyCard throw", async () => {
  const signed = await signCard(sampleCard(), { privateKey, kid: KID });
  const r = await verifyCard(signed, async () => {
    throw new Error("boom");
  });
  assert.equal(r.valid, false);
});

test("no signatures, malformed signatures, bad header: never throws", async () => {
  assert.deepEqual((await verifyCard(sampleCard(), resolver)).valid, false);
  const signed = await signCard(sampleCard(), { privateKey, kid: KID });
  const good = signed.signatures![0]!;
  const b64 = (o: unknown) => Buffer.from(JSON.stringify(o)).toString("base64url");
  const variants: AgentCard["signatures"][] = [
    [{ protected: "!!!not-base64", signature: good.signature }],
    [{ protected: Buffer.from("not json").toString("base64url"), signature: good.signature }],
    [{ protected: b64([1]), signature: good.signature }],
    [{ protected: b64({ alg: "none", typ: "JOSE", kid: KID }), signature: good.signature }],
    [{ protected: b64({ alg: "HS256", typ: "JOSE", kid: KID }), signature: good.signature }],
    [{ protected: b64({ alg: "EdDSA", typ: "JOSE" }), signature: good.signature }],
    [{ protected: b64({ alg: "EdDSA", typ: "JOSE", kid: KID, crit: ["b64"], b64: false }), signature: good.signature }],
    [{ protected: b64({ alg: "EdDSA", typ: "JWT", kid: KID }), signature: good.signature }],
    [{ protected: good.protected, signature: "AAAA" }],
    [{ protected: good.protected, signature: "***" }],
    [{ protected: good.protected, signature: "" }],
  ];
  for (const signatures of variants) {
    const r = await verifyCard({ ...signed, signatures }, resolver);
    assert.equal(r.valid, false, JSON.stringify(signatures));
    assert.equal(typeof r.reason, "string");
  }
  const r = await verifyCard({ ...signed, signatures: [{ protected: 5, signature: 6 }] } as any, resolver);
  assert.equal(r.valid, false);
  assert.equal((await verifyCard({ nope: 1 } as any, resolver)).valid, false);
});

test("valid if any signature verifies (multi-signature, bad one first)", async () => {
  const signed = await signCard(sampleCard(), { privateKey, kid: KID });
  const bad = { protected: signed.signatures![0]!.protected, signature: Buffer.alloc(64).toString("base64url") };
  const multi = { ...signed, signatures: [bad, ...signed.signatures!] };
  assert.deepEqual(await verifyCard(multi, resolver), { valid: true, kid: KID });
});

test("signCard appends, keeping existing signatures valid", async () => {
  const a = await signCard(sampleCard(), { privateKey, kid: KID });
  const key2 = await webcrypto.subtle.generateKey("Ed25519", true, ["sign", "verify"]);
  const b = await signCard(a, { privateKey: key2.privateKey, kid: KID2 });
  assert.equal(b.signatures!.length, 2);
  assert.equal((await verifyCard(b, async (kid) => (kid === KID2 ? key2.publicKey : publicKey))).valid, true);
  assert.deepEqual(await verifyCard(b, resolver), { valid: true, kid: KID });
});

test("CryptoKey private key works and output equals KeyObject output (deterministic)", async () => {
  const pkcs8 = privateKey.export({ format: "der", type: "pkcs8" });
  const ck = await webcrypto.subtle.importKey("pkcs8", pkcs8, "Ed25519", false, ["sign"]);
  const a = await signCard(sampleCard(), { privateKey: ck, kid: KID });
  const b = await signCard(sampleCard(), { privateKey, kid: KID });
  assert.deepEqual(a, b);
});

test("object key order does not affect validity", async () => {
  const signed = await signCard(sampleCard(), { privateKey, kid: KID });
  const shuffle = (v: unknown): unknown =>
    Array.isArray(v)
      ? v.map(shuffle)
      : v && typeof v === "object"
        ? Object.fromEntries(Object.entries(v).reverse().map(([k, x]) => [k, shuffle(x)]))
        : v;
  assert.equal((await verifyCard(shuffle(signed) as AgentCard, resolver)).valid, true);
});

test("default-valued properties do not affect validity (both directions)", async () => {
  const signed = await signCard(sampleCard(), { privateKey, kid: KID });
  const padded = structuredClone(signed);
  padded.capabilities.extensions![0]!.required = false;
  padded.skills[0]!.inputModes = [];
  padded.supportedInterfaces[0]!.tenant = "";
  assert.equal((await verifyCard(padded, resolver)).valid, true);
  // signing a padded card yields the identical signature
  const p2 = structuredClone(sampleCard());
  p2.capabilities.extensions![0]!.required = false;
  p2.securityRequirements = [{ schemes: { bearer: { list: [] } } }];
  const again = await signCard(p2, { privateKey, kid: KID });
  assert.deepEqual(again.signatures, signed.signatures);
  // signCard returns the normalized card
  assert.equal("required" in again.capabilities.extensions![0]!, false);
});

test("explicit optional false (streaming) survives normalization and is covered by the signature", async () => {
  const c = sampleCard();
  c.capabilities.streaming = false;
  const signed = await signCard(c, { privateKey, kid: KID });
  assert.equal(signed.capabilities.streaming, false);
  assert.equal(signed.capabilities.pushNotifications, false);
  assert.equal((await verifyCard(signed, resolver)).valid, true);
  const stripped = structuredClone(signed);
  delete stripped.capabilities.streaming;
  assert.equal((await verifyCard(stripped, resolver)).valid, false);
  const flipped = structuredClone(signed);
  flipped.capabilities.streaming = true;
  assert.equal((await verifyCard(flipped, resolver)).valid, false);
});

test("__proto__ / constructor / prototype keys are rejected everywhere and cannot ride unsigned", async () => {
  const signed = await signCard(sampleCard(), { privateKey, kid: KID });
  const sj = JSON.stringify(signed);
  const cases: Record<string, string> = {
    identityParams: sj.replace('"registry":"0x00', '"__proto__":{"evil":true},"registry":"0x00'),
    skill: sj.replace('"id":"reconcile"', '"__proto__":{"admin":true},"id":"reconcile"'),
    securityScheme: sj.replace('"scheme":"Bearer"', '"scheme":"Bearer","__proto__":{"x":1}'),
    capabilities: sj.replace('"streaming":true', '"streaming":true,"__proto__":{"pushNotifications":true}'),
    constructorKey: sj.replace('"streaming":true', '"streaming":true,"constructor":1'),
    prototypeKey: sj.replace('"scheme":"Bearer"', '"scheme":"Bearer","prototype":{}'),
  };
  for (const [name, json] of Object.entries(cases)) {
    assert.notEqual(json, sj, name);
    const card = JSON.parse(json) as AgentCard;
    assert.equal(agentCardSchema.safeParse(card).success, false, name);
    assert.equal((await verifyCard(card, resolver)).valid, false, name);
    assert.throws(() => cardHash(card), CardError, name);
    assert.throws(() => canonicalCardBytes(card), CardError, name);
    await assert.rejects(signCard(card, { privateKey, kid: KID }), name);
  }
  // unknown extension params
  const s2 = await signCard(withExtension(sampleCard(), "https://example.com/ext/x/v1", { a: 1 }), { privateKey, kid: KID });
  const evil = JSON.parse(JSON.stringify(s2).replace('"params":{"a":1}', '"params":{"a":1,"__proto__":{"evil":true}}')) as AgentCard;
  assert.equal((await verifyCard(s2, resolver)).valid, true);
  assert.equal((await verifyCard(evil, resolver)).valid, false);
  assert.throws(() => cardHash(evil), CardError);
});

test("checkCard rejects what the schema rejects", () => {
  assert.equal(checkCard({ ...sampleCard(), extra: 1 }).ok, false);
  assert.equal(checkCard(sampleCard()).ok, true);
});

test("non-canonical signature encodings are rejected", async () => {
  const signed = await signCard(sampleCard(), { privateKey, kid: KID });
  const sig = signed.signatures![0]!;
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  let nonCanonical = 0;
  for (const ch of alphabet) {
    if (ch === sig.signature.at(-1)) continue;
    const r = await verifyCard({ ...signed, signatures: [{ ...sig, signature: sig.signature.slice(0, -1) + ch }] }, resolver);
    assert.equal(r.valid, false, ch);
    if (r.reason === "non_canonical_signature") nonCanonical++;
  }
  assert.ok(nonCanonical > 0, "altered last char decoding to the same bytes must be refused as non_canonical_signature");
  const lastP = sig.protected.at(-1)!;
  for (const ch of alphabet) {
    if (ch === lastP) continue;
    assert.equal((await verifyCard({ ...signed, signatures: [{ ...sig, protected: sig.protected.slice(0, -1) + ch }] }, resolver)).valid, false, ch);
  }
});

test("protected header: jku tolerated, typ optional, other keys rejected", async () => {
  const { sign } = await import("node:crypto");
  const card = sampleCard();
  const payload = Buffer.from(canonicalCardBytes(card)).toString("base64url");
  const mk = (hdr: object) => {
    const p = Buffer.from(JSON.stringify(hdr)).toString("base64url");
    return { protected: p, signature: sign(null, Buffer.from(p + "." + payload, "ascii"), privateKey).toString("base64url") };
  };
  const ok = async (hdr: object) => (await verifyCard({ ...card, signatures: [mk(hdr)] }, resolver)).valid;
  assert.equal(await ok({ alg: "EdDSA", typ: "JOSE", kid: KID }), true);
  assert.equal(await ok({ alg: "EdDSA", kid: KID }), true);
  assert.equal(await ok({ alg: "EdDSA", typ: "JOSE", kid: KID, jku: "https://evil.example/keys" }), true);
  assert.equal(await ok({ alg: "EdDSA", typ: "JWT", kid: KID }), false);
  assert.equal(await ok({ alg: "EdDSA", typ: "JOSE", kid: KID, jwk: { kty: "OKP" } }), false);
  assert.equal(await ok({ alg: "EdDSA", typ: "JOSE", kid: KID, x5u: "https://x" }), false);
});

test("signCard enforces the registry kid format", async () => {
  const good = "0x" + "ab".repeat(32);
  for (const kid of ["", "k#1", "0xabc123#1", good, good + "#0", "0x" + "AB".repeat(32) + "#1", good + "#01"]) {
    await assert.rejects(signCard(sampleCard(), { privateKey, kid }), kid);
  }
  await signCard(sampleCard(), { privateKey, kid: good + "#12" });
});

test("unsafe or non-finite JSON numbers are rejected", async () => {
  const c = withExtension(sampleCard(), "https://example.com/ext/n/v1", { a: 1 });
  const idx = c.capabilities.extensions!.length - 1;
  const set = (params: Record<string, number>) => {
    const x = structuredClone(c);
    x.capabilities.extensions![idx]!.params = params;
    return x;
  };
  const big = set({ a: 9007199254740993 });
  assert.equal(agentCardSchema.safeParse(big).success, false);
  await assert.rejects(signCard(big, { privateKey, kid: KID }));
  assert.throws(() => cardHash(big), CardError);
  for (const n of [1e21, Infinity, NaN]) assert.equal(agentCardSchema.safeParse(set({ a: n })).success, false, String(n));
  assert.equal(agentCardSchema.safeParse(set({ a: 9007199254740991, b: 2.5, c: 1e-7 })).success, true);
});

test("signCard rejects an invalid card", async () => {
  await assert.rejects(signCard({ ...sampleCard(), extra: 1 } as any, { privateKey, kid: KID }));
});

test("canonicalCardBytes excludes signatures", async () => {
  const signed = await signCard(sampleCard(), { privateKey, kid: KID });
  assert.deepEqual(canonicalCardBytes(signed), canonicalCardBytes(sampleCard()));
});
