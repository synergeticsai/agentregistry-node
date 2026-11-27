import { test } from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync, sign, type KeyObject } from "node:crypto";
import { gzipSync } from "node:zlib";
import { keccak_256 } from "@noble/hashes/sha3.js";
import { bytesToHex, utf8ToBytes } from "@noble/hashes/utils.js";
import {
  STATUS_LIST_MIN_BITS, credHashOf, decodeKyaAttestationData, decodeStatusList, encodeKyaAttestationData, statusBit, verifyKya,
  type KyaAttestation, type KyaContext,
} from "../src/index.ts";

type Hex = `0x${string}`;
const ISSUER = "did:web:registry.example:issuers:11111111-1111-4111-8111-111111111111";
const KID = `${ISSUER}#key-1`;
const OWNER = "did:web:registry.example:owners:22222222-2222-4222-8222-222222222222";
const LIST_URL = "https://registry.example/api/v1/status/11111111-1111-4111-8111-111111111111";
const ATTESTER: Hex = `0x${"aa".repeat(20)}`;
const OTHER_ISSUER: Hex = `0x${"bb".repeat(20)}`;
const AGENT_KEY: Hex = `0x${"0b".repeat(32)}`;
const SCHEMA: Hex = `0x${"5c".repeat(32)}`;
const NOW = 1_800_000_000;
const keccak = (s: string): Hex => `0x${bytesToHex(keccak_256(utf8ToBytes(s)))}`;
const iso = (sec: number) => new Date(sec * 1000).toISOString();

const issuerKey = generateKeyPairSync("ed25519");
const otherKey = generateKeyPairSync("ed25519");

const b64u = (v: string | Buffer) => Buffer.from(v).toString("base64url");
function jwt(payload: unknown, o: { key?: KeyObject; header?: Record<string, unknown> } = {}): string {
  const h = b64u(JSON.stringify(o.header ?? { alg: "EdDSA", typ: "vc+jwt", kid: KID }));
  const p = b64u(JSON.stringify(payload));
  return `${h}.${p}.${b64u(sign(null, Buffer.from(`${h}.${p}`), o.key ?? issuerKey.privateKey))}`;
}

/** A VC-JOSE-COSE (VCDM 2.0) payload: the credential object itself, plus the matching registered claims. */
function claims(o: { index?: number | string; nbf?: number; exp?: number; tier?: number; check?: string; sub?: string; iss?: string } = {}): Record<string, any> {
  const sub = o.sub ?? OWNER;
  const iss = o.iss ?? ISSUER;
  const nbf = o.nbf ?? NOW - 10;
  const exp = o.exp ?? NOW + 365 * 86400;
  return {
    "@context": ["https://www.w3.org/ns/credentials/v2"],
    id: "urn:uuid:33333333-3333-4333-8333-333333333333",
    type: ["VerifiableCredential", "KYACredential"],
    issuer: iss,
    validFrom: iso(nbf),
    validUntil: iso(exp),
    credentialSubject: { id: sub, tier: o.tier ?? 2, check: o.check ?? "KYB", provider: "manual" },
    credentialStatus: { type: "BitstringStatusListEntry", statusPurpose: "revocation", statusListIndex: String(o.index ?? 5), statusListCredential: LIST_URL },
    iss, sub, nbf, exp, iat: nbf, jti: "urn:uuid:33333333-3333-4333-8333-333333333333",
  };
}

function statusList(revoked: number[] = [], o: { key?: KeyObject; iss?: string; bits?: number; purpose?: string; raw?: string; exp?: number | null } = {}): string {
  const bits = new Uint8Array((o.bits ?? STATUS_LIST_MIN_BITS) / 8);
  for (const i of revoked) bits[i >> 3]! |= 0x80 >> (i & 7);
  const encodedList = o.raw ?? `u${gzipSync(bits).toString("base64url")}`;
  const iss = o.iss ?? ISSUER;
  const exp = o.exp === undefined ? NOW + 86400 : o.exp;
  return jwt({
    "@context": ["https://www.w3.org/ns/credentials/v2"], id: LIST_URL, type: ["VerifiableCredential", "BitstringStatusListCredential"], issuer: iss,
    validFrom: iso(NOW - 60), ...(exp !== null ? { validUntil: iso(exp) } : {}),
    credentialSubject: { id: `${LIST_URL}#list`, type: "BitstringStatusList", statusPurpose: o.purpose ?? "revocation", encodedList },
    iss, sub: LIST_URL, iat: NOW - 60, ...(exp !== null ? { exp } : {}),
  }, { key: o.key });
}

function attestationFor(cred: string, o: Partial<KyaAttestation> & { tier?: number; owner?: string; expiry?: bigint; agentKey?: Hex } = {}): KyaAttestation {
  const c = JSON.parse(Buffer.from(cred.split(".")[1]!, "base64url").toString());
  const { tier, owner, expiry, agentKey, ...rest } = o;
  return {
    uid: `0x${"77".repeat(32)}`, schema: SCHEMA, attester: ATTESTER, revocable: true,
    revocationTime: 0n, expirationTime: BigInt(c.exp ?? 0),
    data: encodeKyaAttestationData({ agentKey: agentKey ?? AGENT_KEY, ownerHash: keccak(owner ?? c.sub ?? OWNER), tier: tier ?? 2, credHash: credHashOf(cred), expiry: expiry ?? BigInt(c.exp ?? 0) }),
    ...rest,
  };
}

function ctx(o: Partial<KyaContext> & { list?: string; accredited?: boolean } = {}): KyaContext & { calls: { attester: string; tier: number }[] } {
  const calls: { attester: string; tier: number }[] = [];
  const { list, accredited, ...rest } = o;
  return {
    calls,
    now: NOW,
    resolveIssuerKey: async (kid) => (kid === KID ? issuerKey.publicKey : null),
    resolveIssuerAddresses: async (did) => (did === ISSUER ? [ATTESTER] : []),
    fetchStatusList: async (url) => { if (url !== LIST_URL) throw new Error("unknown list"); return list ?? statusList(); },
    isAccredited: async (attester, tier) => { calls.push({ attester, tier }); return accredited ?? true; },
    agentKey: AGENT_KEY,
    schemaUid: SCHEMA,
    ...rest,
  };
}
type AttOpts = Partial<KyaAttestation> & { tier?: number; owner?: string; expiry?: bigint; agentKey?: Hex };
const withAtt = (cred: string, o: Partial<KyaContext> & { list?: string; accredited?: boolean } = {}, a: AttOpts = {}) =>
  verifyKya(cred, { ...ctx(o), attestation: attestationFor(cred, a) });

test("a valid credential with its status list and a matching EAS attestation by the issuer verifies", async () => {
  const cred = jwt(claims());
  const c = ctx();
  const r = await verifyKya(cred, { ...c, attestation: attestationFor(cred) });
  assert.deepEqual(r.reasons, []);
  assert.equal(r.ok, true);
  assert.equal(r.credential!.issuer, ISSUER);
  assert.equal(r.credential!.subject, OWNER);
  assert.equal(r.credential!.tier, 2);
  assert.equal(r.credential!.check, "KYB");
  assert.equal(r.credential!.statusListIndex, 5);
  assert.equal(r.credential!.credHash, keccak(cred));
  assert.deepEqual(c.calls, [{ attester: ATTESTER, tier: 2 }]); // isAccredited at verification time, with the attester
});

test("R20: without an EAS attestation the credential is not valid (attestation_missing)", async () => {
  const cred = jwt(claims());
  const c = ctx();
  const r = await verifyKya(cred, c);
  assert.equal(r.ok, false);
  assert.deepEqual(r.reasons, ["attestation_missing"]);
  assert.deepEqual(c.calls, []); // nothing to check accreditation for
});

test("the attester must be one of the credential issuer's EVM addresses, and accredited now", async () => {
  const cred = jwt(claims());
  // an attestation by ANOTHER accredited issuer over this credential's data
  const r = await withAtt(cred, {}, { attester: OTHER_ISSUER });
  assert.equal(r.ok, false);
  assert.ok(r.reasons.includes("attester_mismatch"));
  const unresolved = await withAtt(cred, { resolveIssuerAddresses: async () => { throw new Error("did doc down"); } });
  assert.ok(unresolved.reasons.includes("attester_mismatch"));
  assert.equal((await withAtt(cred, {}, { attester: ATTESTER.toUpperCase().replace("0X", "0x") as Hex })).ok, true); // case-insensitive
  const notAccredited = await withAtt(cred, { accredited: false });
  assert.ok(notAccredited.reasons.includes("not_accredited"));
  const thrown = await withAtt(cred, { isAccredited: async () => { throw new Error("rpc down"); } });
  assert.equal(thrown.ok, false); // fails closed
  assert.ok(thrown.reasons.includes("accreditation_unavailable"));
});

test("with an attestation the schema uid is required (schema_unchecked)", async () => {
  const cred = jwt(claims());
  const r = await verifyKya(cred, { ...ctx({ schemaUid: undefined }), attestation: attestationFor(cred) });
  assert.equal(r.ok, false);
  assert.ok(r.reasons.includes("schema_unchecked"));
});

test("with an attestation the agent key is required (agent_unchecked) and must match", async () => {
  const cred = jwt(claims());
  const r = await verifyKya(cred, { ...ctx({ agentKey: undefined }), attestation: attestationFor(cred) });
  assert.equal(r.ok, false);
  assert.ok(r.reasons.includes("agent_unchecked"));
  assert.ok((await withAtt(cred, {}, { agentKey: `0x${"0c".repeat(32)}` })).reasons.includes("attestation_mismatch"));
});

test("a revoked status bit makes it invalid; other bits do not", async () => {
  const cred = jwt(claims({ index: 5 }));
  assert.equal((await withAtt(cred, { list: statusList([4, 6, 131071]) })).ok, true);
  const r = await withAtt(cred, { list: statusList([5]) });
  assert.equal(r.ok, false);
  assert.ok(r.reasons.includes("revoked"));
});

test("the attestation must be unrevoked, unexpired and match the credential", async () => {
  const cred = jwt(claims());
  const check = async (a: KyaAttestation, reason: string) => {
    const r = await verifyKya(cred, { ...ctx(), attestation: a });
    assert.equal(r.ok, false, reason);
    assert.ok(r.reasons.includes(reason), `${reason}: ${r.reasons.join(",")}`);
  };
  await check(attestationFor(cred, { revocationTime: BigInt(NOW - 5) }), "attestation_revoked");
  await check(attestationFor(cred, { expirationTime: BigInt(NOW - 5) }), "attestation_expired");
  await check(attestationFor(cred, { tier: 3 }), "attestation_mismatch");
  await check(attestationFor(cred, { owner: "did:web:someone.else" }), "attestation_mismatch");
  await check(attestationFor(cred, { expiry: 1n }), "attestation_mismatch");
  await check(attestationFor(cred, { schema: `0x${"5d".repeat(32)}` }), "attestation_mismatch");
  await check(attestationFor(cred, { revocable: false }), "attestation_mismatch");
  await check({ ...attestationFor(cred), data: attestationFor(jwt(claims({ index: 9 }))).data }, "attestation_mismatch"); // another credential's hash
  await check({ ...attestationFor(cred), data: "0x1234" }, "attestation_mismatch");
});

test("signature, key and header are checked", async () => {
  const forged = jwt(claims(), { key: otherKey.privateKey });
  assert.ok((await withAtt(forged)).reasons.includes("bad_signature"));
  const unknown = jwt(claims(), { header: { alg: "EdDSA", typ: "vc+jwt", kid: `${ISSUER}#key-9` } });
  assert.ok((await withAtt(unknown)).reasons.includes("unknown_key"));
  for (const header of [{ alg: "none", typ: "vc+jwt", kid: KID }, { alg: "EdDSA", typ: "JWT", kid: KID }, { alg: "EdDSA", typ: "vc+jwt", kid: KID, crit: ["x"], x: 1 }]) {
    assert.ok((await withAtt(jwt(claims(), { header }))).reasons.includes("bad_header"));
  }
  // a kid of another DID than iss
  const otherDid = jwt(claims(), { header: { alg: "EdDSA", typ: "vc+jwt", kid: "did:web:evil.example#key-1" } });
  assert.equal((await verifyKya(otherDid, { ...ctx(), resolveIssuerKey: async () => issuerKey.publicKey, attestation: attestationFor(otherDid) })).ok, false);
});

test("nbf and exp are enforced (with a small clock skew)", async () => {
  const future = jwt(claims({ nbf: NOW + 3600 }));
  assert.ok((await withAtt(future)).reasons.includes("not_yet_valid"));
  const expired = jwt(claims({ exp: NOW - 3600 }));
  assert.ok((await withAtt(expired)).reasons.includes("expired"));
  const skew = jwt(claims({ nbf: NOW + 30 }));
  assert.equal((await withAtt(skew)).ok, true);
});

test("the status list must be the issuer's own, signed, unexpired, revocation-purpose and large enough", async () => {
  const cred = jwt(claims());
  const bad = async (o: Partial<KyaContext> & { list?: string }, reason: string) => {
    const r = await withAtt(cred, o);
    assert.equal(r.ok, false);
    assert.ok(r.reasons.includes(reason), `${reason}: ${r.reasons.join(",")}`);
  };
  await bad({ list: statusList([], { key: otherKey.privateKey }) }, "status_list_invalid");
  await bad({ list: statusList([], { iss: "did:web:other.example" }) }, "status_list_invalid");
  await bad({ list: statusList([], { purpose: "suspension" }) }, "status_list_invalid");
  await bad({ list: statusList([], { bits: 1024 }) }, "status_list_invalid");
  await bad({ list: statusList([], { raw: gzipSync(Buffer.alloc(16384)).toString("base64url") }) }, "status_list_invalid"); // no multibase "u"
  await bad({ list: statusList([], { exp: NOW - 3600 }) }, "status_list_expired"); // a replayed old list
  await bad({ list: statusList([], { exp: null }) }, "status_list_invalid"); // a list that never expires is refused
  await bad({ fetchStatusList: async () => { throw new Error("offline"); } }, "status_list_unavailable");
  const out = jwt(claims({ index: STATUS_LIST_MIN_BITS }));
  assert.equal((await withAtt(out)).ok, false);
});

test("claims must be a VCDM 2.0 KYA credential whose registered claims agree with it", async () => {
  const base = claims();
  const variants: Record<string, any>[] = [
    claims({ tier: 1 }), claims({ tier: 5 }), claims({ check: "AML" }),
    { ...base, type: ["VerifiableCredential"] },
    { ...base, "@context": ["https://www.w3.org/2018/credentials/v1"] },
    { ...base, credentialSubject: { ...base.credentialSubject, id: "did:web:x" } },
    { ...base, credentialStatus: undefined },
    { ...base, issuer: "did:web:other.example" },
    { ...base, validUntil: iso(NOW + 10) }, // exp says otherwise
    { ...base, validFrom: iso(NOW - 99_999) },
    { iss: ISSUER, sub: OWNER, nbf: NOW, exp: NOW + 100, vc: { ...base, iss: undefined } }, // the VC-JWT 1.1 `vc` wrapper is not accepted
  ];
  for (const v of variants) {
    const cred = jwt(v);
    const r = await verifyKya(cred, { ...ctx(), attestation: attestationFor(cred) });
    assert.equal(r.ok, false);
    assert.ok(r.reasons.includes("bad_claims"), `${JSON.stringify(v).slice(0, 80)}: ${r.reasons.join(",")}`);
  }
  // issuer as an object with id is fine (VCDM 2.0)
  const objIssuer = jwt({ ...base, issuer: { id: ISSUER } });
  assert.equal((await withAtt(objIssuer)).ok, true);
});

test("never throws on malformed input", async () => {
  for (const junk of ["", "a.b", "a.b.c", "....", `${b64u("{")}.${b64u("{}")}.x`, null as unknown as string, 42 as unknown as string]) {
    const r = await verifyKya(junk, ctx());
    assert.equal(r.ok, false);
    assert.ok(r.reasons.length > 0);
  }
  const cred = jwt(claims());
  assert.equal((await verifyKya(cred, { ...ctx(), resolveIssuerKey: async () => { throw new Error("x"); } })).ok, false);
});

test("helpers: status list decoding, bit order, attestation data round trip", async () => {
  const bits = new Uint8Array(16384);
  bits[0] = 0b1000_0001;
  const decoded = await decodeStatusList(`u${gzipSync(bits).toString("base64url")}`);
  assert.equal(decoded.length, 16384);
  assert.equal(statusBit(decoded, 0), 1);
  assert.equal(statusBit(decoded, 1), 0);
  assert.equal(statusBit(decoded, 7), 1);
  await assert.rejects(decodeStatusList("not-multibase"));
  const data = encodeKyaAttestationData({ agentKey: AGENT_KEY, ownerHash: keccak(OWNER), tier: 2, credHash: keccak("x"), expiry: 123n });
  assert.equal(data.length, 2 + 160 * 2);
  assert.deepEqual(decodeKyaAttestationData(data), { agentKey: AGENT_KEY, ownerHash: keccak(OWNER), tier: 2, credHash: keccak("x"), expiry: 123n });
  assert.equal(decodeKyaAttestationData("0x00"), null);
});
