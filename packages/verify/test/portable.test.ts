// B1 (P5): @ar/card and @ar/verify must run in browsers. Three checks:
//  1. their source has no runtime Node import (type-only imports are erased and allowed);
//  2. esbuild bundles both for `platform: "browser"` with no Node built-in reached;
//  3. the browser bundles verify a card and the KYA status-list path in a child process with `Buffer` deleted and every
//     Node built-in import refused (test/browser-env.mjs), using WebCrypto keys only.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { generateKeyPairSync, sign, type KeyObject } from "node:crypto";
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { gzipSync } from "node:zlib";
import { build, type Plugin } from "esbuild";
import { EXT, cardHash, signCard, withExtension, type AgentCard } from "@ar/card";
import { AgentStatus, SparseMerkleTree, ZERO, agentKey, agentValueHash, branchValueHash } from "@ar/merkle";
import { STATUS_LIST_MIN_BITS, credHashOf, decodeStatusList, encodeKyaAttestationData } from "../src/index.ts";

const ROOT = resolve(import.meta.dirname, "../../..");
const SRC = { card: join(ROOT, "packages/card/src"), verify: join(ROOT, "packages/verify/src"), merkle: join(ROOT, "packages/merkle/src") };
const MAX_LIST_BYTES = 16 * 1024 * 1024;

/** Bundle from SOURCE (what the frontend vendors), refusing every Node built-in. */
async function browserBundle(entry: string): Promise<{ code: string; nodeImports: string[] }> {
  const nodeImports: string[] = [];
  const plugin: Plugin = {
    name: "ar-source-and-no-node",
    setup(b) {
      b.onResolve({ filter: /^@ar\/(card|merkle)$/ }, (a) => ({ path: join(a.path === "@ar/card" ? SRC.card : SRC.merkle, "index.ts") }));
      b.onResolve({ filter: /^node:|^(assert|buffer|child_process|crypto|events|fs|http|https|module|net|os|path|stream|string_decoder|tls|url|util|worker_threads|zlib)(\/.*)?$/ }, (a) => {
        nodeImports.push(`${a.path} (from ${a.importer})`);
        return { path: a.path, external: true };
      });
    },
  };
  const r = await build({ entryPoints: [entry], bundle: true, platform: "browser", format: "esm", target: "es2022", write: false, plugins: [plugin], logLevel: "silent" });
  return { code: r.outputFiles[0]!.text, nodeImports };
}

test("card and verify sources have no runtime Node import or Buffer use", () => {
  for (const dir of [SRC.card, SRC.verify]) {
    for (const f of readdirSync(dir).filter((n) => n.endsWith(".ts"))) {
      const text = readFileSync(join(dir, f), "utf8");
      for (const line of text.split("\n")) {
        if (/\bfrom\s+["']node:/.test(line) || /\bimport\(\s*["']node:/.test(line) || /\brequire\(/.test(line)) {
          assert.match(line, /^\s*import\s+type\s/, `${f}: runtime Node import: ${line.trim()}`);
        }
      }
      const use = /\bBuffer\s*[.(]|:\s*Buffer\b/.exec(text);
      assert.equal(use, null, `${f} uses Buffer: ${use?.[0]}`);
    }
  }
});

test("esbuild bundles @ar/card and @ar/verify for the browser without any Node built-in", async () => {
  for (const pkg of ["card", "verify"] as const) {
    const { code, nodeImports } = await browserBundle(join(SRC[pkg], "index.ts"));
    assert.deepEqual(nodeImports, [], `@ar/${pkg} reaches Node built-ins`);
    const hit = /\bBuffer\.from\b|\bnode:zlib\b|\bgunzipSync\b/.exec(code);
    assert.equal(hit, null, `@ar/${pkg} bundle mentions a Node API: ${hit?.[0]}`);
  }
});

test("status list larger than MAX_LIST_BYTES is refused; exactly the cap still decodes", async () => {
  const enc = (n: number) => `u${gzipSync(new Uint8Array(n)).toString("base64url")}`;
  await assert.rejects(decodeStatusList(enc(MAX_LIST_BYTES + 1)), /status_list_too_large/);
  assert.equal((await decodeStatusList(enc(MAX_LIST_BYTES))).length, MAX_LIST_BYTES);
  await assert.rejects(decodeStatusList("u" + "A".repeat(40)), /status_list/); // not gzip
  await assert.rejects(decodeStatusList("not-multibase"), /multibase/);
});

test("m2: fail-closed differences from the old gunzipSync path are pinned (multi-member, trailing bytes, non-canonical base64url)", async () => {
  const bits = new Uint8Array(STATUS_LIST_MIN_BITS / 8);
  const one = gzipSync(bits);
  const ok = `u${one.toString("base64url")}`;
  assert.equal((await decodeStatusList(ok)).length, bits.length, "a single gzip member decodes");
  // two gzip members: Node's gunzipSync concatenated them; DecompressionStream (and every browser) refuses
  await assert.rejects(decodeStatusList(`u${Buffer.concat([one, gzipSync(bits)]).toString("base64url")}`), /status_list/);
  // a member followed by zero bytes
  await assert.rejects(decodeStatusList(`u${Buffer.concat([one, Buffer.alloc(4)]).toString("base64url")}`), /status_list/);
  // base64url that Buffer decoded leniently: a 4n+1 tail, and non-zero unused trailing bits
  await assert.rejects(decodeStatusList(`${ok}A`), /multibase/);
  const body = ok.slice(1);
  if (body.length % 4 !== 0) {
    const last = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_".indexOf(body.at(-1)!);
    const respelled = `u${body.slice(0, -1)}${"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"[last | 1]}`;
    if (respelled !== ok) await assert.rejects(decodeStatusList(respelled), /multibase/);
  }
});

// ---- browser-env run ------------------------------------------------------------------------------------------------

type Hex = `0x${string}`;
const ISSUER = "did:web:registry.example:issuers:11111111-1111-4111-8111-111111111111";
const KID = `${ISSUER}#key-1`;
const OWNER = "did:web:registry.example:owners:22222222-2222-4222-8222-222222222222";
const LIST_URL = "https://registry.example/api/v1/status/11111111-1111-4111-8111-111111111111";
const ATTESTER: Hex = `0x${"aa".repeat(20)}`;
const AGENT_KEY: Hex = `0x${"0b".repeat(32)}`;
const SCHEMA: Hex = `0x${"5c".repeat(32)}`;
const NOW = 1_800_000_000;
const iso = (sec: number) => new Date(sec * 1000).toISOString();
const b64u = (v: string | Buffer) => Buffer.from(v).toString("base64url");
const issuerKey = generateKeyPairSync("ed25519");
const cardKey = generateKeyPairSync("ed25519");
const CARD_KID = `0x${"cd".repeat(32)}#1`;

function jwt(payload: unknown, key: KeyObject = issuerKey.privateKey): string {
  const h = b64u(JSON.stringify({ alg: "EdDSA", typ: "vc+jwt", kid: KID }));
  const p = b64u(JSON.stringify(payload));
  return `${h}.${p}.${b64u(sign(null, Buffer.from(`${h}.${p}`), key))}`;
}
function statusList(o: { revoked?: number[]; bytes?: number } = {}): string {
  const bits = new Uint8Array(o.bytes ?? STATUS_LIST_MIN_BITS / 8);
  for (const i of o.revoked ?? []) bits[i >> 3]! |= 0x80 >> (i & 7);
  return jwt({
    "@context": ["https://www.w3.org/ns/credentials/v2"], id: LIST_URL, type: ["VerifiableCredential", "BitstringStatusListCredential"], issuer: ISSUER,
    validFrom: iso(NOW - 60), validUntil: iso(NOW + 86400),
    credentialSubject: { id: `${LIST_URL}#list`, type: "BitstringStatusList", statusPurpose: "revocation", encodedList: `u${gzipSync(bits).toString("base64url")}` },
    iss: ISSUER, sub: LIST_URL, iat: NOW - 60, exp: NOW + 86400,
  });
}

test("browser env (no Buffer, Node built-ins refused, WebCrypto keys): card signature, proven agent and KYA status-list path verify", async () => {
  const exp = NOW + 365 * 86400;
  const cred = jwt({
    "@context": ["https://www.w3.org/ns/credentials/v2"], id: "urn:uuid:33333333-3333-4333-8333-333333333333", type: ["VerifiableCredential", "KYACredential"],
    issuer: ISSUER, validFrom: iso(NOW - 10), validUntil: iso(exp),
    credentialSubject: { id: OWNER, tier: 2, check: "KYB", provider: "manual" },
    credentialStatus: { type: "BitstringStatusListEntry", statusPurpose: "revocation", statusListIndex: "5", statusListCredential: LIST_URL },
    iss: ISSUER, sub: OWNER, nbf: NOW - 10, exp, iat: NOW - 10,
  });
  const { keccak_256 } = await import("@noble/hashes/sha3.js");
  const { bytesToHex, utf8ToBytes } = await import("@noble/hashes/utils.js");
  const att = {
    uid: `0x${"77".repeat(32)}`, schema: SCHEMA, attester: ATTESTER, revocable: true, revocationTime: "0", expirationTime: String(exp),
    data: encodeKyaAttestationData({ agentKey: AGENT_KEY, ownerHash: `0x${bytesToHex(keccak_256(utf8ToBytes(OWNER)))}`, tier: 2, credHash: credHashOf(cred), expiry: BigInt(exp) }),
  };
  const card = await signCard({
    name: "Portable Bot", description: "Checked in a browser.", version: "1.0.0",
    supportedInterfaces: [{ url: "https://bot.example/a2a", protocolBinding: "JSONRPC", protocolVersion: "1.0" }],
    capabilities: {}, defaultInputModes: ["text/plain"], defaultOutputModes: ["text/plain"], skills: [],
  } as never, { privateKey: cardKey.privateKey, kid: CARD_KID });
  // a proven agent (m3): a real card, branch and root-tree proof, the P5 proof-viewer path (verifyAgentResult)
  const REG: Hex = `0x${"cd".repeat(32)}`;
  const DID = "did:web:bot.example:agents:portable";
  const proven = await signCard(withExtension({
    name: "Proven Bot", description: "Anchored and checked in a browser.", version: "1",
    supportedInterfaces: [{ url: "https://bot.example/a2a", protocolBinding: "JSONRPC", protocolVersion: "1.0" }],
    capabilities: {}, defaultInputModes: ["text/plain"], defaultOutputModes: ["text/plain"], skills: [],
  } as AgentCard, EXT.identity, { did: DID, registry: REG, erc8004: [], wallets: [] }), { privateKey: cardKey.privateKey, kid: CARD_KID });
  const leafKey = agentKey(REG, DID);
  const valueHash = agentValueHash({ cardHash: cardHash(proven), tier: 1, status: AgentStatus.Listed, kyaCredHash: ZERO, updatedEpoch: 5n });
  const branch = new SparseMerkleTree();
  branch.set(leafKey, valueHash);
  for (let i = 1; i <= 10; i++) branch.set(`0x${(i * 7919).toString(16).padStart(64, "0")}` as Hex, `0x${i.toString(16).padStart(64, "0")}` as Hex);
  const rootTree = new SparseMerkleTree();
  rootTree.set(REG, branchValueHash(branch.root, BigInt(branch.size), 7n));
  const bp = branch.prove(leafKey);
  const rp = rootTree.prove(REG);
  const agentView = {
    trustLevel: 1, card: proven,
    proof: {
      epoch: "7", root: rootTree.root, registryId: REG, key: leafKey, valueHash,
      branchProof: { bitmap: bp.bitmap.toString(), siblings: bp.siblings }, branchRoot: branch.root, leafCount: String(branch.size),
      rootProof: { bitmap: rp.bitmap.toString(), siblings: rp.siblings },
      anchor: { chainId: 84532, contract: `0x${"11".repeat(20)}`, txHash: null },
      leaf: { status: "listed", kyaCredHash: ZERO, updatedEpoch: "5" },
    },
  };
  const fixture = {
    agentView, did: DID, reg: REG, root: rootTree.root,
    cred, att, card, cardKid: CARD_KID, kid: KID, agentKey: AGENT_KEY, schema: SCHEMA, attester: ATTESTER, now: NOW,
    issuerJwk: issuerKey.publicKey.export({ format: "jwk" }), cardJwk: cardKey.publicKey.export({ format: "jwk" }),
    list: statusList(), revokedList: statusList({ revoked: [5] }), hugeList: statusList({ bytes: MAX_LIST_BYTES + 1 }),
  };

  const dir = mkdtempSync(join(tmpdir(), "ar-portable-"));
  try {
    writeFileSync(join(dir, "card.mjs"), (await browserBundle(join(SRC.card, "index.ts"))).code);
    writeFileSync(join(dir, "verify.mjs"), (await browserBundle(join(SRC.verify, "index.ts"))).code);
    writeFileSync(join(dir, "run.mjs"), `
const F = ${JSON.stringify(fixture)};
const env = { buffer: typeof Buffer, zlib: await import("node:zlib").then(() => "loaded", () => "refused") };
const C = await import("./card.mjs");
const V = await import("./verify.mjs");
const imp = (jwk) => crypto.subtle.importKey("jwk", jwk, { name: "Ed25519" }, false, ["verify"]);
const issuerPub = await imp(F.issuerJwk);
const cardPub = await imp(F.cardJwk);
const ctx = (list) => ({
  now: F.now, agentKey: F.agentKey, schemaUid: F.schema,
  attestation: { ...F.att, revocationTime: BigInt(F.att.revocationTime), expirationTime: BigInt(F.att.expirationTime) },
  resolveIssuerKey: async (kid) => (kid === F.kid ? issuerPub : null),
  resolveIssuerAddresses: async () => [F.attester],
  fetchStatusList: async () => list,
  isAccredited: async () => true,
});
const strip = (r) => ({ ok: r.ok, reasons: r.reasons });
const bytes = new Uint8Array([0, 1, 2, 250, 251, 252, 253, 254, 255]);
const out = {
  env,
  card: await C.verifyCard(F.card, async (kid) => (kid === F.cardKid ? cardPub : null)),
  tampered: (await C.verifyCard({ ...F.card, name: "Other" }, async () => cardPub)).valid,
  b64: C.b64urlEncode(bytes) + ":" + Array.from(C.b64urlDecode(C.b64urlEncode(bytes))).join(","),
  kya: strip(await V.verifyKya(F.cred, ctx(F.list))),
  revoked: strip(await V.verifyKya(F.cred, ctx(F.revokedList))),
  huge: strip(await V.verifyKya(F.cred, ctx(F.hugeList))),
};
const proofCtx = (root) => ({
  requestedAgentId: F.did, registryId: F.reg,
  rootAt: async (e) => (e === 7n ? root : "0x" + "00".repeat(32)),
  isInvalidated: async () => false,
  isRegistryActive: async () => true,
  resolveKey: async (kid) => (kid === F.cardKid ? cardPub : null),
});
const agent = await V.verifyAgentResult(F.agentView, proofCtx(F.root));
out.agent = { ok: agent.ok, checks: agent.checks, reasons: agent.reasons, status: agent.proven?.status };
const wrongRoot = await V.verifyAgentResult(F.agentView, proofCtx("0x" + "ee".repeat(32)));
out.wrongRoot = { ok: wrongRoot.ok, anchored: wrongRoot.checks.anchored };
console.log(JSON.stringify(out));
`);
    const preload = pathToFileURL(join(import.meta.dirname, "browser-env.mjs")).href;
    const r = spawnSync(process.execPath, ["--import", preload, join(dir, "run.mjs")], { encoding: "utf8", timeout: 60_000 });
    assert.equal(r.status, 0, r.stderr);
    const out = JSON.parse(r.stdout.trim().split("\n").at(-1)!);
    assert.deepEqual(out.env, { buffer: "undefined", zlib: "refused" }, "the child must look like a browser");
    assert.deepEqual(out.card, { valid: true, kid: CARD_KID });
    assert.deepEqual(out.agent, {
      ok: true, reasons: [], status: "listed",
      checks: { cardSignature: true, keyBinding: true, branchProof: true, rootProof: true, anchored: true, registryActive: true },
    }, "verifyAgentResult with a real merkle proof runs in the browser env");
    assert.deepEqual(out.wrongRoot, { ok: false, anchored: false });
    assert.equal(out.tampered, false);
    assert.equal(out.b64, "AAEC-vv8_f7_:0,1,2,250,251,252,253,254,255");
    assert.deepEqual(out.kya, { ok: true, reasons: [] });
    assert.deepEqual(out.revoked, { ok: false, reasons: ["revoked"] });
    assert.deepEqual(out.huge, { ok: false, reasons: ["status_list_invalid"] });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
