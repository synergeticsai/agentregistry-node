import { after, test } from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { Address, Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { SparseMerkleTree, ZERO, branchValueHash } from "@ar/merkle";
import { signAnswer, type Answer } from "@ar/verify/internal";
import { openStore } from "../src/store.js";
import { admit, judge, type FaultView, type OwnTree } from "../src/watcher/challenge.js";
import { HELD_KIND, SAMPLE_KIND, absentSibling, type StoredSample } from "../src/watcher/sampler.js";
import { HOLD_MS, reportOnce } from "../src/watcher/reporter.js";

/**
 * P4 Task 15 fix round 1, the pure parts: the judge's predicate table (M1), the absent-key probe's shape (I3) and the
 * reporter holding an invalid sample until its challenge is final (M4).
 */

const dirs: string[] = [];
const tmp = () => { const d = mkdtempSync(join(tmpdir(), "ar-node-wunits-")); dirs.push(d); return d; };
after(() => { for (const d of dirs) { try { rmSync(d, { recursive: true, force: true }); } catch { /* Windows */ } } });
const rand32 = (): Hex => `0x${randomBytes(32).toString("hex")}`;
const silent = { debug() {}, info() {}, warn() {}, error() {} };

// ------------------------------------------------------------------------------------------------ judge (M1)

const KEY = `0x${"11".repeat(32)}` as Hex;
const domain = { chainId: 31337, faultVerifier: `0x${"fe".repeat(20)}` as Address };
const EPOCH = 7n;
const R1 = `0x${"a1".repeat(32)}` as Hex; // in the epoch
const R2 = `0x${"a2".repeat(32)}` as Hex; // not in the epoch (R13)
const K1 = `0x${"b1".repeat(32)}` as Hex; // present under R1
const K2 = `0x${"b2".repeat(32)}` as Hex; // absent under R1
const V1 = `0x${"c1".repeat(32)}` as Hex;

const branch = new SparseMerkleTree();
branch.set(K1, V1);
const rootTree = new SparseMerkleTree();
rootTree.set(R1, branchValueHash(branch.root, 1n, EPOCH));
const ROOT = rootTree.root;
const tree = (o: Partial<OwnTree> = {}): OwnTree => ({ epoch: EPOCH, root: ROOT, rootTree, branch: (r) => (r === R1 ? branch : null), ...o });
const view = (o: Partial<FaultView> = {}): FaultView => ({
  signer: privateKeyToAccount(KEY).address, digest: rand32(), operator: `0x${"0b".repeat(20)}` as Address, retiredAt: 0n,
  anchor: { root: ROOT, postedAt: 100n }, invalidated: false, latestEpoch: EPOCH, maxFaultAge: 10n, processed: false, paused: false,
  tree: tree(), ...o,
});
const ans = (o: Partial<Answer> = {}): Answer => ({
  key: K1, registryId: R1, present: true, valueHash: V1, epoch: EPOCH, root: ROOT, drandRound: 5n, requestId: rand32(), ...o,
});
const verdict = async (a: Answer, v: FaultView = view()) => {
  const j = judge(a, await signAnswer(a, domain, KEY), v);
  return "inadmissible" in j ? `inadmissible:${j.inadmissible}` : `${j.fault ? "fault" : "honest"}:${j.reason}`;
};

test("judge: the §8.6 predicate with the registry-absent rule (R13), against the own tree only", async () => {
  assert.equal(await verdict(ans()), "honest:honest");
  assert.equal(await verdict(ans({ valueHash: rand32() })), "fault:value_mismatch");
  assert.equal(await verdict(ans({ valueHash: ZERO })), "fault:value_mismatch", "present with a zero valueHash is false");
  assert.equal(await verdict(ans({ present: false, valueHash: ZERO })), "fault:absent_but_present");
  assert.equal(await verdict(ans({ key: K2, present: false, valueHash: ZERO })), "honest:honest");
  assert.equal(await verdict(ans({ key: K2, present: true, valueHash: rand32() })), "fault:value_mismatch", "present for an absent key");
  assert.equal(await verdict(ans({ registryId: R2, key: K2, present: true, valueHash: rand32() })), "fault:registry_absent");
  assert.equal(await verdict(ans({ registryId: R2, key: K2, present: false, valueHash: ZERO })), "honest:honest");
  // a root never anchored for the epoch: a fault without any proof, also without an own tree
  assert.equal(await verdict(ans({ root: rand32() }), view({ tree: null })), "fault:root_mismatch");
  // no own tree of the epoch, or one that is not the anchored one: nothing provable
  assert.equal(await verdict(ans({ valueHash: rand32() }), view({ tree: null })), "inadmissible:no_own_tree");
  assert.equal(await verdict(ans({ valueHash: rand32() }), view({ tree: tree({ epoch: EPOCH + 1n }) })), "inadmissible:no_own_tree");
  const other = new SparseMerkleTree();
  other.set(R1, rand32());
  assert.equal(await verdict(ans({ valueHash: rand32() }), view({ tree: tree({ root: other.root, rootTree: other }) })), "inadmissible:own_tree_mismatch");
  // a branch the root tree does not commit to: its proofs do not verify
  const forged = new SparseMerkleTree();
  forged.set(K1, rand32());
  assert.equal(await verdict(ans({ valueHash: rand32() }), view({ tree: tree({ branch: (r) => (r === R1 ? forged : null) }) })), "inadmissible:own_proof_invalid");
});

test("admit: FaultVerifier._admit in its order; a pause is not a reason to give a fault up", async () => {
  const a = ans({ valueHash: rand32() });
  const sig = await signAnswer(a, domain, KEY);
  assert.equal(admit(a, sig, view()), null);
  assert.equal(admit(a, sig, view({ paused: true })), null, "paused: wait, never refuse (I2)");
  assert.equal(admit(a, sig, view({ signer: null })), "bad_signature");
  const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
  const high = (N - BigInt(`0x${sig.slice(66, 130)}`)).toString(16).padStart(64, "0");
  assert.equal(admit(a, `${sig.slice(0, 66)}${high}${sig.slice(130)}` as Hex, view()), "bad_signature", "a high s is not canonical");
  assert.equal(admit(a, `${sig.slice(0, 130)}00` as Hex, view()), "bad_signature", "v must be 27 or 28");
  assert.equal(admit(a, sig, view({ operator: `0x${"00".repeat(20)}` as Address })), "unbound_signer");
  assert.equal(admit(a, sig, view({ retiredAt: 99n })), "retired_signer", "retired before the epoch was anchored");
  assert.equal(admit(a, sig, view({ retiredAt: 100n })), null, "retired at or after the anchoring: still answerable");
  assert.equal(admit(a, sig, view({ processed: true })), "processed");
  assert.equal(admit(a, sig, view({ anchor: { root: ZERO, postedAt: 0n } })), "unanchored");
  assert.equal(admit(a, sig, view({ invalidated: true })), "invalidated");
  assert.equal(admit(a, sig, view({ latestEpoch: EPOCH + 11n })), "too_old");
  assert.equal(admit(a, sig, view({ latestEpoch: EPOCH + 10n })), null);
  assert.equal(admit(a, sig, view({ latestEpoch: EPOCH - 1n })), "too_old", "an epoch above the latest");
});

// ------------------------------------------------------------------------------------------------ absent probes (I3)

test("absent-key probes look like real agent ids: same shape, no marker", () => {
  const MARKERS = /absent|watch|invalid|probe|test/i;
  const uuid = "did:web:app.example.org:agents:3f1c9a52-7d4e-4b8a-9c21-5e6f7a8b9c0d";
  const scoped = "did:web:app.example.org:registries:acme-tools:Ab3_x-9Z";
  const domainDid = "did:web:weather.acme.io";
  const deep = "did:web:acme.io:bots:alpha:7f3a09";
  for (let i = 0; i < 50; i++) {
    const u = absentSibling(uuid);
    assert.match(u, /^did:web:app\.example\.org:agents:[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/, "a fresh v4 uuid in the same place");
    assert.notEqual(u, uuid);
    const s = absentSibling(scoped);
    assert.ok(s.startsWith("did:web:app.example.org:registries:acme-tools:") && s !== scoped, s);
    const seg = s.split(":").at(-1)!;
    assert.equal(seg.length, 8);
    assert.match(seg, /^[A-Z][a-z][0-9]_[a-z]-[0-9][A-Z]$/, "the same character class at every position");
    const d = absentSibling(domainDid);
    assert.match(d, /^did:web:[a-z]{7}\.acme\.io$/, "a domain DID: its first label changes");
    assert.notEqual(d, domainDid);
    const h = absentSibling(deep);
    assert.match(h, /^did:web:acme\.io:bots:alpha:[0-9a-f]{6}$/, "a hex segment stays hex");
    for (const x of [u, s, d, h]) assert.doesNotMatch(x.replace(/^did:web:(app\.example\.org|acme\.io|[a-z]+\.acme\.io)/, ""), MARKERS);
  }
});

// ------------------------------------------------------------------------------------------------ reporter hold (M4)

test("an invalid sample is reported once its challenge is final, with the hash read at report time", async () => {
  const store = openStore(tmp());
  const posts: { epoch: string; samples: { requestId: Hex; verdict: string; challengeTx?: Hex }[] }[] = [];
  let now = 1_000_000_000;
  const ctx = { api: { post: async <T>(_p: string, body: unknown) => { posts.push(body as never); return {} as T; } }, store, txStore: store.txs, log: silent, now: () => now };
  const signer = `0x${"5".repeat(40)}` as Address;
  /** the challenge row of a digest: its requestId is the digest here (one request per answer) */
  const mkRow = (digest: Hex, status: "queued" | "sent" | "mined" | "refused", reason: string | null = null, hash: Hex | null = null) => store.putChallenge({
    digest, signer, operator: `0x${"6".repeat(40)}` as Address, epoch: 4n, requestId: digest, data: "0x", status, reason, hash, at: new Date(now), attempt: 0, tries: 0, nextAt: new Date(now),
  });
  const held = (digest: Hex, at = now): StoredSample => {
    const s: StoredSample = { operator: `0x${"6".repeat(40)}`, requestId: digest, round: "9", verdict: "invalid", latencyMs: 3, epoch: "4", reason: "value_mismatch", digest, signer, challenge: "pending" };
    store.addSample(HELD_KIND, s, new Date(at));
    return s;
  };
  const sentOf = (d: Hex) => posts.flatMap((p) => p.samples).filter((x) => x.requestId === d);

  // 1. in flight: held back, nothing reported
  const d1 = rand32();
  mkRow(d1, "sent");
  await store.txs.save({ key: `challenge:${signer}:${d1}`, nonce: 4n, hash: null, maxFeePerGas: 1n, maxPriorityFeePerGas: 1n, sentAt: new Date(now), pendingHash: rand32(), status: "pending", payloadHash: rand32() });
  const s1 = held(d1);
  // 2. evidence only (unfunded): reported at once, without a transaction
  const d2 = rand32();
  mkRow(d2, "queued", "unfunded");
  const s2 = held(d2);
  // 3. the simulation refused it later: reported as an unconfirmed error
  const d3 = rand32();
  mkRow(d3, "refused", "inadmissible:processed");
  const s3 = held(d3);
  store.addSample(SAMPLE_KIND, { operator: `0x${"6".repeat(40)}`, requestId: rand32(), round: "9", verdict: "valid", latencyMs: 1, epoch: "4" }, new Date(now));

  let run = await reportOnce(ctx);
  assert.equal(run.failed, false);
  assert.equal(sentOf(s1.requestId).length, 0, "an in-flight challenge holds its sample back");
  assert.deepEqual(sentOf(s2.requestId), [{ requestId: s2.requestId, operator: s2.operator, round: "9", verdict: "invalid", latencyMs: 3 }]);
  assert.equal(sentOf(s3.requestId)[0]?.verdict, "error");
  assert.equal(posts.flatMap((p) => p.samples).length, 3);

  // the replaced, then mined transaction: the mined hash, read when the row is final
  const minedHash = rand32();
  mkRow(d1, "mined", null, minedHash);
  run = await reportOnce(ctx);
  assert.deepEqual(sentOf(s1.requestId).map((x) => [x.verdict, x.challengeTx]), [["invalid", minedHash]]);
  assert.equal(store.samples(HELD_KIND).length, 0);

  // held past HOLD_MS: reported with what the tx store knows then (the report's epoch window is bounded)
  const d4 = rand32();
  mkRow(d4, "sent");
  const pending = rand32();
  await store.txs.save({ key: `challenge:${signer}:${d4}`, nonce: 5n, hash: pending, maxFeePerGas: 1n, maxPriorityFeePerGas: 1n, sentAt: new Date(now), pendingHash: null, status: "pending", payloadHash: rand32() });
  const s4 = held(d4);
  await reportOnce(ctx);
  assert.equal(sentOf(s4.requestId).length, 0);
  now += HOLD_MS + 1;
  await reportOnce(ctx);
  assert.deepEqual(sentOf(s4.requestId).map((x) => [x.verdict, x.challengeTx]), [["invalid", pending]]);
  store.close();
});
