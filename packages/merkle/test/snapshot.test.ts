import { test } from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { keccak_256 } from "@noble/hashes/sha3.js";
import { SparseMerkleTree, ZERO, verifyProof } from "../src/index.ts";
import type { Hex } from "../src/index.ts";

const rnd = (): Hex => `0x${randomBytes(32).toString("hex")}`;

function build(n: number): { t: SparseMerkleTree; kv: [Hex, Hex][] } {
  const t = new SparseMerkleTree();
  const kv: [Hex, Hex][] = [];
  for (let i = 0; i < n; i++) {
    const kvp: [Hex, Hex] = [rnd(), rnd()];
    kv.push(kvp);
    t.set(kvp[0], kvp[1]);
  }
  return { t, kv };
}

test("snapshot round-trip keeps root and proofs for 1000 random leaves", () => {
  const { t, kv } = build(1000);
  const root = t.root;
  const snap = t.toSnapshot();
  const u = SparseMerkleTree.fromSnapshot(snap);
  assert.equal(u.size, 1000);
  assert.equal(u.root, root);
  for (const [k, v] of kv) {
    assert.equal(u.get(k), v);
    assert.deepEqual(u.prove(k), t.prove(k));
    assert.ok(verifyProof(root, k, v, u.prove(k)));
  }
  assert.deepEqual(u.toSnapshot(), snap);
});

test("snapshot of a tree with pending mutations still has the right root", () => {
  const { t, kv } = build(50);
  t.root;
  t.set(kv[0]![0], rnd());
  t.delete(kv[1]![0]);
  t.set(rnd(), rnd());
  const u = SparseMerkleTree.fromSnapshot(t.toSnapshot());
  assert.equal(u.root, t.root);
});

test("a restored tree stays mutable and matches a freshly built one", () => {
  const { t, kv } = build(300);
  const u = SparseMerkleTree.fromSnapshot(t.toSnapshot());
  const extra: [Hex, Hex][] = Array.from({ length: 20 }, () => [rnd(), rnd()]);
  for (const [k, v] of extra) { t.set(k, v); u.set(k, v); }
  u.delete(kv[5]![0]); t.delete(kv[5]![0]);
  u.set(kv[6]![0], ZERO); t.set(kv[6]![0], ZERO);
  assert.equal(u.root, t.root);
  assert.equal(u.size, t.size);
});

test("empty and single-leaf trees round-trip", () => {
  const e = SparseMerkleTree.fromSnapshot(new SparseMerkleTree().toSnapshot());
  assert.equal(e.root, ZERO);
  assert.equal(e.size, 0);
  const s = new SparseMerkleTree();
  const k = rnd(), v = rnd();
  s.set(k, v);
  const u = SparseMerkleTree.fromSnapshot(s.toSnapshot());
  assert.equal(u.root, s.root);
  assert.equal(u.get(k), v);
});

test("corrupted or truncated snapshots throw", () => {
  const { t } = build(40);
  const snap = t.toSnapshot();
  assert.equal(new TextDecoder().decode(snap.subarray(0, 6)), "ARSMT1");
  const badHeader = snap.slice();
  badHeader[5] = 0x32; // ARSMT2
  assert.throws(() => SparseMerkleTree.fromSnapshot(badHeader), /header|version/i);
  assert.throws(() => SparseMerkleTree.fromSnapshot(new Uint8Array(0)));
  assert.throws(() => SparseMerkleTree.fromSnapshot(snap.subarray(0, snap.length - 1)));
  assert.throws(() => SparseMerkleTree.fromSnapshot(snap.subarray(0, 10)));
  assert.throws(() => SparseMerkleTree.fromSnapshot(Uint8Array.from([...snap, 0])));
  for (const at of [7, 20, 100, snap.length >> 1, snap.length - 40, snap.length - 1]) {
    const c = snap.slice();
    c[at] = c[at]! ^ 0x01;
    assert.throws(() => SparseMerkleTree.fromSnapshot(c), undefined, `flip at ${at}`);
  }
});

function reseal(b: Uint8Array): Uint8Array {
  const body = b.length - 32;
  const c = b.slice();
  c.set(keccak_256(c.subarray(0, body)), body);
  return c;
}

test("structurally invalid snapshots with a valid checksum throw", () => {
  const { t } = build(10);
  const snap = t.toSnapshot();
  const top = (f: (c: Uint8Array) => void): Uint8Array => { const c = snap.slice(); f(c); return reseal(c); };
  assert.equal(snap[10], 1); // 10 leaves: the top node is a branch
  assert.throws(() => SparseMerkleTree.fromSnapshot(top((c) => { c[10] = 7; })), /tag/);
  assert.throws(() => SparseMerkleTree.fromSnapshot(top((c) => { c[11] = 0; c[12] = 0; })), /height/);
  assert.throws(() => SparseMerkleTree.fromSnapshot(top((c) => { c[11] = 2; })), /height/);
  assert.throws(() => SparseMerkleTree.fromSnapshot(top((c) => { c[9] = 11; })), /size|count/);
  // two leaves with the same key: copy the first leaf's key over the second leaf's
  const two = new SparseMerkleTree();
  const [a, b] = [rnd(), rnd()];
  two.set(a, rnd()); two.set(b, rnd());
  const s2 = two.toSnapshot();
  const first = 10 + 67; // branch, then left leaf at 77, right leaf at 77 + 97
  const dup = s2.slice();
  dup.set(dup.subarray(first + 1, first + 33), first + 97 + 1);
  assert.throws(() => SparseMerkleTree.fromSnapshot(reseal(dup)));
});
