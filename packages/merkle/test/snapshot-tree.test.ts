import { test } from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { keccak_256 } from "@noble/hashes/sha3.js";
import { SnapshotTree, SparseMerkleTree, ZERO, verifyProof } from "../src/index.ts";
import type { Hex } from "../src/index.ts";

const rnd = (): Hex => `0x${randomBytes(32).toString("hex")}`;
/** Keys that share their first `shared` bytes (deep branches, long common prefixes). */
const near = (base: Hex, shared: number): Hex => `0x${base.slice(2, 2 + shared * 2)}${randomBytes(32 - shared).toString("hex")}`;

function same(t: SparseMerkleTree, keys: Hex[]): void {
  const v = SnapshotTree.fromSnapshot(t.toSnapshot());
  assert.equal(v.size, t.size);
  assert.equal(v.root, t.root);
  assert.deepEqual([...v.entries()], [...t.entries()]);
  for (const k of keys) {
    assert.equal(v.get(k), t.get(k), `get ${k}`);
    const p = v.prove(k);
    assert.deepEqual(p, t.prove(k), `prove ${k}`);
    assert.ok(verifyProof(v.root, k, t.get(k) ?? ZERO, p));
  }
}

test("SnapshotTree answers exactly like the full tree: empty, one leaf, many leaves, present and absent keys", () => {
  same(new SparseMerkleTree(), [rnd(), ZERO]);
  const one = new SparseMerkleTree();
  const k1 = rnd();
  one.set(k1, rnd());
  same(one, [k1, rnd(), near(k1, 31)]);

  const t = new SparseMerkleTree();
  const keys: Hex[] = [];
  for (let i = 0; i < 3000; i++) { const k = rnd(); keys.push(k); t.set(k, rnd()); }
  const absent = Array.from({ length: 500 }, rnd);
  same(t, [...keys, ...absent, ...keys.slice(0, 200).map((k) => near(k, 30))]);
});

test("SnapshotTree: keys with long shared prefixes (deep branches, lifts at every height)", () => {
  const t = new SparseMerkleTree();
  const base = rnd();
  const keys: Hex[] = [];
  for (let s = 0; s < 32; s++) for (let i = 0; i < 4; i++) { const k = near(base, s); keys.push(k); t.set(k, rnd()); }
  same(t, [...keys, ...Array.from({ length: 64 }, (_, i) => near(base, i % 32)), base]);
});

test("SnapshotTree: after deletes and updates it still matches", () => {
  const t = new SparseMerkleTree();
  const keys = Array.from({ length: 400 }, rnd);
  for (const k of keys) t.set(k, rnd());
  for (const k of keys.slice(0, 150)) t.delete(k);
  for (const k of keys.slice(150, 200)) t.set(k, rnd());
  same(t, keys);
});

test("SnapshotTree keeps a fraction of the full tree's memory", () => {
  const t = new SparseMerkleTree();
  for (let i = 0; i < 2000; i++) t.set(rnd(), rnd());
  const v = SnapshotTree.fromSnapshot(t.toSnapshot());
  assert.ok(v.byteSize < 2000 * 200, `${v.byteSize} bytes for 2000 leaves`);
});

test("SnapshotTree refuses corrupted snapshots like fromSnapshot", () => {
  const t = new SparseMerkleTree();
  for (let i = 0; i < 20; i++) t.set(rnd(), rnd());
  const good = t.toSnapshot();
  const reseal = (b: Uint8Array): Uint8Array => { const c = b.slice(); c.set(keccak_256(c.subarray(0, c.length - 32)), c.length - 32); return c; };
  const cases: [string, Uint8Array][] = [
    ["truncated", good.subarray(0, 30)],
    ["bad header", (() => { const c = good.slice(); c[0] = 0x41 ^ 1; return c; })()],
    ["checksum", (() => { const c = good.slice(); c[20] = c[20]! ^ 1; return c; })()],
    ["bad tag", (() => { const c = good.slice(); c[10] = 7; return reseal(c); })()],
    ["size", (() => { const c = new Uint8Array(good.length + 1); c.set(good.subarray(0, good.length - 32)); return reseal(c); })()],
  ];
  for (const [what, bytes] of cases) {
    assert.throws(() => SparseMerkleTree.fromSnapshot(bytes), undefined, `full tree: ${what}`);
    assert.throws(() => SnapshotTree.fromSnapshot(bytes), undefined, `reader: ${what}`);
  }
  // a branch moved to the wrong side: both refuse it
  const two = new SparseMerkleTree();
  two.set(`0x${"00".repeat(31)}01`, rnd());
  two.set(`0x${"00".repeat(31)}02`, rnd());
  const s = two.toSnapshot();
  const swapped = s.slice();
  swapped.set(s.subarray(10 + 67, 10 + 67 + 97), 10 + 67 + 97);
  swapped.set(s.subarray(10 + 67 + 97, 10 + 67 + 194), 10 + 67);
  const bad = reseal(swapped);
  assert.throws(() => SparseMerkleTree.fromSnapshot(bad));
  assert.throws(() => SnapshotTree.fromSnapshot(bad), /wrong side|prefix/);
});
