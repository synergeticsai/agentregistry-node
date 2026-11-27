import { test } from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { SparseMerkleTree, ZERO, computeRoot, verifyProof, leafHash } from "../src/index.ts";
import { keccak256, stringToHex } from "viem";
import type { Hex } from "../src/index.ts";

const rnd = (): Hex => `0x${randomBytes(32).toString("hex")}`;

test("empty tree root is ZERO", () => assert.equal(new SparseMerkleTree().root, ZERO));

test("single leaf root equals computeRoot with empty proof", () => {
  const t = new SparseMerkleTree();
  const k = rnd(), v = rnd();
  t.set(k, v);
  const p = t.prove(k);
  assert.equal(p.bitmap, 0n);
  assert.deepEqual(p.siblings, []);
  assert.equal(computeRoot(k, v, p), t.root);
  assert.equal(t.root, (() => {
    // 256 levels of node(h, ZERO)/node(ZERO,h) from the leaf
    return computeRoot(k, v, { bitmap: 0n, siblings: [] });
  })());
  assert.notEqual(t.root, leafHash(k, v));
  assert.equal(t.size, 1);
  assert.equal(t.get(k), v);
});

test("inclusion proofs verify for 200 random keys", () => {
  const t = new SparseMerkleTree();
  const kv: [Hex, Hex][] = Array.from({ length: 200 }, () => [rnd(), rnd()]);
  for (const [k, v] of kv) t.set(k, v);
  assert.equal(t.size, 200);
  for (const [k, v] of kv) assert.equal(verifyProof(t.root, k, v, t.prove(k)), true);
});

test("non-inclusion proof verifies with ZERO value", () => {
  const t = new SparseMerkleTree();
  for (let i = 0; i < 20; i++) t.set(rnd(), rnd());
  const absent = rnd();
  assert.equal(verifyProof(t.root, absent, ZERO, t.prove(absent)), true);
});

test("wrong value does not verify", () => {
  const t = new SparseMerkleTree();
  const k = rnd(), v = rnd();
  t.set(k, v);
  t.set(rnd(), rnd());
  assert.equal(verifyProof(t.root, k, rnd(), t.prove(k)), false);
  assert.equal(verifyProof(t.root, k, ZERO, t.prove(k)), false);
});

test("delete restores previous root", () => {
  const t = new SparseMerkleTree();
  t.set(rnd(), rnd());
  t.set(rnd(), rnd());
  const r1 = t.root;
  const c = rnd();
  t.set(c, rnd());
  assert.notEqual(t.root, r1);
  t.delete(c);
  assert.equal(t.root, r1);
  assert.equal(t.get(c), undefined);
  assert.equal(t.size, 2);
});

test("deleting all leaves returns ZERO root", () => {
  const t = new SparseMerkleTree();
  const k = rnd();
  t.set(k, rnd());
  t.delete(k);
  assert.equal(t.root, ZERO);
  assert.equal(t.size, 0);
});

test("set with ZERO deletes", () => {
  const t = new SparseMerkleTree();
  const k = rnd();
  t.set(rnd(), rnd());
  const r = t.root;
  t.set(k, rnd());
  t.set(k, ZERO);
  assert.equal(t.root, r);
  assert.equal(t.get(k), undefined);
  assert.equal(t.size, 1);
});

test("overwrite updates value", () => {
  const t = new SparseMerkleTree();
  const k = rnd(), v1 = rnd(), v2 = rnd();
  t.set(k, v1);
  t.set(k, v2);
  assert.equal(t.get(k), v2);
  assert.equal(t.size, 1);
  assert.equal(verifyProof(t.root, k, v2, t.prove(k)), true);
});

test("insertion order does not change root", () => {
  const kv: [Hex, Hex][] = Array.from({ length: 100 }, () => [rnd(), rnd()]);
  const shuffled = (a: [Hex, Hex][]) => [...a].sort(() => Math.random() - 0.5);
  const build = (e: [Hex, Hex][]) => { const t = new SparseMerkleTree(); for (const [k, v] of e) t.set(k, v); return t.root; };
  const r = build(kv);
  assert.equal(build(shuffled(kv)), r);
  assert.equal(build(shuffled(kv)), r);
});

test("accepts uppercase hex and normalises", () => {
  const t = new SparseMerkleTree();
  const k = rnd(), v = rnd();
  t.set(k.toUpperCase().replace("0X", "0x") as Hex, v);
  assert.equal(t.get(k), v);
  assert.deepEqual([...t.entries()], [[k, v]]);
});

test("rejects non-canonical proofs", () => {
  const t = new SparseMerkleTree();
  const k = rnd(), v = rnd();
  t.set(k, v);
  t.set(rnd(), rnd());
  const p = t.prove(k);
  assert.notEqual(computeRoot(k, v, p), null);
  // bit set but ZERO sibling
  assert.equal(computeRoot(k, v, { bitmap: 1n, siblings: [ZERO] }), null);
  // bit set but sibling missing
  assert.equal(computeRoot(k, v, { bitmap: 1n, siblings: [] }), null);
  // extra sibling
  assert.equal(computeRoot(k, v, { bitmap: p.bitmap, siblings: [...p.siblings, rnd()] }), null);
  assert.equal(verifyProof(t.root, k, v, { bitmap: p.bitmap, siblings: [...p.siblings, rnd()] }), false);
  // bitmap bits beyond 255
  assert.equal(computeRoot(k, v, { bitmap: p.bitmap | (1n << 256n), siblings: p.siblings }), null);
});

test("known-answer vectors", () => {
  const key = (n: number): Hex => `0x${n.toString(16).padStart(64, "0")}`;
  const v1 = keccak256(stringToHex("v1"));
  const v2 = keccak256(stringToHex("v2"));
  const v3 = keccak256(stringToHex("v3"));
  const single = new SparseMerkleTree();
  single.set(key(1), v1);
  assert.equal(single.root, "0xee56c424822be305524148cb4f1ce791d0561ba37a4e197101369f56c79422b3");
  const three = new SparseMerkleTree();
  three.set(key(1), v1);
  three.set(key(2), v2);
  three.set(key(3), v3);
  assert.equal(three.root, "0x2a044cc633a34f6c41ad9bf167846ff7e1c3950f9d3295a82b7477cff40d1276");
});

test("random set/delete sequence matches a fresh rebuild and every proof verifies", () => {
  const t = new SparseMerkleTree();
  const live = new Map<Hex, Hex>();
  const keys: Hex[] = Array.from({ length: 60 }, rnd);
  // Keys sharing long prefixes exercise deep branches and lifted siblings.
  const base = rnd();
  for (let i = 0; i < 8; i++) keys.push(`${base.slice(0, 60)}${i.toString(16).padStart(6, "0")}` as Hex);
  for (let step = 0; step < 400; step++) {
    const k = keys[Math.floor(Math.random() * keys.length)]!;
    if (Math.random() < 0.35) { t.delete(k); live.delete(k); }
    else { const v = rnd(); t.set(k, v); live.set(k, v); }
  }
  const fresh = new SparseMerkleTree();
  for (const [k, v] of live) fresh.set(k, v);
  assert.equal(t.root, fresh.root);
  assert.equal(t.size, live.size);
  for (const k of keys) {
    const v = live.get(k) ?? ZERO;
    assert.equal(verifyProof(t.root, k, v, t.prove(k)), true);
  }
});

const goodProof = () => {
  const t = new SparseMerkleTree();
  const k = rnd(), v = rnd();
  t.set(k, v);
  t.set(rnd(), rnd());
  return { t, k, v, p: t.prove(k) };
};

test("malformed bitmap: non-bigint returns null/false", () => {
  const { t, k, v, p } = goodProof();
  const bad = { bitmap: Number(p.bitmap) as unknown as bigint, siblings: p.siblings };
  assert.equal(computeRoot(k, v, bad), null);
  assert.equal(verifyProof(t.root, k, v, bad), false);
});

test("malformed bitmap: negative returns null/false", () => {
  const { t, k, v, p } = goodProof();
  const bad = { bitmap: -1n, siblings: p.siblings };
  assert.equal(computeRoot(k, v, bad), null);
  assert.equal(verifyProof(t.root, k, v, bad), false);
});

test("malformed bitmap: >= 2^256 returns null/false", () => {
  const { t, k, v, p } = goodProof();
  const bad = { bitmap: 1n << 256n, siblings: p.siblings };
  assert.equal(computeRoot(k, v, bad), null);
  assert.equal(verifyProof(t.root, k, v, bad), false);
});

test("malformed key: non-hex or wrong length returns null/false", () => {
  const { t, k, v, p } = goodProof();
  for (const key of [`0x${"zz".repeat(32)}`, k.slice(0, 64), `${k}00`, k.slice(2), 42 as unknown as string]) {
    assert.equal(computeRoot(key as Hex, v, p), null);
    assert.equal(verifyProof(t.root, key as Hex, v, p), false);
  }
});

test("malformed value: non-hex or wrong length returns null/false", () => {
  const { t, k, v, p } = goodProof();
  for (const value of [`0x${"gg".repeat(32)}`, v.slice(0, 64), `${v}ff`, undefined as unknown as string]) {
    assert.equal(computeRoot(k, value as Hex, p), null);
    assert.equal(verifyProof(t.root, k, value as Hex, p), false);
  }
});

test("malformed sibling: non-hex or wrong length returns null/false", () => {
  const { t, k, v, p } = goodProof();
  assert.equal(p.siblings.length, 1);
  for (const s of [`0x${"xy".repeat(32)}`, p.siblings[0]!.slice(0, 40), `${p.siblings[0]}aa`, 7 as unknown as string, null as unknown as string]) {
    const bad = { bitmap: p.bitmap, siblings: [s as Hex] };
    assert.equal(computeRoot(k, v, bad), null);
    assert.equal(verifyProof(t.root, k, v, bad), false);
  }
});

test("malformed siblings: not an array returns null/false", () => {
  const { t, k, v, p } = goodProof();
  for (const siblings of [undefined, null, "0x", { length: 1, 0: p.siblings[0] }]) {
    const bad = { bitmap: p.bitmap, siblings: siblings as unknown as Hex[] };
    assert.equal(computeRoot(k, v, bad), null);
    assert.equal(verifyProof(t.root, k, v, bad), false);
  }
  assert.equal(computeRoot(k, v, null as unknown as { bitmap: bigint; siblings: Hex[] }), null);
});

test("malformed root returns false", () => {
  const { k, v, p } = goodProof();
  assert.equal(verifyProof("0x1234" as Hex, k, v, p), false);
  assert.equal(verifyProof(undefined as unknown as Hex, k, v, p), false);
});

test("scales to 10k leaves within budget", () => {
  const g = (globalThis as { gc?: () => void }).gc;
  g?.();
  const heap0 = process.memoryUsage().heapUsed;
  const t0 = performance.now();
  const t = new SparseMerkleTree();
  const kv: [Hex, Hex][] = Array.from({ length: 10_000 }, () => [rnd(), rnd()]);
  for (const [k, v] of kv) t.set(k, v);
  const root = t.root;
  for (let i = 0; i < 50; i++) {
    const [k, v] = kv[i * 199]!;
    assert.equal(verifyProof(root, k, v, t.prove(k)), true);
  }
  const ms = performance.now() - t0;
  g?.();
  const grown = (process.memoryUsage().heapUsed - heap0) / 2 ** 20;
  assert.equal(t.size, 10_000);
  assert.ok(ms < 180_000, `took ${ms} ms`);
  assert.ok(grown < 300, `heap grew ${grown} MB`);
});
