import { test } from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { keccak256, stringToHex } from "viem";
import { keccak_256 } from "@noble/hashes/sha3.js";
import { SparseMerkleTree, setKeccakBackend, verifyProof } from "../src/index.ts";
import type { Hex } from "../src/index.ts";

const rnd = (): Hex => `0x${randomBytes(32).toString("hex")}`;

test("entries returns every non-zero leaf once in ascending key order", () => {
  const t = new SparseMerkleTree();
  const keys: Hex[] = [];
  for (let i = 0; i < 1000; i++) {
    const k = rnd();
    keys.push(k);
    t.set(k, rnd());
  }
  for (let i = 0; i < 100; i++) t.delete(keys[i * 10]!);
  const got = [...t.entries()];
  assert.equal(got.length, t.size);
  assert.equal(got.length, 900);
  for (let i = 1; i < got.length; i++) assert.ok(BigInt(got[i - 1]![0]) < BigInt(got[i]![0]), "strictly ascending");
  for (const [k, v] of got) assert.equal(t.get(k), v);
  assert.deepEqual([...new SparseMerkleTree().entries()], []);
});

test("a tree rebuilt from entries has the same root and proofs", () => {
  const t = new SparseMerkleTree();
  for (let i = 0; i < 500; i++) t.set(rnd(), rnd());
  const u = new SparseMerkleTree();
  for (const [k, v] of t.entries()) u.set(k, v);
  assert.equal(u.root, t.root);
  for (const [k, v] of [...t.entries()].slice(0, 50)) {
    assert.deepEqual(u.prove(k), t.prove(k));
    assert.ok(verifyProof(u.root, k, v, u.prove(k)));
  }
});

test("known-answer roots unchanged with a custom backend", () => {
  let calls = 0;
  setKeccakBackend((d) => {
    calls++;
    return keccak_256(d);
  });
  try {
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
    assert.ok(calls > 0, "custom backend was used");
  } finally {
    setKeccakBackend(keccak_256);
  }
});
