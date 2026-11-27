import { test } from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { keccak_256 } from "@noble/hashes/sha3.js";
import { createKeccak } from "hash-wasm";
import { keccak256, stringToHex } from "viem";
import { SparseMerkleTree, ZERO, setKeccakBackend, verifyProof, type Hex } from "@ar/merkle";
import { installFastKeccak } from "../src/sync/trees.js";

/**
 * P4 Task 10 / ruling P4-R1: the node builds its trees with hash-wasm's keccak (installed through setKeccakBackend at
 * start). It must give exactly the trees of @ar/merkle's default backend: the §8.12 known-answer roots, and 1,000 random
 * trees (roots, proofs and snapshots) compared with @noble/hashes. The Solidity side (SparseMerkle.sol) is compared in
 * sync.test.ts, which has a local chain.
 */

const rnd = (): Hex => `0x${randomBytes(32).toString("hex")}`;
const k = (n: number): Hex => `0x${n.toString(16).padStart(64, "0")}`;
const v = (s: string) => keccak256(stringToHex(s));

/** builds `entries` into a fresh tree with the given backend (trees cache hashes, so every comparison builds anew) */
function build(entries: [Hex, Hex][], backend: (d: Uint8Array) => Uint8Array) {
  setKeccakBackend(backend);
  const t = new SparseMerkleTree();
  for (const [key, value] of entries) t.set(key, value);
  return t;
}

test("hash-wasm keccak installs and gives the §8.12 known-answer roots", async () => {
  assert.equal(await installFastKeccak(), true);
  const single = new SparseMerkleTree();
  single.set(k(1), v("v1"));
  assert.equal(single.root, "0xee56c424822be305524148cb4f1ce791d0561ba37a4e197101369f56c79422b3");
  const three = new SparseMerkleTree();
  for (const n of [1, 2, 3]) three.set(k(n), v(`v${n}`));
  assert.equal(three.root, "0x2a044cc633a34f6c41ad9bf167846ff7e1c3950f9d3295a82b7477cff40d1276");
  assert.equal(await installFastKeccak(), true, "installing twice is harmless");
});

test("hash-wasm and @noble/hashes build the same 1,000 random trees", async () => {
  assert.equal(await installFastKeccak(), true);
  // a second hash-wasm hasher, wired exactly as installFastKeccak wires its own, so the two backends can alternate
  const h = await createKeccak(256);
  const wasm = (d: Uint8Array) => { h.init(); h.update(d); return h.digest("binary"); };
  try {
    for (let i = 0; i < 1000; i++) {
      const n = 1 + Math.floor(Math.random() * 64);
      const entries: [Hex, Hex][] = Array.from({ length: n }, () => [rnd(), rnd()]);
      // shared prefixes now and then: deep branches and long lifts
      if (i % 10 === 0) { const base = rnd(); for (let j = 0; j < 4; j++) entries.push([`${base.slice(0, 62)}${j.toString(16).padStart(4, "0")}` as Hex, rnd()]); }
      const a = build(entries, wasm);
      const ra = a.root;
      const absent = rnd();
      const pa = [a.prove(entries[0]![0]), a.prove(absent)];
      const snap = a.toSnapshot();
      const b = build(entries, keccak_256);
      assert.equal(ra, b.root, `tree ${i}: same root`);
      assert.deepEqual(pa, [b.prove(entries[0]![0]), b.prove(absent)], `tree ${i}: same proofs`);
      assert.ok(verifyProof(b.root, entries[0]![0], entries[0]![1], pa[0]!) && verifyProof(b.root, absent, ZERO, pa[1]!));
      assert.deepEqual(b.toSnapshot(), snap, `tree ${i}: same snapshot bytes (checksum included)`);
    }
  } finally {
    setKeccakBackend(wasm);
  }
});
