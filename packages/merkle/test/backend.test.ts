import { test } from "node:test";
import assert from "node:assert/strict";
import { keccak_256, sha3_256 } from "@noble/hashes/sha3.js";
import { SparseMerkleTree, setKeccakBackend } from "../src/index.ts";
import type { Hex } from "../src/index.ts";

/** P4 Task 10 (Task 1 minor): a keccak backend is checked before it is used; a wrong one is refused and the old one stays. */

const key = (n: number): Hex => `0x${n.toString(16).padStart(64, "0")}`;
const KAT = "0xee56c424822be305524148cb4f1ce791d0561ba37a4e197101369f56c79422b3";
const single = () => {
  const t = new SparseMerkleTree();
  t.set(key(1), "0x" + Buffer.from(keccak_256(new TextEncoder().encode("v1"))).toString("hex") as Hex);
  return t.root;
};

test("setKeccakBackend refuses a backend that is not keccak-256 returning fresh 32-byte arrays", () => {
  const shared = new Uint8Array(32);
  const bad: [string, (d: Uint8Array) => Uint8Array, RegExp][] = [
    ["sha3 (other padding)", sha3_256, /does not compute keccak-256/],
    ["short digest", (d) => keccak_256(d).slice(0, 31), /32-byte/],
    ["long digest", (d) => new Uint8Array([...keccak_256(d), 0]), /32-byte/],
    ["not a Uint8Array", (d) => Array.from(keccak_256(d)) as unknown as Uint8Array, /32-byte/],
    ["hex string", (d) => Buffer.from(keccak_256(d)).toString("hex") as unknown as Uint8Array, /32-byte/],
    ["reused output buffer", (d) => { shared.set(keccak_256(d)); return shared; }, /new array/],
    ["only right for short input", (d) => (d.length > 136 ? new Uint8Array(32) : keccak_256(d)), /does not compute/],
  ];
  for (const [what, fn, re] of bad) assert.throws(() => setKeccakBackend(fn), re, what);
  assert.throws(() => setKeccakBackend("keccak" as unknown as (d: Uint8Array) => Uint8Array), /function/);
  assert.equal(single(), KAT, "the refused backends left the default in place");
  let calls = 0;
  setKeccakBackend((d) => { calls++; return keccak_256(d); });
  try {
    const before = calls;
    assert.equal(single(), KAT);
    assert.ok(calls > before, "an accepted backend is used");
  } finally {
    setKeccakBackend(keccak_256);
  }
});
