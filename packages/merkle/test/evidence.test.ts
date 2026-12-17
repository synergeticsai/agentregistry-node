import { test } from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { concat, encodeAbiParameters, encodePacked, keccak256 } from "viem";
import {
  MerkleOrderedTree,
  ZERO,
  computeOrderedRoot,
  evidenceItemHash,
  evidenceTree,
  orderedNodeHash,
  sumDepth,
  sumLeafHash,
  verifyOrderedProof,
} from "../src/index.ts";
import type { EvidenceItem, Hex, OrderedLeaf } from "../src/index.ts";

const rnd = (): Hex => `0x${randomBytes(32).toString("hex")}`;
const rint = (n: number): number => Math.floor(Math.random() * n);
const refNode = (l: Hex, r: Hex, sep: bigint): Hex => keccak256(encodePacked(["bytes1", "bytes32", "bytes32", "uint256"], ["0x02", l, r, sep]));

function sortedLeaves(n: number): OrderedLeaf[] {
  return Array.from({ length: n }, () => ({ hash: sumLeafHash(rnd()), key: BigInt(rnd()) })).sort((a, b) => (a.key < b.key ? -1 : 1));
}

test("ordered node: keccak256(0x02 || l || r || uint256(sep)), 97 bytes", () => {
  const [l, r] = [rnd(), rnd()];
  assert.equal(orderedNodeHash(l, r, 9n), refNode(l, r, 9n));
  assert.notEqual(orderedNodeHash(l, r, 9n), orderedNodeHash(r, l, 9n));
  assert.notEqual(orderedNodeHash(l, r, 9n), orderedNodeHash(l, r, 8n));
});

test("hand-built three-leaf evidence tree", () => {
  const [a, b, c] = [10n, 20n, 30n].map((key) => ({ hash: sumLeafHash(rnd()), key }));
  const t = new MerkleOrderedTree([a!, b!, c!]);
  const ab = refNode(a!.hash, b!.hash, 10n);
  const c0 = refNode(c!.hash, ZERO, 30n);
  assert.equal(t.root, refNode(ab, c0, 20n));
  assert.deepEqual(t.prove(2), [{ hash: ZERO, sep: 30n }, { hash: ab, sep: 20n }]);
  assert.equal(new MerkleOrderedTree([a!]).root, a!.hash);
  assert.throws(() => new MerkleOrderedTree([]).root);
  assert.throws(() => new MerkleOrderedTree([b!, a!]), /strictly increase/);
  assert.throws(() => new MerkleOrderedTree([a!, a!]), /strictly increase/);
});

test("200 random evidence trees: every proof verifies; tampering is rejected", () => {
  for (let it = 0; it < 200; it++) {
    const n = 1 + rint(70);
    const leaves = sortedLeaves(n);
    const t = new MerkleOrderedTree(leaves);
    for (let i = 0; i < n; i++) {
      const p = t.prove(i);
      assert.equal(p.length, sumDepth(n));
      assert.ok(verifyOrderedProof(t.root, n, leaves[i]!.hash, leaves[i]!.key, i, p));
    }
  }
  const leaves = sortedLeaves(13);
  const t = new MerkleOrderedTree(leaves);
  const i = 6;
  const p = t.prove(i);
  const ok = (proof = p, key = leaves[i]!.key, index = i, n = 13) => verifyOrderedProof(t.root, n, leaves[i]!.hash, key, index, proof);
  assert.ok(ok());
  for (let d = 0; d < p.length; d++) {
    const h = structuredClone(p);
    h[d]!.hash = rnd();
    assert.ok(!ok(h));
    const s = structuredClone(p);
    s[d]!.sep += 1n;
    assert.ok(!ok(s));
    assert.ok(!ok(p, leaves[i]!.key, i ^ (1 << d)));
  }
  assert.ok(!ok(p, leaves[i - 1]!.key)); // a key that belongs to another position
  assert.ok(!ok(p, leaves[i + 1]!.key));
  assert.ok(!ok(p.slice(1)));
  assert.ok(!ok(p, leaves[i]!.key, i, 17)); // another depth
  assert.ok(!ok(p, leaves[i]!.key, 13, 13)); // index out of range
  assert.equal(computeOrderedRoot("0x12" as Hex, 1n, 0, []), null);
});

test("copies of one key: only the first position is ordered (the I-1 r2 padding attack)", () => {
  // K distinct keys repeated: [k1..kK, k1..kK, ...], hashed honestly with largest-left-key separators
  const K = 8;
  const base = sortedLeaves(K).map((l) => l.key);
  const keys = Array.from({ length: K * 6 }, (_, i) => base[i % K]!);
  const hashes = keys.map(() => sumLeafHash(rnd()));
  const d = sumDepth(keys.length);
  let lv = Array.from({ length: 2 ** d }, (_, i) => ({ h: i < keys.length ? hashes[i]! : ZERO, mx: i < keys.length ? keys[i]! : 0n, re: i < keys.length }));
  const levels = [lv.map((x) => x.h)];
  const seps: bigint[][] = [];
  while (lv.length > 1) {
    const up: typeof lv = [];
    const sp: bigint[] = [];
    for (let i = 0; i < lv.length; i += 2) {
      const [l, r] = [lv[i]!, lv[i + 1]!];
      const sep = l.re ? l.mx : 0n;
      sp.push(sep);
      up.push({ h: orderedNodeHash(l.h, r.h, sep), mx: r.re ? r.mx : l.mx, re: l.re || r.re });
    }
    seps.push(sp);
    levels.push(up.map((x) => x.h));
    lv = up;
  }
  let ordered = 0;
  for (let p = 0; p < keys.length; p++) {
    const path = [];
    for (let l = 0, k = p; l < d; l++, k >>= 1) path.push({ hash: levels[l]![k ^ 1]!, sep: seps[l]![k >> 1]! });
    const r = computeOrderedRoot(hashes[p]!, keys[p]!, p, path)!;
    assert.equal(r.root, lv[0]!.h);
    assert.equal(r.ordered, p < K);
    if (r.ordered) ordered++;
  }
  assert.equal(ordered, K);
});

test("evidence items: leaf = keccak256(0x00 || keccak256(abi.encode(item))); evidenceTree sorts by digest and sets index", () => {
  const item = (req: Hex): Omit<EvidenceItem, "index"> => ({
    kind: 1,
    answer: { key: rnd(), registryId: rnd(), present: true, valueHash: rnd(), epoch: 3n, root: rnd(), drandRound: 9n, requestId: req },
    measurement: { agentKey: ZERO, epoch: 0n, observedAt: 0n, up: false, httpStatus: 0, latencyMs: 0, probeId: ZERO },
  });
  const it: EvidenceItem = { index: 4, ...item(rnd()) };
  const a = it.answer;
  const m = it.measurement;
  const words = encodeAbiParameters(
    [
      { type: "uint32" }, { type: "uint8" },
      { type: "bytes32" }, { type: "bytes32" }, { type: "bool" }, { type: "bytes32" }, { type: "uint64" }, { type: "bytes32" }, { type: "uint64" }, { type: "bytes32" },
      { type: "bytes32" }, { type: "uint64" }, { type: "uint64" }, { type: "bool" }, { type: "uint16" }, { type: "uint32" }, { type: "bytes32" },
    ],
    [it.index, it.kind, a.key, a.registryId, a.present, a.valueHash, a.epoch, a.root, a.drandRound, a.requestId, m.agentKey, m.epoch, m.observedAt, m.up, m.httpStatus, m.latencyMs, m.probeId],
  );
  assert.equal(words.length, 2 + 17 * 64);
  assert.equal(evidenceItemHash(it), keccak256(concat(["0x00", keccak256(words)])));
  const entries = Array.from({ length: 9 }, () => ({ item: item(rnd()), digest: rnd() }));
  const { tree, items, digests } = evidenceTree(entries);
  assert.equal(items.length, 9);
  for (let k = 0; k < 9; k++) {
    assert.equal(items[k]!.index, k);
    if (k > 0) assert.ok(BigInt(digests[k]!) > BigInt(digests[k - 1]!));
    assert.ok(verifyOrderedProof(tree.root, 9, evidenceItemHash(items[k]!), BigInt(digests[k]!), k, tree.prove(k)));
  }
  assert.throws(() => evidenceTree([entries[0]!, { ...entries[1]!, digest: entries[0]!.digest }]), /one position per signed digest/);
  assert.throws(() => evidenceTree([{ ...entries[0]!, digest: "0x12" as Hex }]));
});
