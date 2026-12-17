import { test } from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { concat, encodeAbiParameters, encodePacked, keccak256 } from "viem";
import {
  MerkleSumTree,
  ZERO,
  computeSumRoot,
  sortWorkLeaves,
  sumDepth,
  sumLeafHash,
  sumNodeHash,
  verifySumProof,
  workLeafContentHash,
  workLeafHash,
  workLeafKey,
  workLeafTree,
} from "../src/index.ts";
import type { Hex, SumLeaf, SumNode, WorkLeaf } from "../src/index.ts";

const rnd = (): Hex => `0x${randomBytes(32).toString("hex")}`;
const rint = (n: number): number => Math.floor(Math.random() * n);

// Independent encodings (viem, not the package's byte buffers).
const refLeaf = (c: Hex): Hex => keccak256(concat(["0x00", c]));
const refNode = (l: Hex, ls: bigint, r: Hex, rs: bigint, sep: bigint): Hex =>
  keccak256(encodePacked(["bytes1", "bytes32", "uint256", "bytes32", "uint256", "uint256"], ["0x01", l, ls, r, rs, sep]));

/** `n` leaves with strictly increasing random keys (gaps of 1-1000). */
function randomLeaves(n: number): SumLeaf[] {
  let key = BigInt(rint(1000));
  return Array.from({ length: n }, () => {
    key += BigInt(1 + rint(1000));
    return { hash: sumLeafHash(rnd()), weight: rint(5) === 0 ? 0n : BigInt(1 + rint(1_000_000)), key };
  });
}

test("leaf and node hashes are domain-separated keccak256 over 33 / 161 bytes", () => {
  const c = rnd();
  assert.equal(sumLeafHash(c), refLeaf(c));
  assert.notEqual(sumLeafHash(c), keccak256(c));
  const [l, r] = [rnd(), rnd()];
  assert.equal(sumNodeHash(l, 5n, r, 7n, 3n), refNode(l, 5n, r, 7n, 3n));
  assert.notEqual(sumNodeHash(l, 5n, r, 7n, 3n), sumNodeHash(r, 7n, l, 5n, 3n));
  assert.notEqual(sumNodeHash(l, 5n, r, 7n, 3n), sumNodeHash(l, 6n, r, 6n, 3n)); // sums are committed, not only their total
  assert.notEqual(sumNodeHash(l, 5n, r, 7n, 3n), sumNodeHash(l, 5n, r, 7n, 4n)); // so is the separator
  assert.throws(() => sumLeafHash("0x12" as Hex));
});

test("depth is ceil(log2(leafCount))", () => {
  const cases: [number, number][] = [[0, 0], [1, 0], [2, 1], [3, 2], [4, 2], [5, 3], [8, 3], [9, 4], [1024, 10], [1025, 11], [2 ** 32 - 1, 32]];
  for (const [n, d] of cases) assert.equal(sumDepth(n), d, `depth(${n})`);
});

test("empty, single-leaf and hand-built three-leaf trees (separators: largest key of the left subtree)", () => {
  const empty = new MerkleSumTree([]);
  assert.equal(empty.root, ZERO);
  assert.equal(empty.sum, 0n);
  const a: SumLeaf = { hash: sumLeafHash(rnd()), weight: 7n, key: 10n };
  const one = new MerkleSumTree([a]);
  assert.equal(one.root, a.hash);
  assert.equal(one.sum, 7n);
  assert.deepEqual(one.prove(0), { index: 0, siblings: [] });
  // three leaves pad to four: node(node(a, b), node(c, empty))
  const b: SumLeaf = { hash: sumLeafHash(rnd()), weight: 0n, key: 20n };
  const c: SumLeaf = { hash: sumLeafHash(rnd()), weight: 11n, key: 30n };
  const t = new MerkleSumTree([a, b, c]);
  const ab = refNode(a.hash, 7n, b.hash, 0n, 10n);
  const c0 = refNode(c.hash, 11n, ZERO, 0n, 30n);
  assert.equal(t.root, refNode(ab, 7n, c0, 11n, 20n));
  assert.equal(t.sum, 18n);
  assert.deepEqual(t.prove(2), { index: 2, siblings: [{ hash: ZERO, sum: 0n, sep: 30n }, { hash: ab, sum: 7n, sep: 20n }] });
  assert.deepEqual(t.range(0), { start: 0n, end: 7n });
  assert.deepEqual(t.range(1), { start: 7n, end: 7n });
  assert.deepEqual(t.range(2), { start: 7n, end: 18n });
  assert.equal(t.find(6n), 0);
  assert.equal(t.find(7n), 2); // the zero-weight leaf owns nothing
  assert.equal(t.find(17n), 2);
  assert.throws(() => t.find(18n));
  assert.throws(() => t.prove(3)); // padding is not a leaf
});

test("keys must strictly increase", () => {
  const l = (key: bigint): SumLeaf => ({ hash: sumLeafHash(rnd()), weight: 1n, key });
  assert.throws(() => new MerkleSumTree([l(2n), l(2n)]), /strictly increase/);
  assert.throws(() => new MerkleSumTree([l(3n), l(2n)]), /strictly increase/);
  assert.throws(() => new MerkleSumTree([l(-1n)]));
  assert.throws(() => new MerkleSumTree([l(1n << 256n)]));
  assert.equal(new MerkleSumTree([l(0n), l((1n << 256n) - 1n)]).leafCount, 2);
});

test("200 random trees: every proof verifies and is ordered, ranges partition [0, sum), find agrees", () => {
  for (let it = 0; it < 200; it++) {
    const leaves = randomLeaves(1 + rint(70));
    const t = new MerkleSumTree(leaves);
    let cum = 0n;
    for (let i = 0; i < leaves.length; i++) {
      const p = t.prove(i);
      assert.equal(p.siblings.length, sumDepth(leaves.length));
      assert.equal(computeSumRoot(leaves[i]!.hash, leaves[i]!.weight, leaves[i]!.key, i, p.siblings)!.ordered, true);
      const v = verifySumProof(t.root, t.sum, leaves.length, leaves[i]!.hash, leaves[i]!.weight, leaves[i]!.key, p);
      assert.deepEqual(v, { start: cum, end: cum + leaves[i]!.weight });
      assert.deepEqual(t.range(i), v);
      if (leaves[i]!.weight > 0n) {
        assert.equal(t.find(cum), i);
        assert.equal(t.find(cum + leaves[i]!.weight - 1n), i);
      }
      cum += leaves[i]!.weight;
    }
    assert.equal(cum, t.sum);
  }
});

test("verifySumProof rejects tampered sums, hashes, separators, keys, indices, depth, weight and total", () => {
  const leaves = randomLeaves(13).map((l) => ({ ...l, weight: l.weight + 1n }));
  const t = new MerkleSumTree(leaves);
  const i = 6;
  const p = t.prove(i);
  const ok = (proof = p, weight = leaves[i]!.weight, total = t.sum, n = 13, key = leaves[i]!.key) =>
    verifySumProof(t.root, total, n, leaves[i]!.hash, weight, key, proof) !== null;
  assert.ok(ok());
  for (let d = 0; d < p.siblings.length; d++) {
    const s = structuredClone(p);
    s.siblings[d]!.sum += 1n;
    assert.ok(!ok(s), `sum at ${d}`);
    const h = structuredClone(p);
    h.siblings[d]!.hash = rnd();
    assert.ok(!ok(h), `hash at ${d}`);
    const x = structuredClone(p);
    x.index ^= 1 << d;
    assert.ok(!ok(x), `index bit ${d}`);
    const q = structuredClone(p);
    q.siblings[d]!.sep += 1n;
    assert.ok(!ok(q), `sep at ${d}`);
  }
  // the key is not in the leaf hash, but must sit between its neighbours' keys
  assert.ok(!ok(p, leaves[i]!.weight, t.sum, 13, leaves[i - 1]!.key));
  assert.ok(!ok(p, leaves[i]!.weight, t.sum, 13, leaves[i + 1]!.key));
  assert.ok(ok(p, leaves[i]!.weight, t.sum, 13, leaves[i - 1]!.key + 1n)); // any key in (prev, next] keeps the order
  const swapped = structuredClone(p);
  [swapped.siblings[0], swapped.siblings[1]] = [swapped.siblings[1]!, swapped.siblings[0]!];
  assert.ok(!ok(swapped));
  assert.ok(!ok({ index: i, siblings: p.siblings.slice(1) })); // too short
  assert.ok(!ok({ index: i, siblings: [...p.siblings, { hash: ZERO, sum: 0n, sep: 0n }] })); // too long
  assert.ok(!ok(p, leaves[i]!.weight + 1n));
  assert.ok(!ok(p, leaves[i]!.weight, t.sum + 1n)); // committed total != root sum
  assert.ok(!ok(p, leaves[i]!.weight, t.sum, 17)); // a leafCount of another depth (5 levels, not 4)
  assert.ok(ok(p, leaves[i]!.weight, t.sum, 16)); // leafCount only fixes the depth and the index bound
  assert.ok(!ok({ index: 13, siblings: t.prove(12).siblings }, leaves[12]!.weight, t.sum, 13, leaves[12]!.key)); // padding index
  assert.equal(computeSumRoot("0x1234" as Hex, 1n, 0n, 0, []), null);
  assert.equal(computeSumRoot(rnd(), -1n, 0n, 0, []), null);
  assert.equal(computeSumRoot(rnd(), 1n << 64n, 0n, 0, []), null);
  assert.equal(computeSumRoot(rnd(), 1n, -1n, 0, []), null);
});

test("order lemma: in any tree (repeated keys, arbitrary separators) the ordered positions have strictly increasing keys", () => {
  for (let it = 0; it < 300; it++) {
    const n = 2 + rint(40);
    const d = sumDepth(n);
    const keys = Array.from({ length: n }, () => BigInt(rint(6)));
    let lv: { h: Hex; s: bigint }[] = Array.from({ length: 2 ** d }, (_, i) =>
      i < n ? { h: sumLeafHash(rnd()), s: 1n } : { h: ZERO, s: 0n });
    const levels = [lv];
    const seps: bigint[][] = [];
    while (lv.length > 1) {
      const sp: bigint[] = [];
      const up: { h: Hex; s: bigint }[] = [];
      for (let i = 0; i < lv.length; i += 2) {
        const sep = BigInt(rint(7));
        sp.push(sep);
        up.push({ h: sumNodeHash(lv[i]!.h, lv[i]!.s, lv[i + 1]!.h, lv[i + 1]!.s, sep), s: lv[i]!.s + lv[i + 1]!.s });
      }
      seps.push(sp);
      levels.push(up);
      lv = up;
    }
    const root = lv[0]!.h;
    let last = -1n;
    for (let p = 0; p < n; p++) {
      const siblings: SumNode[] = [];
      for (let l = 0, k = p; l < d; l++, k >>= 1) siblings.push({ hash: levels[l]![k ^ 1]!.h, sum: levels[l]![k ^ 1]!.s, sep: seps[l]![k >> 1]! });
      const r = computeSumRoot(levels[0]![p]!.h, 1n, keys[p]!, p, siblings)!;
      assert.equal(r.root, root);
      if (!r.ordered) continue;
      assert.ok(keys[p]! > last, `ordered position ${p} repeats or lowers a key`);
      last = keys[p]!;
    }
  }
});

test("weights are uint64 and the root sum must fit totalWeighted (uint64)", () => {
  const max = (1n << 64n) - 1n;
  assert.equal(new MerkleSumTree([{ hash: sumLeafHash(rnd()), weight: max, key: 1n }]).sum, max);
  assert.throws(() => new MerkleSumTree([{ hash: sumLeafHash(rnd()), weight: max + 1n, key: 1n }]));
  assert.throws(() => new MerkleSumTree([{ hash: sumLeafHash(rnd()), weight: max, key: 1n }, { hash: sumLeafHash(rnd()), weight: 1n, key: 2n }]));
  assert.throws(() => new MerkleSumTree([{ hash: sumLeafHash(rnd()), weight: -1n, key: 1n }]));
});

test("work leaves: content hash is abi.encode of the 7 fields, key operator << 8 | role, one leaf per operator and role", () => {
  const l: WorkLeaf = {
    hour: 500_000n,
    operator: "0x00000000000000000000000000000000000000aa",
    role: 1,
    units: 7n,
    weightedUnits: 9n,
    evidenceRoot: rnd(),
    itemCount: 5,
  };
  const enc = encodeAbiParameters(
    [{ type: "uint64" }, { type: "address" }, { type: "uint8" }, { type: "uint64" }, { type: "uint64" }, { type: "bytes32" }, { type: "uint32" }],
    [l.hour, l.operator, l.role, l.units, l.weightedUnits, l.evidenceRoot, l.itemCount],
  );
  assert.equal(enc.length, 2 + 7 * 64);
  assert.equal(workLeafContentHash(l), keccak256(enc));
  assert.equal(workLeafHash(l), refLeaf(keccak256(enc)));
  assert.equal(workLeafKey(l), (0xaan << 8n) | 1n);
  const w: WorkLeaf = { ...l, role: 2, weightedUnits: 1n }; // the same operator as a watcher: another key
  const t = workLeafTree([l, w]);
  assert.equal(t.sum, 10n);
  assert.equal(t.root, refNode(workLeafHash(l), 9n, workLeafHash(w), 1n, workLeafKey(l)));
  // two leaves of one operator and role cannot form a tree; sortWorkLeaves orders and refuses duplicates
  assert.throws(() => workLeafTree([l, { ...l, weightedUnits: 1n }]), /strictly increase/);
  assert.throws(() => workLeafTree([w, l]), /strictly increase/);
  assert.deepEqual(sortWorkLeaves([w, l]), [l, w]);
  assert.throws(() => sortWorkLeaves([l, { ...l, units: 1n }]), /one leaf per operator and role/);
  assert.throws(() => workLeafKey({ operator: "0x12" as Hex, role: 1 }));
  assert.throws(() => workLeafKey({ operator: l.operator, role: 256 }));
});
