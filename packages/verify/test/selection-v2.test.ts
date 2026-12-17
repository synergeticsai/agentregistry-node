import { test } from "node:test";
import assert from "node:assert/strict";
import { ZERO } from "@ar/merkle";
import { encodeAbiParameters, getAddress, keccak256, stringToHex, toHex, type Address, type Hex } from "viem";
import {
  capWeights, drawV2, log2Fixed64, rankResolversWeighted, rankSet, resolverSetRoot, resolverSetRootV2, setRootOf, verifySelection, verifySelectionV2,
} from "../src/internal.ts";

// P7b-5: resolver selection protocol v2 (weighted rendezvous, smartcontracts/README "Resolver selection, protocol v2").
const addr = (n: number): Address => getAddress(`0x${n.toString(16).padStart(40, "0")}`);
const RAND: Hex = keccak256(stringToHex("randomness"));
const QK: Hex = keccak256(stringToHex("query"));
const M = [{ operator: addr(0xabc), weight: 3 }, { operator: addr(0x5), weight: 1 }, { operator: addr(0xdead_beef), weight: 7 }, { operator: addr(0x77), weight: 2 }];

test("v2 root order- and case-independent", () => {
  const sorted = [...M].sort((a, b) => (BigInt(a.operator) < BigInt(b.operator) ? -1 : 1));
  const want = keccak256(encodeAbiParameters([{ type: "uint8" }, { type: "address[]" }, { type: "uint32[]" }], [2, sorted.map((m) => m.operator.toLowerCase() as Address), sorted.map((m) => m.weight)]));
  assert.equal(resolverSetRootV2(M), want);
  assert.equal(resolverSetRootV2([...M].reverse()), want);
  assert.equal(resolverSetRootV2(M.map((m) => ({ ...m, operator: m.operator.toLowerCase() }))), want);
  assert.equal(resolverSetRootV2(M.map((m) => ({ ...m, operator: `0x${m.operator.slice(2).toUpperCase()}` }))), want);
  // the weights are committed, and v2 never equals v1 for the same operators
  assert.notEqual(resolverSetRootV2(M.map((m) => ({ ...m, weight: m.weight + 1 }))), want);
  assert.notEqual(want, resolverSetRoot(M.map((m) => m.operator)));
  assert.equal(resolverSetRootV2([]), ZERO);
  // malformed: a duplicate operator, weight 0 or past uint32
  assert.throws(() => resolverSetRootV2([...M, { operator: M[0]!.operator.toLowerCase(), weight: 1 }]));
  assert.throws(() => resolverSetRootV2([{ operator: addr(1), weight: 0 }]));
  assert.throws(() => resolverSetRootV2([{ operator: addr(1), weight: 2 ** 32 }]));
  // setRootOf picks the protocol from the stored rows; a mix throws
  assert.equal(setRootOf(M), want);
  assert.equal(setRootOf(M.map((m) => ({ operator: m.operator, weight: null }))), resolverSetRoot(M.map((m) => m.operator)));
  assert.throws(() => setRootOf([{ operator: addr(1), weight: 1 }, { operator: addr(2) }]));
});

test("log2Fixed64 vectors", () => {
  const ONE = 1n << 64n;
  assert.equal(log2Fixed64(1n), 0n);
  assert.equal(log2Fixed64(2n), ONE);
  assert.equal(log2Fixed64(1n << 255n), 255n * ONE);
  assert.equal(log2Fixed64(1n << 256n), 256n * ONE);
  // floor(log2(3) × 2^64) = 29 237 397 617 229 858 719 (exact to the last bit with the 64 squarings)
  assert.equal(log2Fixed64(3n), 29_237_397_617_229_858_719n);
  // monotone
  for (const x of [5n, 1000n, (1n << 200n) + 12345n]) assert.ok(log2Fixed64(x) < log2Fixed64(x + 1n) || log2Fixed64(x) === log2Fixed64(x + 1n));
  assert.throws(() => log2Fixed64(0n));
  assert.throws(() => log2Fixed64((1n << 256n) + 1n));
  // d is never negative
  assert.ok(drawV2(RAND, QK, addr(5)) >= 0n);
});

test("weighted ranking deterministic, distribution within 1% of weights over 100k draws", { timeout: 300_000 }, () => {
  const a = rankResolversWeighted(RAND, QK, M);
  assert.deepEqual(rankResolversWeighted(RAND, QK, [...M].reverse()), a);
  assert.deepEqual(rankSet(RAND, QK, M), a);
  assert.equal(a.length, 4);
  const set = [{ operator: addr(1), weight: 1 }, { operator: addr(2), weight: 2 }, { operator: addr(3), weight: 3 }, { operator: addr(4), weight: 4 }];
  const total = 10;
  const first = new Map<string, number>();
  const N = 100_000;
  for (let i = 0; i < N; i++) {
    const qk = keccak256(toHex(i, { size: 32 }));
    const top = rankResolversWeighted(RAND, qk, set)[0]!;
    first.set(top, (first.get(top) ?? 0) + 1);
  }
  for (const m of set) {
    const share = (first.get(m.operator) ?? 0) / N;
    assert.ok(Math.abs(share - m.weight / total) < 0.01, `${m.operator}: ${share} vs ${m.weight / total}`);
  }
});

test("client rejects a v2 answer whose rank > 3", () => {
  const set = Array.from({ length: 6 }, (_, i) => ({ operator: addr(i + 1), weight: i + 1 }));
  const root = resolverSetRootV2(set);
  const ranked = rankResolversWeighted(RAND, QK, set);
  for (let r = 0; r < 6; r++) {
    const v = verifySelectionV2({ members: set, setRoot: root, randomness: RAND, queryKey: QK, operator: ranked[r]! });
    assert.equal(v.rank, r + 1);
    assert.equal(v.ok, r < 3, `rank ${r + 1}`);
  }
  // a forged weight changes the root
  const forged = set.map((m) => (m.operator === ranked[5] ? { ...m, weight: 4_000_000_000 } : m));
  const v = verifySelectionV2({ members: forged, setRoot: root, randomness: RAND, queryKey: QK, operator: ranked[5]! });
  assert.equal(v.ok, false);
  assert.ok(v.reasons.includes("member set does not match setRoot"));
  // an operator outside the set
  assert.equal(verifySelectionV2({ members: set, setRoot: root, randomness: RAND, queryKey: QK, operator: addr(99) }).rank, null);
});

test("v1 still verifies before the cut-over epoch", () => {
  const ops = M.map((m) => m.operator);
  const root = resolverSetRoot(ops);
  const top = rankSet(RAND, QK, ops.map((operator) => ({ operator })))[0]!;
  assert.deepEqual(verifySelection({ operators: ops, setRoot: root, randomness: RAND, queryKey: QK, operator: top }), { ok: true, rank: 1, reasons: [] });
  // a v1 set checked as v2 (unit weights) does not match the v1 root
  assert.equal(verifySelectionV2({ members: ops.map((operator) => ({ operator, weight: 1 })), setRoot: root, randomness: RAND, queryKey: QK, operator: top }).ok, false);
});

test("new-node cap: a node in its first 90 days gets at most 0.5% of the weight", () => {
  const w = capWeights([{ operator: "a", raw: 10_000 }, { operator: "b", raw: 10_000 }, { operator: "new", raw: 10_000, capBps: 50 }]);
  const sum = w.reduce((s, x) => s + x.weight, 0);
  assert.ok(w[2]!.weight / sum <= 0.005 + 1e-9, String(w[2]!.weight / sum));
  assert.ok(w[2]!.weight / sum > 0.0049);
  assert.equal(w[0]!.weight, w[1]!.weight);
  // below its cap it keeps its raw share
  const small = capWeights([{ operator: "a", raw: 1_000_000 }, { operator: "new", raw: 1, capBps: 50 }]);
  assert.ok(small[1]!.weight < small[0]!.weight / 1000);
});

test("10% cap after GA: no operator above 10% of the weight", () => {
  const raws = [50, 20, 10, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5];
  const w = capWeights(raws.map((raw, i) => ({ operator: `o${i}`, raw, capBps: 1_000 })));
  const sum = w.reduce((s, x) => s + x.weight, 0);
  for (const x of w) assert.ok(x.weight / sum <= 0.1 + 1e-6, `${x.operator}: ${x.weight / sum}`);
  // water-filling: capping 50 and 20 pushes 10 over 10% too; the three are at exactly 10%, the ten others share 70%
  for (const i of [0, 1, 2]) assert.ok(Math.abs(w[i]!.weight / sum - 0.1) < 1e-6, `o${i}`);
  for (let i = 3; i < 13; i++) assert.ok(Math.abs(w[i]!.weight / sum - 0.07) < 1e-6, `o${i}`);
  // fewer than 10 operators: the cap cannot hold and the weights stay proportional
  const few = capWeights([{ operator: "a", raw: 3, capBps: 1_000 }, { operator: "b", raw: 1, capBps: 1_000 }]);
  assert.ok(Math.abs(few[0]!.weight / (few[0]!.weight + few[1]!.weight) - 0.75) < 1e-6);
});
