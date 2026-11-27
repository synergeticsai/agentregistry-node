import { test } from "node:test";
import assert from "node:assert/strict";
import { ZERO, agentKey } from "@ar/merkle";
import { encodeAbiParameters, encodePacked, getAddress, keccak256, stringToHex, type Address, type Hex } from "viem";
import { rankResolvers, resolveQueryKey, resolverSetRoot, searchQueryKey, verifySelection } from "../src/internal.ts";

const addr = (n: number): Address => getAddress(`0x${n.toString(16).padStart(40, "0")}`);
const OPS: Address[] = [addr(0xabc), addr(0x5), addr(0xffff_0000_1111), addr(0x1234_5678), addr(0x77), addr(0xdead_beef)];
const RAND: Hex = keccak256(stringToHex("randomness"));
const QK: Hex = keccak256(stringToHex("query"));
const REGISTRY: Hex = `0x${"ab".repeat(32)}`;

test("resolverSetRoot of the empty set is ZERO", () => {
  assert.equal(resolverSetRoot([]), ZERO);
});

test("resolverSetRoot = keccak256(abi.encode(address[])) of the lowercased, de-duplicated, ascending set", () => {
  const sorted = [...OPS].sort((a, b) => (BigInt(a) < BigInt(b) ? -1 : 1));
  const expected = keccak256(encodeAbiParameters([{ type: "address[]" }], [sorted]));
  assert.equal(resolverSetRoot(OPS), expected);
  assert.equal(resolverSetRoot([addr(1)]), keccak256(encodeAbiParameters([{ type: "address[]" }], [[addr(1)]])));
});

test("resolverSetRoot is independent of input order, case and duplicates", () => {
  const root = resolverSetRoot(OPS);
  assert.equal(resolverSetRoot([...OPS].reverse()), root);
  assert.equal(resolverSetRoot(OPS.map((a) => a.toLowerCase() as Address)), root);
  assert.equal(resolverSetRoot(OPS.map((a) => `0x${a.slice(2).toUpperCase()}` as Address)), root);
  assert.equal(resolverSetRoot([...OPS, OPS[0]!, OPS[3]!.toLowerCase() as Address]), root);
  assert.notEqual(resolverSetRoot(OPS.slice(1)), root);
});

test("resolverSetRoot rejects a malformed address", () => {
  assert.throws(() => resolverSetRoot(["0x1234" as Address]));
  assert.throws(() => resolverSetRoot([`0x${"zz".repeat(20)}` as Address]));
});

test("resolveQueryKey is agentKey(registryId, NFC(agentId))", () => {
  const nfc = "did:web:acme.example:agents:café";
  const nfd = "did:web:acme.example:agents:café";
  assert.equal(resolveQueryKey(REGISTRY, nfc), agentKey(REGISTRY, nfc));
  assert.equal(resolveQueryKey(REGISTRY, nfd), agentKey(REGISTRY, nfc));
  assert.notEqual(agentKey(REGISTRY, nfd), agentKey(REGISTRY, nfc));
  assert.throws(() => resolveQueryKey(REGISTRY, "bad\uD800"));
});

test("searchQueryKey = keccak256(utf8('search:' + minLevel + ':' + normalised query))", () => {
  assert.equal(searchQueryKey("invoice helper", 2), keccak256(stringToHex("search:2:invoice helper")));
  // NFC, trim, lowercase, whitespace runs collapse to one space
  assert.equal(searchQueryKey("  Invoice \t\n  HELPER ", 2), searchQueryKey("invoice helper", 2));
  assert.equal(searchQueryKey("Café", 0), keccak256(stringToHex("search:0:café")));
  assert.notEqual(searchQueryKey("invoice helper", 1), searchQueryKey("invoice helper", 2));
  assert.throws(() => searchQueryKey("x", -1));
  assert.throws(() => searchQueryKey("x", 1.5));
});

test("rankResolvers: score = keccak256(abi.encodePacked(randomness, queryKey, operator)), descending", () => {
  const ranked = rankResolvers(RAND, QK, OPS);
  const score = (a: Address) => BigInt(keccak256(encodePacked(["bytes32", "bytes32", "address"], [RAND, QK, a])));
  const expected = [...OPS].sort((a, b) => (score(b) > score(a) ? 1 : score(b) < score(a) ? -1 : 0));
  assert.deepEqual(ranked, expected);
  for (let i = 1; i < ranked.length; i++) assert.ok(score(ranked[i - 1]!) >= score(ranked[i]!));
});

test("rankResolvers is deterministic and independent of input order, case and duplicates", () => {
  const ranked = rankResolvers(RAND, QK, OPS);
  assert.deepEqual(rankResolvers(RAND, QK, [...OPS].reverse()), ranked);
  assert.deepEqual(rankResolvers(RAND, QK, OPS.map((a) => a.toLowerCase() as Address)), ranked);
  assert.deepEqual(rankResolvers(RAND, QK, [...OPS, ...OPS]), ranked);
  assert.equal(ranked.length, OPS.length);
  assert.deepEqual(rankResolvers(RAND, QK, []), []);
  // other randomness or another query reorders the set (with 6 operators a different order is overwhelmingly likely)
  assert.notDeepEqual(rankResolvers(keccak256(stringToHex("other")), QK, OPS), ranked);
  assert.notDeepEqual(rankResolvers(RAND, keccak256(stringToHex("other query")), OPS), ranked);
});

test("verifySelection accepts ranks 1..3 and rejects rank 4", () => {
  const ranked = rankResolvers(RAND, QK, OPS);
  const setRoot = resolverSetRoot(OPS);
  for (let i = 0; i < 3; i++) {
    const r = verifySelection({ operators: OPS, setRoot, randomness: RAND, queryKey: QK, operator: ranked[i]! });
    assert.deepEqual(r, { ok: true, rank: i + 1, reasons: [] });
  }
  const r4 = verifySelection({ operators: OPS, setRoot, randomness: RAND, queryKey: QK, operator: ranked[3]! });
  assert.equal(r4.ok, false);
  assert.equal(r4.rank, 4);
  assert.deepEqual(r4.reasons, ["rank 4 is above maxRank 3"]);
  // maxRank is configurable; the operator's case does not matter
  const r4b = verifySelection({ operators: OPS, setRoot, randomness: RAND, queryKey: QK, operator: ranked[3]!.toLowerCase() as Address, maxRank: 4 });
  assert.deepEqual(r4b, { ok: true, rank: 4, reasons: [] });
});

test("verifySelection rejects an operator outside the set", () => {
  const r = verifySelection({ operators: OPS, setRoot: resolverSetRoot(OPS), randomness: RAND, queryKey: QK, operator: addr(0x999) });
  assert.deepEqual(r, { ok: false, rank: null, reasons: ["operator is not in the resolver set"] });
});

test("verifySelection rejects a set whose root is not setRoot", () => {
  const ranked = rankResolvers(RAND, QK, OPS);
  const r = verifySelection({ operators: OPS.slice(0, 5), setRoot: resolverSetRoot(OPS), randomness: RAND, queryKey: QK, operator: ranked[0]! });
  assert.equal(r.ok, false);
  assert.ok(r.reasons.includes("operator set does not match setRoot"), r.reasons.join("; "));
  const empty = verifySelection({ operators: [], setRoot: ZERO, randomness: RAND, queryKey: QK, operator: ranked[0]! });
  assert.deepEqual(empty, { ok: false, rank: null, reasons: ["operator is not in the resolver set"] });
});

test("verifySelection never throws on malformed input", () => {
  const setRoot = resolverSetRoot(OPS);
  const bad: unknown[] = [
    null,
    { operators: OPS, setRoot, randomness: "0x12", queryKey: QK, operator: OPS[0] },
    { operators: OPS, setRoot, randomness: RAND, queryKey: "nope", operator: OPS[0] },
    { operators: OPS, setRoot: "0x", randomness: RAND, queryKey: QK, operator: OPS[0] },
    { operators: ["0x12"], setRoot, randomness: RAND, queryKey: QK, operator: OPS[0] },
    { operators: "x", setRoot, randomness: RAND, queryKey: QK, operator: OPS[0] },
    { operators: OPS, setRoot, randomness: RAND, queryKey: QK, operator: "0x12" },
    { operators: OPS, setRoot, randomness: RAND, queryKey: QK, operator: OPS[0], maxRank: 0 },
  ];
  for (const s of bad) {
    const r = verifySelection(s as never);
    assert.equal(r.ok, false);
    assert.equal(r.rank, null);
    assert.ok(r.reasons.length > 0);
  }
});
