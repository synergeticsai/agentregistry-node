import { test } from "node:test";
import assert from "node:assert/strict";
import { bls12_381 } from "@noble/curves/bls12-381";
import { QUICKNET, beaconRandomness, devBeacon, drandRound, verifyBeacon } from "../src/internal.ts";

type Hex = `0x${string}`;
const seed = (b: number) => new Uint8Array(32).fill(b);
const flip = (h: Hex, byte: number): Hex => {
  const b = Buffer.from(h.slice(2), "hex");
  b[byte] = b[byte]! ^ 0x01;
  return `0x${b.toString("hex")}`;
};

test("QUICKNET constants are the pinned quicknet values", () => {
  assert.equal(QUICKNET.chainHash, "52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971");
  assert.equal(QUICKNET.genesis, 1692803367);
  assert.equal(QUICKNET.period, 3);
  assert.equal(QUICKNET.schemeID, "bls-unchained-g1-rfc9380");
});

test("QUICKNET.publicKey is 96 bytes and a valid G2 point (not the identity)", () => {
  assert.match(QUICKNET.publicKey, /^0x[0-9a-f]{192}$/);
  const p = bls12_381.G2.ProjectivePoint.fromHex(QUICKNET.publicKey.slice(2));
  p.assertValidity();
  assert.equal(p.equals(bls12_381.G2.ProjectivePoint.ZERO), false);
});

test("a published quicknet beacon (round 1000) verifies against the pinned key, and its randomness is sha256(signature)", () => {
  const b = {
    round: 1000n,
    signature: "0xb44679b9a59af2ec876b1a6b1ad52ea9b1615fc3982b19576350f93447cb1125e342b73a8dd2bacbe47e4b6b63ed5e39" as Hex,
  };
  assert.equal(verifyBeacon(b), true);
  assert.equal(beaconRandomness(b.signature), "0xfe290beca10872ef2fb164d2aa4442de4566183ec51c56ff3cd603d930e54fdd");
  assert.equal(verifyBeacon({ ...b, round: 1001n }), false);
});

test("drandRound: genesis is round 1, genesis+3 is round 2, before genesis is 0", () => {
  assert.equal(drandRound(QUICKNET.genesis), 1n);
  assert.equal(drandRound(QUICKNET.genesis + 1), 1n);
  assert.equal(drandRound(QUICKNET.genesis + 2), 1n);
  assert.equal(drandRound(QUICKNET.genesis + 3), 2n);
  assert.equal(drandRound(QUICKNET.genesis + 3 * 999), 1000n);
  assert.equal(drandRound(QUICKNET.genesis + 3.9), 2n);
  assert.equal(drandRound(QUICKNET.genesis - 1), 0n);
  assert.equal(drandRound(100, { genesis: 10, period: 30 }), 4n);
});

test("devBeacon signatures verify against its own key, with randomness = sha256(signature)", () => {
  const dev = devBeacon(seed(7));
  assert.match(dev.publicKey, /^0x[0-9a-f]{192}$/);
  for (const round of [1n, 2n, 123_456n, (1n << 64n) - 1n]) {
    const b = dev.beacon(round);
    assert.equal(b.round, round);
    assert.match(b.signature, /^0x[0-9a-f]{96}$/);
    assert.equal(b.randomness, beaconRandomness(b.signature));
    assert.equal(verifyBeacon(b, dev.publicKey), true);
  }
  // deterministic per seed
  assert.equal(devBeacon(seed(7)).beacon(5n).signature, dev.beacon(5n).signature);
  assert.notEqual(devBeacon(seed(8)).publicKey, dev.publicKey);
});

test("a flipped byte, another round, the wrong key or the quicknet key fail", () => {
  const dev = devBeacon(seed(7));
  const b = dev.beacon(42n);
  for (const byte of [0, 10, 47]) assert.equal(verifyBeacon({ ...b, signature: flip(b.signature, byte) }, dev.publicKey), false);
  assert.equal(verifyBeacon({ ...b, round: 43n }, dev.publicKey), false);
  assert.equal(verifyBeacon(b, devBeacon(seed(9)).publicKey), false);
  assert.equal(verifyBeacon(b), false);
  assert.equal(verifyBeacon(b, flip(dev.publicKey, 50)), false);
});

test("garbage input returns false and never throws", () => {
  const dev = devBeacon(seed(7));
  const b = dev.beacon(42n);
  const inf1 = `0xc0${"00".repeat(47)}` as Hex; // compressed G1 identity
  const inf2 = `0xc0${"00".repeat(95)}` as Hex; // compressed G2 identity
  const cases: unknown[][] = [
    [{ round: 42n, signature: "0x" }, dev.publicKey],
    [{ round: 42n, signature: "0x1234" }, dev.publicKey],
    [{ round: 42n, signature: b.signature.slice(2) }, dev.publicKey],
    [{ round: 42n, signature: `${b.signature}00` }, dev.publicKey],
    [{ round: 42n, signature: `0x${"zz".repeat(48)}` }, dev.publicKey],
    [{ round: 42n, signature: `0x${"ff".repeat(48)}` }, dev.publicKey],
    [{ round: 42, signature: b.signature }, dev.publicKey],
    [{ round: "42", signature: b.signature }, dev.publicKey],
    [{ round: 0n, signature: b.signature }, dev.publicKey],
    [{ round: -1n, signature: b.signature }, dev.publicKey],
    [{ round: 1n << 64n, signature: b.signature }, dev.publicKey],
    [{ round: 42n, signature: b.signature }, "0x"],
    [{ round: 42n, signature: b.signature }, `0x${"ff".repeat(96)}`],
    [{ round: 42n, signature: b.signature }, b.signature],
    [{ round: 42n, signature: b.signature }, 7],
    [null, dev.publicKey],
    [undefined, dev.publicKey],
    ["beacon", dev.publicKey],
    // the identity signature with the identity key would satisfy the pairing equation: both are rejected
    [{ round: 42n, signature: inf1 }, inf2],
    [{ round: 42n, signature: inf1 }, dev.publicKey],
    [{ round: 42n, signature: b.signature }, inf2],
  ];
  for (const [beacon, key] of cases) {
    assert.equal(verifyBeacon(beacon as never, key as never), false, JSON.stringify([beacon, key], (_k, v) => (typeof v === "bigint" ? `${v}n` : v)));
  }
});

test("beaconRandomness rejects a signature that is not hex", () => {
  assert.throws(() => beaconRandomness("0xnothex" as Hex));
});

test("devBeacon rejects an empty or non-byte seed and rounds outside uint64 1..", () => {
  assert.throws(() => devBeacon(new Uint8Array(0)));
  assert.throws(() => devBeacon("seed" as never));
  const dev = devBeacon(seed(1));
  assert.throws(() => dev.beacon(0n));
  assert.throws(() => dev.beacon(1n << 64n));
});
