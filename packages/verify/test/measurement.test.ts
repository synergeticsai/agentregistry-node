import { test } from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { concat, encodeAbiParameters, keccak256, toBytes, toHex, type Hex } from "viem";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { hashMeasurement, measurementTypedData, recoverMeasurementSigner, type Measurement } from "../src/internal.ts";

/**
 * P4 Task 14: the watcher's EIP-712 Measurement (plan "Watcher measurement"): domain { name: "AgentRegistryWatcher",
 * version: "1", chainId } (no verifyingContract), type
 * Measurement(bytes32 agentKey,uint64 epoch,uint64 observedAt,bool up,uint16 httpStatus,uint32 latencyMs,bytes32 probeId).
 */

const D = { chainId: 31337 };
const rand32 = (): Hex => toHex(randomBytes(32));
const SECP256K1_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const key = generatePrivateKey();
const account = privateKeyToAccount(key);
const M: Measurement = { agentKey: rand32(), epoch: 12n, observedAt: 1_800_000_000n, up: true, httpStatus: 200, latencyMs: 87, probeId: rand32() };
const sign = (m: Measurement, d = D, k = account) => k.signTypedData(measurementTypedData(m, d));

test("measurement digest is the EIP-712 hash of the exact plan type and domain", () => {
  const typeHash = keccak256(toBytes("Measurement(bytes32 agentKey,uint64 epoch,uint64 observedAt,bool up,uint16 httpStatus,uint32 latencyMs,bytes32 probeId)"));
  const structHash = keccak256(encodeAbiParameters(
    [{ type: "bytes32" }, { type: "bytes32" }, { type: "uint64" }, { type: "uint64" }, { type: "bool" }, { type: "uint16" }, { type: "uint32" }, { type: "bytes32" }],
    [typeHash, M.agentKey, M.epoch, M.observedAt, M.up, M.httpStatus, M.latencyMs, M.probeId],
  ));
  const domainType = keccak256(toBytes("EIP712Domain(string name,string version,uint256 chainId)"));
  const separator = keccak256(encodeAbiParameters(
    [{ type: "bytes32" }, { type: "bytes32" }, { type: "bytes32" }, { type: "uint256" }],
    [domainType, keccak256(toBytes("AgentRegistryWatcher")), keccak256(toBytes("1")), 31337n],
  ));
  assert.equal(hashMeasurement(M, D), keccak256(concat(["0x1901", separator, structHash])));
  assert.notEqual(hashMeasurement(M, { chainId: 1 }), hashMeasurement(M, D), "the chain id is in the domain");
  assert.notEqual(hashMeasurement({ ...M, up: false }, D), hashMeasurement(M, D));
});

test("recoverMeasurementSigner returns the signer and binds every field and the chain", async () => {
  const sig = await sign(M);
  assert.equal(await recoverMeasurementSigner(M, sig, D), account.address);
  // upper-case hex in the inputs is the same measurement
  assert.equal(await recoverMeasurementSigner({ ...M, agentKey: M.agentKey.toUpperCase().replace("0X", "0x") as Hex }, sig, D), account.address);
  for (const changed of [{ ...M, epoch: 13n }, { ...M, observedAt: M.observedAt + 1n }, { ...M, up: false }, { ...M, httpStatus: 500 }, { ...M, latencyMs: 88 }, { ...M, probeId: rand32() }, { ...M, agentKey: rand32() }]) {
    assert.notEqual(await recoverMeasurementSigner(changed, sig, D), account.address);
  }
  assert.notEqual(await recoverMeasurementSigner(M, sig, { chainId: 8453 }), account.address);
  assert.notEqual(await recoverMeasurementSigner(M, await sign(M, D, privateKeyToAccount(generatePrivateKey())), D), account.address);
});

test("recoverMeasurementSigner never throws: malformed inputs and non-canonical signatures give null", async () => {
  const sig = await sign(M);
  const r = BigInt(sig.slice(0, 66));
  const s = BigInt(`0x${sig.slice(66, 130)}`);
  const v = Number.parseInt(sig.slice(130), 16);
  const highS = `0x${r.toString(16).padStart(64, "0")}${(SECP256K1_N - s).toString(16).padStart(64, "0")}${(v === 27 ? 28 : 27).toString(16)}` as Hex;
  const v01 = `${sig.slice(0, 130)}${(v - 27).toString(16).padStart(2, "0")}` as Hex;
  for (const bad of [highS, v01, sig.slice(0, 130) as Hex, `${sig}00` as Hex, "0x" as Hex, "nope" as Hex, undefined as unknown as Hex]) {
    assert.equal(await recoverMeasurementSigner(M, bad, D), null);
  }
  const malformed: unknown[] = [
    null, {}, { ...M, agentKey: "0x12" }, { ...M, probeId: 5 }, { ...M, epoch: 1 }, { ...M, epoch: -1n }, { ...M, epoch: 1n << 64n },
    { ...M, observedAt: "1" }, { ...M, up: "true" }, { ...M, httpStatus: 65_536 }, { ...M, httpStatus: 1.5 }, { ...M, httpStatus: -1 },
    { ...M, latencyMs: 2 ** 32 }, { ...M, latencyMs: Number.NaN },
  ];
  for (const m of malformed) assert.equal(await recoverMeasurementSigner(m as Measurement, sig, D), null, JSON.stringify(m, (_k, x) => (typeof x === "bigint" ? `${x}n` : x)));
  for (const d of [null, {}, { chainId: 0 }, { chainId: "31337" }, { chainId: 1.5 }]) assert.equal(await recoverMeasurementSigner(M, sig, d as { chainId: number }), null);
  assert.throws(() => measurementTypedData({ ...M, httpStatus: 70_000 }, D), /httpStatus/);
});

test("@ar/verify/measurement is a browser-safe subpath export (no node: import in its relative import chain)", async () => {
  const { readFileSync } = await import("node:fs");
  const { dirname, join, resolve } = await import("node:path");
  const { fileURLToPath } = await import("node:url");
  const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
  const pkg = JSON.parse(readFileSync(join(root, "package.json"), "utf8")) as { exports: Record<string, { types: string; default: string }> };
  assert.deepEqual(pkg.exports["./measurement"], { types: "./dist/measurement.d.ts", default: "./dist/measurement.js" });
  const seen = new Set<string>();
  const walk = (file: string) => {
    if (seen.has(file)) return;
    seen.add(file);
    for (const [, spec] of readFileSync(file, "utf8").matchAll(/^import\s[^;]*?from\s+"([^"]+)"/gms)) {
      assert.ok(!spec!.startsWith("node:"), `${file} imports ${spec}`);
      if (spec!.startsWith(".")) walk(resolve(dirname(file), spec!));
    }
  };
  walk(join(root, "src", "measurement.ts"));
  assert.ok(!seen.has(join(root, "src", "kya.ts")) && !seen.has(join(root, "src", "index.ts")), [...seen].join(", "));
});
