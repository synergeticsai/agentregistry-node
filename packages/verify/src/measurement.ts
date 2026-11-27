import { getAddress, hashTypedData, recoverTypedDataAddress, type Address, type Hex } from "viem";
import { canonicalSignature } from "./answer.ts";

/**
 * A watcher's signed endpoint measurement (P4 plan "Watcher measurement (EIP-712)"), field for field. `observedAt`: unix
 * seconds; `probeId`: 32 random bytes chosen by the watcher (unique network-wide: the API stores each probe once).
 * Signed by the watcher's registered signer (the node's `signer_address`, bound on chain to its operator).
 */
export interface Measurement {
  agentKey: Hex;
  epoch: bigint;
  observedAt: bigint;
  up: boolean;
  httpStatus: number;
  latencyMs: number;
  probeId: Hex;
}

/** The EIP-712 domain inputs: `{ name: "AgentRegistryWatcher", version: "1", chainId }` (no verifying contract). */
export interface MeasurementDomain {
  chainId: number;
}

/** Exactly `Measurement(bytes32 agentKey,uint64 epoch,uint64 observedAt,bool up,uint16 httpStatus,uint32 latencyMs,bytes32 probeId)`. */
const MEASUREMENT_TYPES = {
  Measurement: [
    { name: "agentKey", type: "bytes32" },
    { name: "epoch", type: "uint64" },
    { name: "observedAt", type: "uint64" },
    { name: "up", type: "bool" },
    { name: "httpStatus", type: "uint16" },
    { name: "latencyMs", type: "uint32" },
    { name: "probeId", type: "bytes32" },
  ],
} as const;

const HEX32 = /^0x[0-9a-fA-F]{64}$/;
const UINT64_MAX = (1n << 64n) - 1n;
const isObj = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

function hex32(v: unknown, what: string): Hex {
  if (typeof v !== "string" || !HEX32.test(v)) throw new Error(`${what} is not 32-byte hex`);
  return v.toLowerCase() as Hex;
}
function uint64(v: unknown, what: string): bigint {
  if (typeof v !== "bigint" || v < 0n || v > UINT64_MAX) throw new Error(`${what} is not a uint64 bigint`);
  return v;
}
function uintN(v: unknown, max: number, what: string): number {
  if (typeof v !== "number" || !Number.isSafeInteger(v) || v < 0 || v > max) throw new Error(`${what} is not an integer in 0..${max}`);
  return v;
}

/** A validated copy of `m` (hex lowercased); throws on anything outside the EIP-712 types. */
function parseMeasurement(m: unknown): Measurement {
  if (!isObj(m)) throw new Error("measurement is not an object");
  if (typeof m.up !== "boolean") throw new Error("up is not a boolean");
  return {
    agentKey: hex32(m.agentKey, "agentKey"),
    epoch: uint64(m.epoch, "epoch"),
    observedAt: uint64(m.observedAt, "observedAt"),
    up: m.up,
    httpStatus: uintN(m.httpStatus, 0xffff, "httpStatus"),
    latencyMs: uintN(m.latencyMs, 0xffff_ffff, "latencyMs"),
    probeId: hex32(m.probeId, "probeId"),
  };
}

function parseDomain(d: unknown): MeasurementDomain {
  if (!isObj(d) || typeof d.chainId !== "number" || !Number.isSafeInteger(d.chainId) || d.chainId <= 0) throw new Error("chainId is not a positive integer");
  return { chainId: d.chainId };
}

/**
 * The viem typed-data object of a measurement (sign it with the watcher signer's `signTypedData`). Throws on a malformed
 * measurement or domain.
 */
export function measurementTypedData(m: Measurement, d: MeasurementDomain) {
  return {
    domain: { name: "AgentRegistryWatcher", version: "1", chainId: parseDomain(d).chainId },
    types: MEASUREMENT_TYPES,
    primaryType: "Measurement" as const,
    message: parseMeasurement(m),
  };
}

/** The measurement's EIP-712 digest. Throws on malformed input. */
export function hashMeasurement(m: Measurement, d: MeasurementDomain): Hex {
  return hashTypedData(measurementTypedData(m, d));
}

/**
 * The address that signed the measurement, or null for a malformed measurement, domain or signature, or a signature
 * that is not canonical (65 bytes, v 27/28, low s: one encoding per signature). Never throws.
 */
export async function recoverMeasurementSigner(m: Measurement, sig: Hex, d: MeasurementDomain): Promise<Address | null> {
  try {
    if (!canonicalSignature(sig)) return null;
    return getAddress(await recoverTypedDataAddress({ ...measurementTypedData(m, d), signature: sig }));
  } catch {
    return null;
  }
}
