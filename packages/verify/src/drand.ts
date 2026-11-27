import { bls12_381 } from "@noble/curves/bls12-381.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";
import { QUICKNET, drandRound } from "./quicknet.ts";

export { QUICKNET, drandRound };

type Hex = `0x${string}`;

/** RFC 9380 hash-to-G1 domain separation tag of the unchained G1 scheme. */
export const DRAND_DST = "BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_";

const UINT64_MAX = (1n << 64n) - 1n;
const G1 = bls12_381.G1.ProjectivePoint;
const G2 = bls12_381.G2.ProjectivePoint;

/** The signed message of a round: sha256(uint64_be(round)). */
function roundMessage(round: bigint): Uint8Array {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, round);
  return sha256(b);
}

function bytesOf(h: unknown, len: number): Uint8Array | null {
  if (typeof h !== "string" || h.length !== 2 + 2 * len || !/^0x[0-9a-fA-F]*$/.test(h)) return null;
  return hexToBytes(h.slice(2));
}

/**
 * True when `signature` is a valid BLS signature (G1, DST above) by `publicKey` (G2) over sha256(uint64_be(round)).
 * Both points must decode, lie in their prime-order subgroups and not be the identity (the identity key and signature
 * would satisfy the pairing equation for every message). Never throws: malformed input is false.
 */
export function verifyBeacon(b: { round: bigint; signature: Hex }, publicKey: Hex = QUICKNET.publicKey): boolean {
  try {
    if (typeof b !== "object" || b === null) return false;
    if (typeof b.round !== "bigint" || b.round < 1n || b.round > UINT64_MAX) return false;
    const sigBytes = bytesOf(b.signature, 48);
    const pkBytes = bytesOf(publicKey, 96);
    if (!sigBytes || !pkBytes) return false;
    const S = G1.fromHex(sigBytes);
    const P = G2.fromHex(pkBytes);
    S.assertValidity();
    P.assertValidity();
    if (S.equals(G1.ZERO) || P.equals(G2.ZERO)) return false;
    return bls12_381.verifyShortSignature(S, roundMessage(b.round), P, { DST: DRAND_DST });
  } catch {
    return false;
  }
}

/** randomness = sha256(signature). Throws when the signature is not hex. */
export function beaconRandomness(signature: Hex): Hex {
  if (typeof signature !== "string" || !/^0x([0-9a-fA-F]{2})+$/.test(signature)) throw new Error("signature is not hex");
  return `0x${bytesToHex(sha256(hexToBytes(signature.slice(2))))}`;
}

export interface Beacon {
  round: bigint;
  signature: Hex;
  randomness: Hex;
}

/**
 * A LOCAL BLS beacon for tests and the dev stack ONLY (never production): a key derived from `seed`, a G2 public key
 * and G1 signatures with the same DST and message rule as quicknet, so verifyBeacon(beacon, publicKey) holds.
 * Deterministic per seed. Throws on an empty seed or a round outside 1..2^64-1.
 */
export function devBeacon(seed: Uint8Array): { publicKey: Hex; beacon(round: bigint): Beacon } {
  if (!(seed instanceof Uint8Array) || seed.length === 0) throw new Error("devBeacon: seed must be non-empty bytes");
  const tag = new TextEncoder().encode("agent-registry dev beacon v1:");
  const material = new Uint8Array(tag.length + seed.length);
  material.set(tag);
  material.set(seed, tag.length);
  const r = bls12_381.params.r;
  const sk = (BigInt(`0x${bytesToHex(sha256(material))}`) % (r - 1n)) + 1n;
  const publicKey: Hex = `0x${bytesToHex(bls12_381.getPublicKeyForShortSignatures(sk))}`;
  return {
    publicKey,
    beacon(round: bigint): Beacon {
      if (typeof round !== "bigint" || round < 1n || round > UINT64_MAX) throw new Error("devBeacon: round is not in 1..2^64-1");
      const signature: Hex = `0x${bytesToHex(bls12_381.signShortSignature(roundMessage(round), sk, { DST: DRAND_DST }))}`;
      return { round, signature, randomness: beaconRandomness(signature) };
    },
  };
}
