type Hex = `0x${string}`;

// The quicknet constants and round clock, apart from the BLS code of drand.ts (P4 Task 11): a resolver node needs the
// round of `now` to bound an answer's drandRound, but never verifies a beacon, so it imports this module alone and does not
// ship the pairing library. drand.ts re-exports both; the values are unchanged.

/**
 * drand quicknet (scheme bls-unchained-g1-rfc9380: signatures on G1, the group public key on G2), copied from the drand
 * documentation. The API re-checks these against `/{chainHash}/info` at start (plan Task 12). `chainHash` is bare hex
 * (it is a URL path segment); `publicKey` is the 96-byte compressed G2 point.
 */
export const QUICKNET = Object.freeze({
  chainHash: "52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971",
  genesis: 1692803367,
  period: 3,
  schemeID: "bls-unchained-g1-rfc9380",
  publicKey: "0x83cf0f2896adee7eb8b5f01fcad3912212c437e0073e911fb90022d3e760183c8c4b450b6a0a6c3ac6a5776a2d1064510d1fec758c921cc22b0e17e63aaf4bcb5ed66304de9cf809bd274ca73bab4af5a6e9c76a4bc09e76eae8991ef5ece45a" as Hex,
} as const);

/** round(t) = floor((t − genesis) / period) + 1; 0 before genesis (no round yet). Throws on a non-finite time. */
export function drandRound(unixSec: number, info: { genesis: number; period: number } = QUICKNET): bigint {
  if (!Number.isFinite(unixSec)) throw new Error("unixSec is not a finite number");
  const t = Math.floor(unixSec);
  if (t < info.genesis) return 0n;
  return BigInt(Math.floor((t - info.genesis) / info.period)) + 1n;
}
