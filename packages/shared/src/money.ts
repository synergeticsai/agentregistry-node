/**
 * Money on the wire (ruling MAIN-M1): every money amount in a JSON response is a decimal STRING of integer micro-units
 * (never a JS number), in a field named `*MicroUsdc`, e.g. `stakeMicroUsdc: "5000000000"`.
 * The stake asset and its decimals are read through stakeAsset() only (ruling MAIN-T2: P7 swaps the stake asset), so no
 * other code hard-codes USDC's 6 decimals.
 */

export interface StakeAsset { symbol: string; decimals: number }

/** The asset nodes stake in and the decimals of its base unit (one read; P7 changes it here). */
export function stakeAsset(): StakeAsset {
  return { symbol: "USDC", decimals: 6 };
}

const CANONICAL = /^(0|[1-9]\d*)$/;

/** A non-negative integer amount of micro-units as its canonical decimal string. Throws RangeError for anything else. */
export function microUsdcString(v: bigint | number | string): string {
  if (typeof v === "bigint") {
    if (v < 0n) throw new RangeError("a money amount cannot be negative");
    return v.toString();
  }
  if (typeof v === "number") {
    if (!Number.isSafeInteger(v) || v < 0) throw new RangeError("a money amount must be a non-negative safe integer");
    return String(v);
  }
  if (typeof v !== "string" || !CANONICAL.test(v)) throw new RangeError("a money amount must be a canonical decimal string of integer micro-units");
  return v;
}

/** The bigint of a canonical decimal micro-unit string; throws RangeError for anything else. */
export function parseMicroUsdc(s: string): bigint {
  if (typeof s !== "string" || !CANONICAL.test(s)) throw new RangeError("a money amount must be a canonical decimal string of integer micro-units");
  return BigInt(s);
}

/** Micro-units of a whole number of stake-asset units (5000 → 5_000_000_000n). */
export function microFromWholeUsdc(whole: number): bigint {
  if (!Number.isSafeInteger(whole) || whole < 0) throw new RangeError("whole units must be a non-negative safe integer");
  return BigInt(whole) * 10n ** BigInt(stakeAsset().decimals);
}

/** Whole stake-asset units in an amount of micro-units, floored (for the deprecated number aliases only). */
export function wholeUsdc(micro: bigint | string): number {
  const v = typeof micro === "bigint" ? micro : parseMicroUsdc(micro);
  return Number(v / 10n ** BigInt(stakeAsset().decimals));
}
