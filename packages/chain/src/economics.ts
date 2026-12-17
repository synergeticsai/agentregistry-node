import type { Address, PublicClient } from "viem";
import { PriceReferenceAbi } from "./abis.ts";
import type { Deployment } from "./addresses.ts";

/**
 * USD ↔ stake-token conversions exactly as `PriceReference` does them on chain (spec delta §8.9.2), so a worker or API
 * computation in micro-USD (usd6) and the contract never disagree by a base unit:
 *
 *   toTokens(usd6)      = ceil (usd6 · 10^(dec + 2) / price8)   (required stakes: never under-asks)
 *   toTokensFloor(usd6) = floor(usd6 · 10^(dec + 2) / price8)   (payouts: never over-pays)
 *   toUsd6(tokens)      = floor(tokens · price8 / 10^(dec + 2))
 *
 * `price8` is USD per whole token with 8 decimals ($0.015 = 1_500_000), `dec` the token's decimals (18 for SGTX, 6 for
 * USDC, where `UnitPrice` makes price8 = 1e8 and the conversion the identity). Everything is bigint; no floats.
 */

/** $0.05: the income-floor price guard (`PriceReference.FLOOR_PRICE8`). */
export const FLOOR_PRICE8 = 5_000_000n;
/** SGTX decimals (TP §3). */
export const SGTX_DECIMALS = 18;

export type Rounding = "ceil" | "floor";

function scale(decimals: number): bigint {
  if (!Number.isInteger(decimals) || decimals < 0 || decimals > 36) throw new RangeError(`decimals out of range: ${decimals}`);
  return 10n ** BigInt(decimals + 2);
}

function checkPrice(price8: bigint): void {
  if (price8 <= 0n) throw new RangeError("price8 must be positive");
}

/** Tokens (base units) worth `usd6` micro-USD at `price8`. `ceil` = PriceReference.toTokens, `floor` = toTokensFloor. */
export function usd6ToTokens(usd6: bigint, price8: bigint, o: { decimals?: number; rounding?: Rounding } = {}): bigint {
  if (usd6 < 0n) throw new RangeError("usd6 must not be negative");
  checkPrice(price8);
  const num = usd6 * scale(o.decimals ?? SGTX_DECIMALS);
  return (o.rounding ?? "ceil") === "ceil" ? (num + price8 - 1n) / price8 : num / price8;
}

/** Micro-USD value of `tokens` base units at `price8`, rounded down (= PriceReference.toUsd6). */
export function tokensToUsd6(tokens: bigint, price8: bigint, o: { decimals?: number } = {}): bigint {
  if (tokens < 0n) throw new RangeError("tokens must not be negative");
  checkPrice(price8);
  return (tokens * price8) / scale(o.decimals ?? SGTX_DECIMALS);
}

/** max(price8, $0.05) (= PriceReference.floorPrice8 for a given price). */
export const floorPrice8Of = (price8: bigint): bigint => (price8 > FLOOR_PRICE8 ? price8 : FLOOR_PRICE8);

/** A whole-token amount as a decimal string ("1234.5"), trailing zeros dropped; for logs and operator output. */
export function formatTokenAmount(base: bigint, decimals = SGTX_DECIMALS): string {
  const neg = base < 0n;
  const v = neg ? -base : base;
  const unit = 10n ** BigInt(decimals);
  const whole = v / unit;
  const frac = (v % unit).toString().padStart(decimals, "0").replace(/0+$/, "");
  return `${neg ? "-" : ""}${whole}${frac ? `.${frac}` : ""}`;
}

/** usd6 as a dollar string with cents ("5000.00"), rounded down. */
export function formatUsd6(usd6: bigint): string {
  const neg = usd6 < 0n;
  const v = neg ? -usd6 : usd6;
  return `${neg ? "-" : ""}${v / 1_000_000n}.${((v % 1_000_000n) / 10_000n).toString().padStart(2, "0")}`;
}

/** What the deployment's PriceReference reports, read at one block. */
export interface PriceReading {
  priceReference: Address;
  /** the stored stake price (never reverts) and when it was set (unix seconds) */
  stakePrice8: bigint;
  stakeSetAt: bigint;
  /** `price8()`: undefined when the source is stale (the call reverts) */
  price8: bigint | undefined;
  /** `floorPrice8()`: max(price8, $0.05); undefined when price8 is */
  floorPrice8: bigint | undefined;
  decimals: number;
}

/**
 * Reads the deployment's `PriceReference` (SGTX deployments only; throws on a deployment without one). `price8()` and
 * `floorPrice8()` revert on a stale averager: they come back undefined, the stake price never does.
 */
export async function readPrice(client: PublicClient, deployment: Pick<Deployment, "contracts">, o: { blockNumber?: bigint } = {}): Promise<PriceReading> {
  const pr = deployment.contracts.PriceReference?.address;
  if (!pr) throw new Error("the deployment has no PriceReference (not an SGTX deployment)");
  const at = o.blockNumber !== undefined ? { blockNumber: o.blockNumber } : {};
  const [stake, decimals] = await Promise.all([
    client.readContract({ address: pr, abi: PriceReferenceAbi, functionName: "stakePrice8", ...at }),
    client.readContract({ address: pr, abi: PriceReferenceAbi, functionName: "tokenDecimals", ...at }),
  ]);
  const soft = async (fn: "price8" | "floorPrice8"): Promise<bigint | undefined> => {
    try {
      return await client.readContract({ address: pr, abi: PriceReferenceAbi, functionName: fn, ...at });
    } catch {
      return undefined;
    }
  };
  const [price8, floorPrice8] = await Promise.all([soft("price8"), soft("floorPrice8")]);
  return { priceReference: pr, stakePrice8: stake[0], stakeSetAt: BigInt(stake[1]), price8, floorPrice8, decimals: Number(decimals) };
}
