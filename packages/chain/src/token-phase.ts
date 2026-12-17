import type { PublicClient } from "viem";
import { SGTXAbi } from "./abis.ts";
import type { Deployment } from "./addresses.ts";

/**
 * The SGTX economics phase (spec delta "Pre-TGE operating model"): before the one-way `SGTX.unlock()` (the TGE) the
 * token is transfer-gated and the Work Pool pays from the EmissionsVault ADVANCE bucket; from the unlock on the fee
 * conversion, burn, income floor, seats, Stake Assist and the rest switch on. The unlock is read from the chain, never
 * configured: `SGTX.unlockedAt()` is 0 before it and the unlock time after it, set once.
 */
export type TokenPhase = "pre_tge" | "post_tge";

export interface TokenPhaseReading {
  phase: TokenPhase;
  /** unix seconds of the unlock; 0n before it */
  unlockedAt: bigint;
}

/** Reads `SGTX.unlockedAt()` (at `block` when given). Throws on a deployment without the real SGTX (token mode test / v1). */
export async function readTokenPhase(client: PublicClient, deployment: Pick<Deployment, "contracts">, block?: bigint): Promise<TokenPhaseReading> {
  const sgtx = deployment.contracts.SGTX?.address;
  if (!sgtx) throw new Error("the deployment has no SGTX (token mode test / v1): it has no token phase");
  const unlockedAt = BigInt(await client.readContract({ address: sgtx, abi: SGTXAbi, functionName: "unlockedAt", ...(block !== undefined ? { blockNumber: block } : {}) }));
  return { phase: unlockedAt === 0n ? "pre_tge" : "post_tge", unlockedAt };
}

/** The phase alone (see readTokenPhase). */
export async function tokenPhase(client: PublicClient, deployment: Pick<Deployment, "contracts">, block?: bigint): Promise<TokenPhase> {
  return (await readTokenPhase(client, deployment, block)).phase;
}

/** Month length of every P7 clock (vesting, emissions, payout slice): 365.2425 / 12 days. */
export const P7_MONTH_SEC = 2_629_746n;

/** Whole months since the unlock at `t` (unix seconds); 0 before or without the unlock (the contracts' `m`). */
export function monthsSinceUnlock(unlockedAt: bigint, t: bigint): bigint {
  if (unlockedAt === 0n || t <= unlockedAt) return 0n;
  return (t - unlockedAt) / P7_MONTH_SEC;
}

/** EmissionsVault.yearIndex at `t`: 0 before the unlock, then month / 12 + 1. */
export function emissionsYear(unlockedAt: bigint, t: bigint): number {
  if (unlockedAt === 0n || t < unlockedAt) return 0;
  return Number(monthsSinceUnlock(unlockedAt, t) / 12n) + 1;
}
