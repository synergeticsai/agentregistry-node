import type { Deployment } from "./addresses.ts";

/**
 * Fee discipline shared by every job that sends transactions (anchor, directory, kya): EIP-1559 fees from the node's
 * estimate, capped by MAX_FEE_PER_GAS_WEI and MAX_POST_COST_WEI (gasLimit × maxFeePerGas); a replacement of a stuck
 * transaction needs at least +12.5 % on both fees (what nodes require), or it is not sent and the job waits.
 */
export interface Fees { maxFeePerGas: bigint; maxPriorityFeePerGas: bigint }

const LOCAL_CHAIN_ID = 31337;
const GWEI = 1_000_000_000n;
const minOf = (...v: bigint[]) => v.reduce((a, b) => (a < b ? a : b));

/** MAX_FEE_PER_GAS_WEI as applied: undefined = default (unlimited on the local chain 31337, 2 gwei elsewhere); null = unlimited. */
export const perGasCap = (chainId: number, configured: bigint | null | undefined): bigint | null =>
  configured === undefined ? (chainId === LOCAL_CHAIN_ID ? null : 2n * GWEI) : configured;

/** ceil(× 1.125) of both fees: the minimum a node accepts as a replacement. */
export const bump = (f: Fees): Fees => ({ maxFeePerGas: (f.maxFeePerGas * 9n + 7n) / 8n, maxPriorityFeePerGas: (f.maxPriorityFeePerGas * 9n + 7n) / 8n });

/**
 * Applies MAX_FEE_PER_GAS_WEI, MAX_POST_COST_WEI (gasLimit × maxFeePerGas) and maxPriorityFeePerGas ≤ maxFeePerGas.
 * `capped` is true when the cap lowered anything.
 */
export function capFees(d: { deployment: Pick<Deployment, "chainId">; maxFeePerGasWei?: bigint | null; maxPostCostWei?: bigint }, gasLimit: bigint, f: Fees): { fees: Fees; capped: boolean } {
  const perGas = perGasCap(d.deployment.chainId, d.maxFeePerGasWei);
  const byCost = (d.maxPostCostWei ?? 2_000_000_000_000_000n) / gasLimit;
  const limit = perGas === null ? byCost : minOf(perGas, byCost);
  const maxFeePerGas = minOf(f.maxFeePerGas, limit);
  const maxPriorityFeePerGas = minOf(f.maxPriorityFeePerGas, maxFeePerGas);
  return { fees: { maxFeePerGas, maxPriorityFeePerGas }, capped: maxFeePerGas < f.maxFeePerGas || maxPriorityFeePerGas < f.maxPriorityFeePerGas };
}
