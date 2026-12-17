import type { Address } from "viem";
import type { Deployment } from "./addresses.ts";

/**
 * Which stake token a deployment runs on, read from the deployment file alone (no RPC). It is the one switch that makes the
 * same code serve every environment: dev and stg mount a Base Sepolia deployment, prod a Base mainnet one, and the
 * environment's features (open testnet, faucet, payouts) must fit the token that deployment stakes.
 *
 *  - "test": the TEST-ONLY TestSGTX (smartcontracts DEPLOY_PROFILE=testnet; Base Sepolia 84532 and the local chain only).
 *    The open testnet: faucet, flat test rewards, open mode.
 *  - "sgtx": the real SGTX and the P7 economics (STAKE_TOKEN=sgtx): transfer-gated until the TGE unlock, stakes sponsored
 *    by the Community Safe, rewards through WorkSettlement / WorkPool V2. Base mainnet, or a Base Sepolia rehearsal.
 *  - "v1": the V1 pool without either token entry: USDC stakes (local chain, rehearsals) or the L-R81 mainnet kit's
 *    existing SGTX_ADDRESS (launch mode: credits only, payouts hard-off).
 */
export type TokenMode = "test" | "sgtx" | "v1";

export function tokenModeOf(d: Pick<Deployment, "contracts">): TokenMode {
  // loadDeployment already refuses a deployment holding both
  if (d.contracts.SGTX) return "sgtx";
  if (d.contracts.TestSGTX) return "test";
  return "v1";
}

/** The token OperatorStaking must report as token() for this mode; undefined for "v1" (USDC or an external SGTX). */
export function expectedStakeToken(d: Pick<Deployment, "contracts">): Address | undefined {
  const mode = tokenModeOf(d);
  if (mode === "sgtx") return d.contracts.SGTX!.address;
  if (mode === "test") return d.contracts.TestSGTX!.address;
  return undefined;
}

/** The settings of one process (API or worker) that depend on the token. Unset flags count as off. */
export interface TokenModeSettings {
  chainId: number;
  /** dev / stg / prod */
  deployEnv?: string | undefined;
  openMode?: boolean | undefined;
  launchMode?: boolean | undefined;
  faucetEnabled?: boolean | undefined;
  rewardsEnabled?: boolean | undefined;
  payoutsEnabled?: boolean | undefined;
}

/** Ethereum and Base mainnet: never the test token. */
const MAINNETS: readonly number[] = [1, 8453];

/**
 * Why this process must not start with this deployment, as messages (empty: fine). Each rule refuses a combination
 * where a setting would act on a token the deployment does not have:
 *  - the TEST-ONLY TestSGTX never on a mainnet or in DEPLOY_ENV=prod;
 *  - the real SGTX never with the open testnet's features: open mode skips the stake check, the faucet and the flat
 *    rewards send tokens from hot wallets (the gate refuses them, and they would be real tokens), and PAYOUTS_ENABLED
 *    drives the V1 WorkPool payout path, not the P7 settlement (SGTX rewards are paid through WorkSettlement / WorkPool V2
 *    claims, PayoutGate-cleared, never by this switch);
 *  - the faucet and the flat test rewards need the test token.
 */
export function tokenModeProblems(mode: TokenMode, s: TokenModeSettings): string[] {
  const out: string[] = [];
  const on = (v: boolean | undefined) => v === true;
  if (mode === "test") {
    if (MAINNETS.includes(s.chainId)) out.push(`the deployment stakes the TEST-ONLY TestSGTX on chain ${s.chainId} (a mainnet)`);
    if (s.deployEnv === "prod") out.push("the deployment stakes the TEST-ONLY TestSGTX but DEPLOY_ENV=prod: prod mounts a mainnet deployment (real SGTX or the launch kit)");
  }
  if (mode === "sgtx") {
    if (on(s.openMode)) out.push("OPEN_MODE=true with a real-SGTX deployment: open mode skips the stake check and belongs to the TestSGTX testnet");
    if (on(s.faucetEnabled)) out.push("FAUCET_ENABLED=true with a real-SGTX deployment: the faucet sends the TEST-ONLY TestSGTX only");
    if (on(s.rewardsEnabled)) out.push("REWARDS_ENABLED=true with a real-SGTX deployment: flat rewards send the TEST-ONLY TestSGTX only");
    if (on(s.payoutsEnabled)) out.push("PAYOUTS_ENABLED=true with a real-SGTX deployment: SGTX rewards are claimed through WorkSettlement / WorkPool V2 (PayoutGate-cleared), not sent by this switch");
  } else if (mode === "v1") {
    if (on(s.faucetEnabled)) out.push("FAUCET_ENABLED=true needs a deployment with the TEST-ONLY TestSGTX (deploy:testnet)");
    if (on(s.rewardsEnabled)) out.push("REWARDS_ENABLED=true needs a deployment with the TEST-ONLY TestSGTX (deploy:testnet)");
  }
  return out;
}

/** Throws one configuration error naming every problem (the API and the worker call it at start). */
export function assertTokenMode(d: Pick<Deployment, "contracts">, s: TokenModeSettings): TokenMode {
  const mode = tokenModeOf(d);
  const problems = tokenModeProblems(mode, s);
  if (problems.length) throw new Error(`Invalid configuration for this deployment (token mode ${mode}):\n  ${problems.join("\n  ")}`);
  return mode;
}
