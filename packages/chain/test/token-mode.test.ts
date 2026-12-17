import assert from "node:assert/strict";
import { test } from "node:test";
import type { Address } from "viem";
import { assertTokenMode, expectedStakeToken, tokenModeOf, tokenModeProblems } from "../src/index.ts";

const A = "0x00000000000000000000000000000000000000a1" as Address;
const B = "0x00000000000000000000000000000000000000b2" as Address;
const v1 = { contracts: {} } as never;
const testDep = { contracts: { TestSGTX: { address: A } } } as never;
const sgtxDep = { contracts: { SGTX: { address: B } } } as never;

test("tokenModeOf / expectedStakeToken read the deployment file alone", () => {
  assert.equal(tokenModeOf(v1), "v1");
  assert.equal(tokenModeOf(testDep), "test");
  assert.equal(tokenModeOf(sgtxDep), "sgtx");
  assert.equal(expectedStakeToken(v1), undefined);
  assert.equal(expectedStakeToken(testDep), A);
  assert.equal(expectedStakeToken(sgtxDep), B);
});

test("dev / stg on Base Sepolia: the open testnet with TestSGTX is fine; prod or a mainnet never takes TestSGTX", () => {
  assert.deepEqual(tokenModeProblems("test", { chainId: 84532, deployEnv: "stg", openMode: true, faucetEnabled: true, rewardsEnabled: true }), []);
  assert.deepEqual(tokenModeProblems("test", { chainId: 84532, deployEnv: "dev" }), []);
  assert.match(tokenModeProblems("test", { chainId: 8453, deployEnv: "prod" }).join("\n"), /mainnet[\s\S]*DEPLOY_ENV=prod/);
  assert.equal(tokenModeProblems("test", { chainId: 84532, deployEnv: "prod" }).length, 1);
});

test("the real SGTX refuses the open testnet's features and the V1 payout switch, on every chain", () => {
  for (const chainId of [84532, 8453, 31337]) {
    assert.deepEqual(tokenModeProblems("sgtx", { chainId, deployEnv: "prod", launchMode: true }), [], `chain ${chainId}`);
    const all = tokenModeProblems("sgtx", { chainId, openMode: true, faucetEnabled: true, rewardsEnabled: true, payoutsEnabled: true });
    assert.equal(all.length, 4, `chain ${chainId}`);
    assert.match(all.join("\n"), /OPEN_MODE[\s\S]*FAUCET_ENABLED[\s\S]*REWARDS_ENABLED[\s\S]*PAYOUTS_ENABLED/);
  }
});

test("the V1 pool (USDC or the launch kit) has no test token to hand out", () => {
  assert.deepEqual(tokenModeProblems("v1", { chainId: 8453, deployEnv: "prod", launchMode: true }), []);
  assert.equal(tokenModeProblems("v1", { chainId: 84532, faucetEnabled: true, rewardsEnabled: true }).length, 2);
});

test("assertTokenMode throws one error naming every problem, and returns the mode when fine", () => {
  assert.equal(assertTokenMode(sgtxDep, { chainId: 8453, deployEnv: "prod" }), "sgtx");
  assert.throws(() => assertTokenMode(sgtxDep, { chainId: 84532, openMode: true, faucetEnabled: true }), (e: Error) => /token mode sgtx/.test(e.message) && /OPEN_MODE/.test(e.message) && /FAUCET_ENABLED/.test(e.message));
});
