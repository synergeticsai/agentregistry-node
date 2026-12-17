import { test } from "node:test";
import assert from "node:assert/strict";
import type { PublicClient } from "viem";
import { DeploymentError, checkDeploymentOnChain, type PinnedDeployment } from "../src/deployment.js";

/**
 * MVP A9 (A5 review M3): a pinned deployment that names the TEST-ONLY TestSGTX is refused on Ethereum and Base mainnet before any
 * chain read (a stub client is enough: nothing is called).
 */
const A = "0x162A433068F51e18b7d13932F27e66a3f99E6890";
const dep = (chainId: number, testToken: boolean): PinnedDeployment => ({
  chainId,
  contracts: { RootAnchor: A, RegistryDirectory: A, OperatorStaking: A, FaultVerifier: A, WorkPool: A, USDC: A, ...(testToken ? { TestSGTX: A } : {}) },
  rootRegistryId: `0x${"cd".repeat(32)}`,
});
const client = (chainId: number) => ({
  chain: { id: chainId },
  getChainId: async () => chainId,
  readContract: async () => { throw new Error("no chain read expected"); },
}) as unknown as PublicClient;

test("checkDeploymentOnChain refuses TestSGTX on chains 1 and 8453, before reading the chain", async () => {
  for (const chainId of [1, 8453]) {
    await assert.rejects(checkDeploymentOnChain(dep(chainId, true), client(chainId)), (e: unknown) => e instanceof DeploymentError && e.code === "invalid" && /TestSGTX/.test(e.message), `chain ${chainId}`);
  }
});

test("without TestSGTX a mainnet deployment goes on to the chain checks (and a test chain with it is not refused by the guard)", async () => {
  // the stub chain cannot answer: the failure is the chain read, not the TestSGTX refusal
  await assert.rejects(checkDeploymentOnChain(dep(8453, false), client(8453)), (e: unknown) => e instanceof DeploymentError && !/TestSGTX is never/.test(e.message));
  await assert.rejects(checkDeploymentOnChain(dep(84532, true), client(84532)), (e: unknown) => e instanceof DeploymentError && !/TestSGTX is never/.test(e.message));
});

/** P7: a real-SGTX deployment: the pool and the WorkPool must report SGTX, the bond token USDC or SGTX. */
const RA = "0x1000000000000000000000000000000000000001";
const RD = "0x1000000000000000000000000000000000000002";
const OS = "0x1000000000000000000000000000000000000003";
const FV = "0x1000000000000000000000000000000000000004";
const WP = "0x1000000000000000000000000000000000000005";
const USDC = "0x1000000000000000000000000000000000000006";
const SGTX = "0x1000000000000000000000000000000000000007";
const OTHER = "0x1000000000000000000000000000000000000008";
const sgtxDep: PinnedDeployment = {
  chainId: 8453,
  contracts: { RootAnchor: RA, RegistryDirectory: RD, OperatorStaking: OS, FaultVerifier: FV, WorkPool: WP, USDC, SGTX },
  rootRegistryId: `0x${"cd".repeat(32)}`,
};
const wired = (over: { workPoolToken?: string; bond?: string }) => ({
  chain: { id: 8453 },
  getChainId: async () => 8453,
  readContract: async ({ address, functionName }: { address: string; functionName: string }) => {
    if (functionName === "directory") return RD;
    if (functionName === "anchor") return RA;
    if (functionName === "staking") return OS;
    if (functionName === "token") return address === WP ? (over.workPoolToken ?? SGTX) : SGTX;
    if (functionName === "bondToken") return over.bond ?? USDC;
    throw new Error(`stop after the token checks (${functionName})`);
  },
}) as unknown as PublicClient;

test("checkDeploymentOnChain on a real-SGTX deployment: OperatorStaking and WorkPool stake / pay SGTX, the bond is USDC or SGTX", async () => {
  await assert.rejects(checkDeploymentOnChain(sgtxDep, wired({ workPoolToken: USDC })), (e: unknown) => e instanceof DeploymentError && e.code === "inconsistent" && /WorkPool\.token\(\)[\s\S]*SGTX/.test(e.message));
  await assert.rejects(checkDeploymentOnChain(sgtxDep, wired({ bond: OTHER })), (e: unknown) => e instanceof DeploymentError && e.code === "inconsistent" && /bondToken/.test(e.message));
  // USDC and SGTX bonds both pass the token checks (the stub then stops at the AccessManager read, not a token refusal)
  for (const bond of [USDC, SGTX]) {
    await assert.rejects(checkDeploymentOnChain(sgtxDep, wired({ bond })), (e: unknown) => e instanceof DeploymentError && !/token|bondToken/.test(e.message));
  }
});
