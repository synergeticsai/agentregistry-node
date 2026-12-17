import { readFileSync } from "node:fs";
import { isAddress, isHex } from "viem";
import type { Address, Hex } from "viem";
import { z } from "zod";

export const CONTRACT_NAMES = [
  "AccessManager",
  "TimelockController",
  "USDC",
  "SchemaRegistry",
  "EAS",
  "ERC8004Identity",
  "ERC8004Reputation",
  "RegistryDirectory",
  "RootAnchor",
  "OperatorStaking",
  "FaultVerifier",
  "WorkPool",
  "FeeRouter",
  "KYAIssuerResolver",
] as const;
export type ContractName = (typeof CONTRACT_NAMES)[number];

/**
 * Contracts only some deployments have.
 * - MVP A5: `TestSGTX`, the TEST-ONLY stake token of a DEPLOY_PROFILE=testnet deployment (Base Sepolia / local only):
 *   when present it is OperatorStaking.token(), USDC stays the fee and bond token.
 * - The P7 SGTX-pool contracts (smartcontracts deploySystem with `stakeToken: "sgtx"`): a USDC deployment has none of
 *   them. An SGTX deployment has no USDC FeeRouter (the only CONTRACT_NAMES entry it lacks). P7b-1 owns the consumer
 *   side (token phase, conversions); this is only the deployment-file shape.
 */
export const OPTIONAL_CONTRACT_NAMES = ["TestSGTX"] as const;
export type OptionalContractName = (typeof OPTIONAL_CONTRACT_NAMES)[number];

export const P7_CONTRACT_NAMES = [
  "SGTX",
  "PriceReference",
  "OperatorStakingExt",
  "WorkSettlement",
  "RewardSplitter",
  "PayoutGate",
  "DelegationPool",
  "StakeAssistVault",
  "EmissionsVault",
  "FeeRouterSGTX",
  "VestingCommunity",
  "VestingSeed",
  "VestingFoundation",
  "VestingStrategic",
  "VestingPublicSale",
  "VestingTeam",
  "VestingLiquidity",
  "VestingAdvisors",
] as const;
export type P7ContractName = (typeof P7_CONTRACT_NAMES)[number];

type Entry = { address: Address; implementation?: Address };

export interface Deployment {
  chainId: number;
  /** FeeRouter is absent only on SGTX deployments (those with SGTX); every other CONTRACT_NAMES entry is required */
  contracts: Record<Exclude<ContractName, "FeeRouter">, Entry> & { FeeRouter?: Entry } & Partial<Record<P7ContractName, Entry>> &
    Partial<Record<OptionalContractName, { address: Address }>>;
  kyaSchemaUid: Hex;
  rootRegistryId: Hex;
  block: bigint;
}

const addr = z
  .string()
  .refine((v) => isAddress(v, { strict: false }), "invalid address")
  .transform((v) => v as Address);
const bytes32 = z
  .string()
  .refine((v) => isHex(v, { strict: true }) && v.length === 66, "invalid bytes32")
  .transform((v) => v as Hex);
const entry = z.object({ address: addr, implementation: addr.optional() });
const blockNumber = z
  .union([z.bigint(), z.number().int().nonnegative(), z.string().regex(/^\d+$/)])
  .transform((v) => BigInt(v));

const contractsShape: Record<string, typeof entry | z.ZodOptional<typeof entry>> = {
  ...Object.fromEntries(CONTRACT_NAMES.map((n) => [n, n === "FeeRouter" ? entry.optional() : entry])),
  ...Object.fromEntries(P7_CONTRACT_NAMES.map((n) => [n, entry.optional()])),
};
const deploymentSchema = z.object({
  chainId: z.number().int().positive(),
  contracts: z
    .object({ ...contractsShape, TestSGTX: entry.optional() })
    .refine((c: Record<string, unknown>) => c.FeeRouter !== undefined || c.SGTX !== undefined, { message: "FeeRouter is required unless the deployment has SGTX", path: ["FeeRouter"] })
    .refine((c: Record<string, unknown>) => c.SGTX === undefined || P7_CONTRACT_NAMES.every((n) => c[n] !== undefined), { message: "an SGTX deployment needs every P7 contract", path: ["SGTX"] })
    .refine((c: Record<string, unknown>) => c.SGTX === undefined || c.TestSGTX === undefined, { message: "a deployment has either the real SGTX or the TEST-ONLY TestSGTX, never both", path: ["TestSGTX"] }),
  kyaSchemaUid: bytes32,
  rootRegistryId: bytes32,
  block: blockNumber,
});

/** Ethereum and Base mainnet: the TEST-ONLY TestSGTX must never appear in a deployment on them (MVP A9, A5 review M3). */
export const TEST_TOKEN_REFUSED_CHAIN_IDS: readonly number[] = Object.freeze([1, 8453]);

export function loadDeployment(source: { file: string } | { json: unknown }): Deployment {
  const raw = "file" in source ? (JSON.parse(readFileSync(source.file, "utf8")) as unknown) : source.json;
  const d = deploymentSchema.parse(raw) as unknown as Deployment;
  if (d.contracts.TestSGTX && TEST_TOKEN_REFUSED_CHAIN_IDS.includes(d.chainId)) {
    throw new Error(`the deployment names the TEST-ONLY TestSGTX on chain ${d.chainId} (a mainnet): refusing it`);
  }
  return d;
}

/** External contract addresses on Base mainnet (8453) and Base Sepolia (84532); mirrors smartcontracts/scripts/deploy.ts. */
export const BASE_CONSTANTS = {
  8453: {
    usdc: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
    eas: "0x4200000000000000000000000000000000000021",
    schemaRegistry: "0x4200000000000000000000000000000000000020",
    erc8004Identity: "0x8004A169FB4a3325136EB29fA0ceB6D2e539a432",
    erc8004Reputation: "0x8004BAa17C55a88189AE136b182e5fdA19dE9b63",
  },
  84532: {
    usdc: "0x036CbD53842c5426634e7929541eC2318f3dCF7e",
    eas: "0x4200000000000000000000000000000000000021",
    schemaRegistry: "0x4200000000000000000000000000000000000020",
    erc8004Identity: "0x8004A818BFB912233c491871b3d84c89A494BD9e",
    erc8004Reputation: "0x8004B663056A597Dffe9eCcC1965A193B7388713",
  },
} as const satisfies Record<
  8453 | 84532,
  Record<"usdc" | "eas" | "schemaRegistry" | "erc8004Identity" | "erc8004Reputation", Address>
>;

/**
 * L-R79: the production profile (DEPLOY_ENV=prod, Base mainnet 8453): what the prod overlay imports. Checked against
 * deploy/gitops/apps/agent-registry-backend/overlays/azure-prod by the ops tests.
 *  - USDC: Circle's Base mainnet USDC (developers.circle.com/stablecoins/usdc-contract-addresses, checked 2026-11-18).
 *  - our own production legacy AgentRegistry (v2): smartcontracts/deployments/production.json contracts.AgentRegistry;
 *    the file has no deploy block, so fromBlock is the first block with code (eth_getCode binary search on Base mainnet,
 *    2026-11-18). First party: tier native, shown as "Synergetics".
 *  - the canonical ERC-8004 Identity registry (BASE_CONSTANTS, from block in apps/api/src/sources/official.ts).
 *  - MCP: off in production.
 *  - registry sources (2026-12-15): on, mainnets only: the official ERC-8004 mainnet deployments and contracts found on them.
 */
export const PROD_PROFILE = {
  chainId: 8453,
  usdc: BASE_CONSTANTS[8453].usdc,
  legacy: [{ address: "0xa0392ac3ebc5f18e1e14c63c9dd4dfe125909225", abi: "v2", fromBlock: 41664374 }],
  erc8004: { identity: BASE_CONSTANTS[8453].erc8004Identity, fromBlock: 41663783 },
  mcp: false,
  sources: true,
} as const;
