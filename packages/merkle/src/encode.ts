import { encodeAbiParameters, keccak256, stringToHex } from "viem";
import type { Hex } from "./smt.ts";

export const AgentStatus = { Listed: 1, Suspended: 2 } as const;
export type Tier = 0 | 1 | 2 | 3 | 4;

/** keccak256(abi.encode(bytes32 registryId, bytes32 keccak256(utf8(agentId)))) */
export function agentKey(registryId: Hex, agentId: string): Hex {
  const idHash = keccak256(stringToHex(agentId));
  return keccak256(
    encodeAbiParameters([{ type: "bytes32" }, { type: "bytes32" }], [registryId, idHash]),
  );
}

/** keccak256(abi.encode(bytes32 cardHash, uint8 tier, uint8 status, bytes32 kyaCredHash, uint64 updatedEpoch)) */
export function agentValueHash(v: {
  cardHash: Hex;
  tier: Tier;
  status: number;
  kyaCredHash: Hex;
  updatedEpoch: bigint;
}): Hex {
  return keccak256(
    encodeAbiParameters(
      [
        { type: "bytes32" },
        { type: "uint8" },
        { type: "uint8" },
        { type: "bytes32" },
        { type: "uint64" },
      ],
      [v.cardHash, v.tier, v.status, v.kyaCredHash, v.updatedEpoch],
    ),
  );
}

/** keccak256(abi.encode(bytes32 branchRoot, uint64 leafCount, uint64 epoch)) */
export function branchValueHash(branchRoot: Hex, leafCount: bigint, epoch: bigint): Hex {
  return keccak256(
    encodeAbiParameters(
      [{ type: "bytes32" }, { type: "uint64" }, { type: "uint64" }],
      [branchRoot, leafCount, epoch],
    ),
  );
}
