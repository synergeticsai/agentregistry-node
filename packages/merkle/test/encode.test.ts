import { test } from "node:test";
import assert from "node:assert/strict";
import { keccak256, encodeAbiParameters, stringToHex } from "viem";
import { agentKey, agentValueHash, branchValueHash, AgentStatus } from "../src/index.ts";
import type { Hex } from "../src/index.ts";

const id = ("0x" + "11".repeat(32)) as Hex;
const h1 = ("0x" + "aa".repeat(32)) as Hex;
const h2 = ("0x" + "bb".repeat(32)) as Hex;

test("agentKey differs per agentId and registry", () => {
  assert.notEqual(agentKey(id, "a"), agentKey(id, "b"));
  assert.notEqual(agentKey(id, "a"), agentKey(h1, "a"));
});

test("agentKey matches manual encoding (utf-8 bytes)", () => {
  const inner = keccak256(stringToHex("agent-é"));
  const expected = keccak256(encodeAbiParameters([{ type: "bytes32" }, { type: "bytes32" }], [id, inner]));
  assert.equal(agentKey(id, "agent-é"), expected);
});

test("agentValueHash matches manual encoding", () => {
  const expected = keccak256(
    encodeAbiParameters(
      [{ type: "bytes32" }, { type: "uint8" }, { type: "uint8" }, { type: "bytes32" }, { type: "uint64" }],
      [h1, 3, AgentStatus.Listed, h2, 42n],
    ),
  );
  assert.equal(agentValueHash({ cardHash: h1, tier: 3, status: AgentStatus.Listed, kyaCredHash: h2, updatedEpoch: 42n }), expected);
});

test("branchValueHash matches manual encoding", () => {
  const expected = keccak256(
    encodeAbiParameters([{ type: "bytes32" }, { type: "uint64" }, { type: "uint64" }], [h1, 7n, 9n]),
  );
  assert.equal(branchValueHash(h1, 7n, 9n), expected);
});
