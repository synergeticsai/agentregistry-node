import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { BASE_CONSTANTS, CONTRACT_NAMES, P7_CONTRACT_NAMES, loadDeployment } from "../src/index.ts";

const A = "0x162a433068f51e18b7d13932f27e66a3f99e6890";
const valid = () => ({
  chainId: 31337,
  contracts: Object.fromEntries(CONTRACT_NAMES.map((n) => [n, { address: A }])),
  kyaSchemaUid: `0x${"ab".repeat(32)}`,
  rootRegistryId: `0x${"cd".repeat(32)}`,
  block: "126",
  status: "complete",
  extra: "ignored",
});

test("loadDeployment parses valid json and converts block to bigint", () => {
  const d = loadDeployment({ json: valid() });
  assert.equal(d.chainId, 31337);
  assert.equal(d.block, 126n);
  assert.equal(d.contracts.RootAnchor.address, A);
});

test("loadDeployment keeps implementation when present", () => {
  const j = valid();
  (j.contracts as Record<string, unknown>).RootAnchor = { address: A, implementation: A };
  assert.equal(loadDeployment({ json: j }).contracts.RootAnchor.implementation, A);
});

test("loadDeployment rejects bad input", () => {
  const noContract = valid();
  delete (noContract.contracts as Record<string, unknown>).WorkPool;
  assert.throws(() => loadDeployment({ json: noContract }));
  assert.throws(() => loadDeployment({ json: { ...valid(), kyaSchemaUid: "0x12" } }));
  const badAddr = valid();
  (badAddr.contracts as Record<string, unknown>).EAS = { address: "nope" };
  assert.throws(() => loadDeployment({ json: badAddr }));
  assert.throws(() => loadDeployment({ json: { ...valid(), block: "x" } }));
  assert.throws(() => loadDeployment({ json: null }));
});

test("loadDeployment reads a deployment file from disk", () => {
  const f = join(import.meta.dirname, "..", "..", "..", "smartcontracts", "deployments", "31337.json");
  let raw: string;
  try {
    raw = readFileSync(f, "utf8");
  } catch {
    return; // local deploy output is not committed
  }
  assert.equal(loadDeployment({ file: f }).chainId, (JSON.parse(raw) as { chainId: number }).chainId);
});

test("loadDeployment refuses a TestSGTX entry on Ethereum and Base mainnet (MVP A9, A5 review M3), accepts it on test chains", () => {
  const withTest = (chainId: number) => ({ ...valid(), chainId, contracts: { ...valid().contracts, TestSGTX: { address: A } } });
  for (const chainId of [1, 8453]) {
    assert.throws(() => loadDeployment({ json: withTest(chainId) }), /TestSGTX.*chain.*mainnet|mainnet.*TestSGTX/i, `chain ${chainId}`);
  }
  assert.equal(loadDeployment({ json: withTest(84532) }).contracts.TestSGTX?.address, A);
  assert.equal(loadDeployment({ json: withTest(31337) }).contracts.TestSGTX?.address, A);
  // a mainnet deployment without it still loads
  assert.equal(loadDeployment({ json: { ...valid(), chainId: 8453 } }).chainId, 8453);
});

test("loadDeployment keeps the P7 contracts of an SGTX deployment, which has no USDC FeeRouter", () => {
  const j = valid();
  const contracts = j.contracts as Record<string, unknown>;
  delete contracts.FeeRouter;
  // without SGTX, a missing FeeRouter is refused
  assert.throws(() => loadDeployment({ json: j }), /FeeRouter/);
  for (const n of P7_CONTRACT_NAMES) contracts[n] = { address: A };
  const d = loadDeployment({ json: j });
  assert.equal(d.contracts.FeeRouter, undefined);
  assert.equal(d.contracts.SGTX?.address, A);
  assert.equal(d.contracts.VestingAdvisors?.address, A);
  // an SGTX deployment must list every P7 contract
  delete contracts.EmissionsVault;
  assert.throws(() => loadDeployment({ json: j }), /every P7 contract/);
  // a USDC deployment keeps loading without any P7 entry
  assert.equal(loadDeployment({ json: valid() }).contracts.SGTX, undefined);
  // the real SGTX and the TEST-ONLY TestSGTX never share a deployment
  contracts.EmissionsVault = { address: A };
  contracts.TestSGTX = { address: A };
  assert.throws(() => loadDeployment({ json: { ...j, chainId: 84532 } }), /never both/);
});
