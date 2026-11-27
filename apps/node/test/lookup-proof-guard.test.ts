import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { createLookupHandler } from "../src/resolver/lookup.js";
import type { VerifiedState } from "../src/sync/trees.js";

/** MVP fix: the lookup runs the same proofVerifies guard as answer signing before it serves any proof; a bad proof is a 503 and is logged. */

const REG = `0x${"ab".repeat(32)}`;
const ROOT = `0x${"cd".repeat(32)}`;
const Z = `0x${"00".repeat(32)}`;
// a proof that names the right epoch/root/registry/key but whose Merkle paths do not verify against the root
const badProof = (key: string, present: boolean) => ({
  epoch: "7", root: ROOT, registryId: REG, key, valueHash: present ? `0x${"11".repeat(32)}` : Z, branchRoot: present ? `0x${"22".repeat(32)}` : Z, leafCount: present ? "1" : "0",
  branchProof: { bitmap: "0", siblings: [] }, rootProof: { bitmap: "0", siblings: [] }, leaf: null,
});

function stateStub(present: boolean): VerifiedState {
  return {
    epoch: 7n, root: ROOT, anchor: { txHash: Z, blockNumber: "1" },
    leaf: () => (present ? { id: "00000000-0000-4000-8000-000000000001", agentId: "did:ex:1", tier: 1, card: { name: "x" }, kya: null } : null),
    prove: (_r: string, k: string) => badProof(k, present),
  } as unknown as VerifiedState;
}

async function ask(present: boolean) {
  const errors: unknown[] = [];
  const handler = createLookupHandler({
    current: () => stateStub(present), answers: { checkEpoch: async () => null }, log: { debug() {}, info() {}, warn() {}, error: (...a: unknown[]) => { errors.push(a); } } as never,
  });
  const srv = createServer((req, res) => { void handler(req, res).then((h) => { if (!h) { res.writeHead(404); res.end(); } }); });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  try {
    const res = await fetch(`http://127.0.0.1:${(srv.address() as AddressInfo).port}/v1/lookup?registry=${REG}&agent=did:ex:1`);
    return { status: res.status, body: await res.json() as Record<string, unknown>, errors };
  } finally { srv.close(); }
}

test("a corrupted inclusion proof is never served: 503 and logged", async () => {
  const r = await ask(true);
  assert.equal(r.status, 503);
  assert.equal(r.body.status, "proof_invalid");
  assert.equal("results" in r.body, false);
  assert.ok(r.errors.length >= 1, "logged");
});

test("a corrupted absence proof is never served: 503 and logged", async () => {
  const r = await ask(false);
  assert.equal(r.status, 503);
  assert.equal(r.body.status, "proof_invalid");
  assert.equal("absence" in r.body, false);
  assert.ok(r.errors.length >= 1, "logged");
});
