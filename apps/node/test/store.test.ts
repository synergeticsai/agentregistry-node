import { after, test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { TxRecord, TxStore } from "@ar/chain";
import { openStore } from "../src/store.js";

/** P4 Task 9A: the node's local node:sqlite store (meta, leaves, trees, txs = @ar/chain TxStore, samples). */

const dirs: string[] = [];
const tmp = () => { const d = mkdtempSync(join(tmpdir(), "ar-node-store-")); dirs.push(d); return d; };
after(() => { for (const d of dirs) rmSync(d, { recursive: true, force: true }); });

const H = (c: string) => `0x${c.repeat(64)}` as const;

test("TxStore round-trips through sqlite and survives reopen", async () => {
  const dir = tmp();
  let store = openStore(dir);
  const txs: TxStore = store.txs; // implements @ar/chain's interface exactly

  const big = 2n ** 255n + 12345n; // uint256-sized fees survive (no float, no int64 truncation)
  const full: TxRecord = {
    key: "challenge:0xabc:7", nonce: 2n ** 63n + 5n, hash: H("a"), maxFeePerGas: big, maxPriorityFeePerGas: 1n,
    sentAt: new Date(1_762_000_000_123), pendingHash: H("b"), status: "pending", payloadHash: H("c"),
  };
  const fresh: TxRecord = {
    key: "fresh", nonce: null, hash: null, maxFeePerGas: null, maxPriorityFeePerGas: null, sentAt: null, pendingHash: null,
    status: "pending", payloadHash: null,
  };
  await txs.save(full);
  await txs.save(fresh);
  assert.equal(await txs.load("missing"), null);
  assert.deepEqual(await txs.load(full.key), full);
  assert.deepEqual(await txs.load(fresh.key), fresh);

  // save is an upsert of the whole record (the sender re-saves a key at every stage)
  const mined: TxRecord = { ...full, hash: H("d"), pendingHash: null, status: "mined", nonce: 0n, maxPriorityFeePerGas: 0n };
  await txs.save(mined);
  const failed: TxRecord = { ...fresh, status: "failed", hash: H("e"), nonce: 3n, sentAt: new Date(0) };
  await txs.save(failed);
  assert.deepEqual(await txs.load(full.key), mined);

  // records are copies: mutating a loaded one does not change the store
  const loaded = (await txs.load(full.key))!;
  loaded.sentAt!.setTime(0);
  loaded.status = "pending";
  assert.deepEqual(await txs.load(full.key), mined);

  store.close();
  store = openStore(dir);
  assert.deepEqual(await store.txs.load(full.key), mined, "survives reopen");
  assert.deepEqual(await store.txs.load(fresh.key), failed, "survives reopen");

  // a corrupted row is refused (fail closed), never coerced
  store.db.prepare("UPDATE txs SET nonce = '12x' WHERE key = ?").run(full.key);
  await assert.rejects(store.txs.load(full.key), /corrupt/);
  store.db.prepare("UPDATE txs SET nonce = '1', status = 'lost' WHERE key = ?").run(full.key);
  await assert.rejects(store.txs.load(full.key), /corrupt/);
  store.close();
});

test("meta, leaves, trees and samples persist", () => {
  const dir = tmp();
  let store = openStore(dir);
  assert.equal(store.getMeta("epoch"), null);
  store.setMeta("epoch", "41");
  store.setMeta("epoch", "42");

  const reg = H("1");
  store.putLeaf({ registryId: reg, key: H("2"), valueHash: H("3"), data: '{"card":null}' });
  store.putLeaf({ registryId: reg, key: H("4"), valueHash: H("5"), data: "{}" });
  store.putLeaf({ registryId: reg, key: H("2"), valueHash: H("6"), data: '{"v":2}' });
  assert.deepEqual(store.getLeaf(reg, H("2")), { registryId: reg, key: H("2"), valueHash: H("6"), data: '{"v":2}' });
  assert.equal(store.leavesOf(reg).length, 2);
  assert.equal(store.deleteLeaf(reg, H("4")), true);
  assert.equal(store.deleteLeaf(reg, H("4")), false);

  const snap = new Uint8Array([1, 2, 3, 255]);
  for (const epoch of [5n, 6n, 7n, 2n ** 62n]) {
    store.putTree({ epoch, registryId: reg, root: H("7"), leafCount: 3, snapshot: snap });
    store.putTree({ epoch, registryId: H("8"), root: H("9"), leafCount: 0, snapshot: new Uint8Array() });
  }
  assert.equal(store.latestTreeEpoch(), 2n ** 62n);
  const t = store.getTree(6n, reg)!;
  assert.equal(t.epoch, 6n);
  assert.equal(t.leafCount, 3);
  assert.deepEqual([...t.snapshot], [...snap]);
  assert.equal(store.treesAt(7n).length, 2);
  assert.equal(store.pruneTrees(7n), 4, "trees of epochs below 7 are dropped");
  assert.equal(store.getTree(6n, reg), null);

  store.transaction(() => {
    store.addSample("resolver", { node: "a", ok: true }, new Date(1000));
    store.addSample("resolver", { node: "b", ok: false }, new Date(2000));
    store.addSample("probe", { url: "x" }, new Date(3000));
  });
  assert.throws(() => store.transaction(() => { store.addSample("probe", {}, new Date(4000)); throw new Error("boom"); }), /boom/);
  assert.equal(store.samples("probe").length, 1, "a failed transaction is rolled back");

  store.close();
  store = openStore(dir);
  assert.equal(store.getMeta("epoch"), "42");
  assert.equal(store.leavesOf(reg).length, 1);
  assert.equal(store.latestTreeEpoch(), 2n ** 62n);
  assert.deepEqual(store.samples("resolver").map((s) => [s.at.getTime(), s.data]), [[1000, { node: "a", ok: true }], [2000, { node: "b", ok: false }]]);
  assert.deepEqual(store.samples("resolver", { since: new Date(1500) }).map((s) => s.data), [{ node: "b", ok: false }]);
  assert.equal(store.pruneSamples(new Date(2500)), 2);
  assert.equal(store.samples("resolver").length, 0);
  store.close();
});

test("challenges: one row per (signer, digest), retried least recently tried first, only once due; a stale table is set aside", () => {
  const dir = tmp();
  let store = openStore(dir);
  const S1 = `0x${"1".repeat(40)}` as const;
  const S2 = `0x${"2".repeat(40)}` as const;
  const row = (signer: `0x${string}`, digest: `0x${string}`, nextAt: number, status: "queued" | "sent" = "queued") => ({
    digest, signer, operator: `0x${"9".repeat(40)}` as const, epoch: 3n, requestId: H("7"), data: "0x12" as const, status, reason: null, hash: null,
    at: new Date(1_000), attempt: 0, tries: 0, nextAt: new Date(nextAt),
  });
  // the same digest signed by two signers: two rows (FaultVerifier keys `processed` by (signer, digest), M2)
  store.putChallenge(row(S1, H("a"), 5_000));
  store.putChallenge(row(S2, H("a"), 4_000));
  assert.equal(store.getChallenge(S1, H("a"))?.nextAt.getTime(), 5_000);
  assert.equal(store.getChallenge(S2, H("a"))?.nextAt.getTime(), 4_000);
  assert.equal(store.getChallenge(S1, H("b")), null);
  // the row created first (`at`) but tried last comes last; rows not due yet are not returned (I1: no starvation)
  store.putChallenge(row(S1, H("c"), 9_000));
  store.putChallenge({ ...row(S1, H("d"), 3_000, "sent"), attempt: 2, tries: 4 });
  assert.deepEqual(store.challengesDue(["queued"], new Date(6_000), 10).map((r) => [r.signer, r.digest]), [[S2, H("a")], [S1, H("a")]]);
  assert.deepEqual(store.challengesDue(["queued", "sent"], new Date(6_000), 2).map((r) => r.digest), [H("d"), H("a")]);
  assert.deepEqual(store.challengesIn(["sent"], 10).map((r) => [r.attempt, r.tries]), [[2, 4]]);
  // samples move between kinds (the reporter's held samples, M4)
  store.addSample("held", { x: 1 }, new Date(1));
  const [held] = store.samples("held");
  assert.equal(store.deleteSample(held!.id), true);
  assert.equal(store.deleteSample(held!.id), false);
  store.close();

  // a challenges table from before (digest-only key, no attempt / tries / next_at) is renamed out of the way, not reused
  const old = tmp();
  store = openStore(old);
  store.db.exec("DROP TABLE challenges; CREATE TABLE challenges (digest TEXT PRIMARY KEY NOT NULL, signer TEXT NOT NULL, status TEXT NOT NULL, at INTEGER NOT NULL) STRICT; INSERT INTO challenges VALUES ('0x01', '0x02', 'queued', 1);");
  store.close();
  store = openStore(old);
  assert.equal(store.getChallenge(S1, H("a")), null);
  store.putChallenge(row(S1, H("a"), 1));
  assert.equal((store.db.prepare("SELECT count(*) AS n FROM challenges_r0").get() as { n: number }).n, 1);
  store.close();
});
