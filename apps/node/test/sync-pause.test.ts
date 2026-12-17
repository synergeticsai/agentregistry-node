import { after, test } from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync, randomUUID } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { PublicClient } from "viem";
import { ZERO, type Hex } from "@ar/merkle";
import { ApiError, createApiClient, retryAfterMs } from "../src/api-client.js";
import type { PinnedDeployment } from "../src/deployment.js";
import { openStore, type NodeStore } from "../src/store.js";
import { MAX_RETRY_AFTER_MS, OPERATOR_ACTION_PAUSE_MS, SyncPausedError, createSyncContext, syncOnce, type SyncContext } from "../src/sync/sync.js";

/**
 * Owner decision 2026-12-16 (node operator approval, snapshot pacing): refusals asking again cannot fix pause sync instead
 * of failing every minute. 403 operator_not_approved / agreement_required / suspended: 15 minutes, logged ONCE per pause
 * with what the operator must do in the console. 429 snapshot_pace_exceeded: until Retry-After (else the body's retryAt).
 * While paused nothing is asked of the hub or the chain. A fake chain and a fake API: no local chain needed.
 */

const REG = `0x${"1a".repeat(32)}` as Hex;
const ROOT = `0x${"2b".repeat(32)}` as Hex;
const EPOCH = 7n;
const MIN = 60_000;

const dirs: string[] = [];
const stores: NodeStore[] = [];
after(() => {
  for (const s of stores) { try { s.close(); } catch { /* closed */ } }
  for (const d of dirs) rmSync(d, { recursive: true, force: true });
});
const store = () => { const d = mkdtempSync(join(tmpdir(), "ar-node-pause-")); dirs.push(d); const s = openStore(d); stores.push(s); return s; };

interface Line { level: string; msg: string; obj: Record<string, unknown> }
function captureLog() {
  const lines: Line[] = [];
  const at = (level: string) => (obj: Record<string, unknown>, msg: string) => { lines.push({ level, msg, obj }); };
  return { lines, debug: at("debug"), info: at("info"), warn: at("warn"), error: at("error") };
}

/** epoch EPOCH is anchored (ROOT) and not invalidated; `calls` counts every read */
function fakeChain(calls: string[]): PublicClient {
  return {
    async getBlock() { calls.push("getBlock"); return { number: 90n }; },
    async getBlockNumber() { calls.push("getBlockNumber"); return 100n; },
    async readContract({ functionName }: { functionName: string }) {
      calls.push(functionName);
      switch (functionName) {
        case "anchorAt": return { root: ROOT, resolverSetRoot: ZERO, leafCount: 1n, postedAt: 1n };
        case "rootAt": return ROOT;
        case "isInvalidated": return false;
        default: throw new Error(`unexpected read ${functionName}`);
      }
    },
  } as unknown as PublicClient;
}
const deployment: PinnedDeployment = {
  chainId: 31337, rootRegistryId: REG,
  contracts: { RootAnchor: "0x00000000000000000000000000000000000000a1", RegistryDirectory: "0x00000000000000000000000000000000000000a2" } as unknown as PinnedDeployment["contracts"],
};

/** the head names EPOCH; every snapshot (and delta) page is answered with `refusal()` */
function fixture(refusal: () => Error) {
  let clock = Date.parse("2026-12-16T12:00:00.000Z");
  const gets: string[] = [];
  const chainCalls: string[] = [];
  const log = captureLog();
  const api = {
    async get<T>(path: string): Promise<T> {
      const name = new URL(path, "http://api.test").pathname.split("/").pop()!;
      gets.push(name);
      if (name === "head") return { epoch: EPOCH.toString(), root: ROOT, txHash: null } as T;
      throw refusal();
    },
  };
  const ctx: SyncContext = createSyncContext({ api, publicClient: fakeChain(chainCalls), deployment, store: store(), log, confirmations: 2, now: () => clock });
  return { ctx, gets, chainCalls, log, now: () => clock, advance: (ms: number) => { clock += ms; } };
}
const paused = (code: string, until?: number) => (e: unknown) =>
  e instanceof SyncPausedError && e.code === code && (until === undefined || e.until === until);

test("403 operator_not_approved: sync pauses 15 minutes, logs ONE line telling the operator to apply in the console, asks nothing meanwhile", async () => {
  const f = fixture(() => new ApiError(403, "operator_not_approved", "The node operator application is waiting for an admin's review.", { error: "operator_not_approved", operatorStatus: "pending", applied: true }));
  const t0 = f.now();
  await assert.rejects(syncOnce(f.ctx), paused("operator_not_approved", t0 + OPERATOR_ACTION_PAUSE_MS));
  assert.deepEqual(f.gets, ["head", "snapshot"]);
  const warns = () => f.log.lines.filter((l) => l.level === "warn");
  assert.equal(warns().length, 1);
  assert.match(warns()[0]!.msg, /must apply to run a node in the console/);
  assert.match(warns()[0]!.msg, /waiting for an admin's review/);
  assert.equal(warns()[0]!.obj.operatorStatus, "pending");
  assert.equal(warns()[0]!.obj.retryAt, new Date(t0 + OPERATOR_ACTION_PAUSE_MS).toISOString());

  // the main loop calls every minute: nothing is asked of the hub or the chain until the pause ends, nothing more is logged
  const asked = f.gets.length;
  const read = f.chainCalls.length;
  for (let m = 1; m < 15; m++) {
    f.advance(MIN);
    await assert.rejects(syncOnce(f.ctx), paused("operator_not_approved"));
  }
  assert.equal(f.gets.length, asked);
  assert.equal(f.chainCalls.length, read);
  assert.equal(warns().length, 1);

  // the pause over: one more try, refused again: one more line (one per 15 minutes, never one per minute)
  f.advance(MIN);
  await assert.rejects(syncOnce(f.ctx), paused("operator_not_approved", f.now() + OPERATOR_ACTION_PAUSE_MS));
  assert.deepEqual(f.gets.slice(asked), ["head", "snapshot"]);
  assert.equal(warns().length, 2);
});

test("403 agreement_required and suspended pause too, each with its own line", async () => {
  const a = fixture(() => new ApiError(403, "agreement_required", "Accept the current Node Operator Agreement.", { agreementVersion: "2026-12-16", acceptedVersion: "2026-01-01" }));
  await assert.rejects(syncOnce(a.ctx), paused("agreement_required", a.now() + OPERATOR_ACTION_PAUSE_MS));
  assert.match(a.log.lines.at(-1)!.msg, /must accept the current Node Operator Agreement \(version 2026-12-16\) in the console/);

  const s = fixture(() => new ApiError(403, "suspended", "This account or node is suspended. Contact support."));
  await assert.rejects(syncOnce(s.ctx), paused("suspended", s.now() + OPERATOR_ACTION_PAUSE_MS));
  assert.match(s.log.lines.at(-1)!.msg, /suspended.*Contact support/);

  // any other 403 is an ordinary failure: the next interval tries again
  const o = fixture(() => new ApiError(403, "forbidden", "no"));
  await assert.rejects(syncOnce(o.ctx), (e: unknown) => e instanceof ApiError && e.code === "forbidden");
  assert.equal(o.ctx.pause, null);
});

test("429 snapshot_pace_exceeded: sync waits until Retry-After, then downloads again", async () => {
  const f = fixture(() => new ApiError(429, "snapshot_pace_exceeded", "This node already made its full snapshot downloads for today.",
    { retryAt: new Date(Date.parse("2026-12-16T17:00:00.000Z")).toISOString(), passesPerDay: 2 }, 3 * 60 * MIN));
  const t0 = f.now();
  // Retry-After (3 h) is what is honoured; the body's retryAt (5 h) only stands in for a missing header
  await assert.rejects(syncOnce(f.ctx), paused("snapshot_pace_exceeded", t0 + 3 * 60 * MIN));
  const line = f.log.lines.at(-1)!;
  assert.equal(line.level, "info");
  assert.match(line.msg, /allows 2 full snapshot downloads per node per 24 hours/);
  assert.equal(line.obj.retryAt, new Date(t0 + 3 * 60 * MIN).toISOString());
  const asked = f.gets.length;
  f.advance(3 * 60 * MIN - MIN);
  await assert.rejects(syncOnce(f.ctx), paused("snapshot_pace_exceeded"));
  assert.equal(f.gets.length, asked, "still waiting: nothing asked");
  f.advance(2 * MIN);
  await assert.rejects(syncOnce(f.ctx), paused("snapshot_pace_exceeded"));
  assert.deepEqual(f.gets.slice(asked), ["head", "snapshot"], "the wait over, the snapshot is asked for again");
});

test("429 without Retry-After: the body's retryAt, else 15 minutes; a long one is cut to MAX_RETRY_AFTER_MS; another 429 without a time is not a pause", async () => {
  const body = fixture(() => new ApiError(429, "snapshot_pace_exceeded", "later", { retryAt: "2026-12-16T13:30:00.000Z", passesPerDay: 2 }));
  await assert.rejects(syncOnce(body.ctx), paused("snapshot_pace_exceeded", Date.parse("2026-12-16T13:30:00.000Z")));

  const none = fixture(() => new ApiError(429, "snapshot_pace_exceeded", "later", {}));
  await assert.rejects(syncOnce(none.ctx), paused("snapshot_pace_exceeded", none.now() + OPERATOR_ACTION_PAUSE_MS));

  const long = fixture(() => new ApiError(429, "snapshot_pace_exceeded", "later", {}, 10 * 24 * 60 * MIN));
  await assert.rejects(syncOnce(long.ctx), paused("snapshot_pace_exceeded", long.now() + MAX_RETRY_AFTER_MS));

  // the per-IP rate limit's 429 carries a Retry-After: honoured (here 30 s)
  const limited = fixture(() => new ApiError(429, "rate_limited", "slow down", {}, 30_000));
  await assert.rejects(syncOnce(limited.ctx), paused("rate_limited", limited.now() + 30_000));

  for (const err of [new ApiError(429, "rate_limited", "slow down"), new ApiError(503, "unavailable", "down"), new Error("socket hang up")]) {
    const f = fixture(() => err);
    await assert.rejects(syncOnce(f.ctx), (e: unknown) => e === err);
    assert.equal(f.ctx.pause, null);
  }
});

test("the signed client reads Retry-After (delay seconds or an HTTP date) into ApiError.retryAfterMs", async () => {
  const now = Date.parse("2026-12-16T12:00:00.000Z");
  assert.equal(retryAfterMs("120", now), 120_000);
  assert.equal(retryAfterMs(" 0 ", now), 0);
  assert.equal(retryAfterMs(new Date(now + 90_000).toUTCString(), now), 90_000);
  assert.equal(retryAfterMs(new Date(now - 90_000).toUTCString(), now), 0);
  assert.equal(retryAfterMs("soon", now), undefined);
  assert.equal(retryAfterMs(null, now), undefined);

  const api = createApiClient({
    apiUrl: "https://hub.example", nodeId: randomUUID(), ed25519: generateKeyPairSync("ed25519").privateKey, now: () => now,
    fetch: (async () => new Response(JSON.stringify({ error: "snapshot_pace_exceeded", message: "later", retryAt: "2026-12-16T13:00:00.000Z", passesPerDay: 2 }),
      { status: 429, headers: { "content-type": "application/json", "retry-after": "3600" } })) as typeof fetch,
  });
  await assert.rejects(api.get("/api/v1/sync/snapshot?epoch=7&limit=10"), (e: unknown) =>
    e instanceof ApiError && e.status === 429 && e.code === "snapshot_pace_exceeded" && e.retryAfterMs === 3_600_000 && e.details.passesPerDay === 2);
  const plain = createApiClient({
    apiUrl: "https://hub.example", nodeId: randomUUID(), ed25519: generateKeyPairSync("ed25519").privateKey,
    fetch: (async () => new Response(JSON.stringify({ error: "operator_not_approved", message: "apply", operatorStatus: "none", applied: false }), { status: 403 })) as typeof fetch,
  });
  await assert.rejects(plain.get("/api/v1/sync/deltas?from=1&to=2&limit=10"), (e: unknown) =>
    e instanceof ApiError && e.code === "operator_not_approved" && e.retryAfterMs === undefined && e.details.operatorStatus === "none");
});
