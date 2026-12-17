import { createPublicKey, type KeyObject } from "node:crypto";
import type { PublicClient } from "viem";
import { z } from "zod";
import { RegistryDirectoryAbi, RootAnchorAbi } from "@ar/chain";
import { SparseMerkleTree, ZERO, branchValueHash, type Hex } from "@ar/merkle";
import type { SyncLeaf } from "@ar/shared";
import { ApiError, type ApiClient } from "../api-client.js";
import type { PinnedDeployment } from "../deployment.js";
import type { Logger } from "../log.js";
import type { LeafRow, NodeStore } from "../store.js";
import { VerifiedState, loadStoredEpoch, persistEpoch, type EpochTrees, type LeafChanges } from "./trees.js";
import { MAX_CARD_SIGNATURES, cardKids, parseKid, tooManySignatures, verifyLeaf } from "./verify-leaves.js";

/**
 * Node sync (P4 Task 10, SECURITY-CRITICAL): pulls the anchored snapshot / delta pages of the sync API (Task 6), verifies
 * every leaf (verify-leaves.ts) with card keys read from RegistryDirectory.keyAt on chain, rebuilds the branch trees and
 * the root tree itself, and ACCEPTS an epoch only when its own root equals RootAnchor.rootAt(epoch) and the epoch is not
 * invalidated, both read at the confirmed block (P2-R48: `finalized`, or latest − CONFIRMATIONS where the RPC has no
 * finalized tag; latest − CONFIRMATIONS on the local chain 31337).
 *
 * syncOnce:
 *  1. First call: load the newest stored epoch (warm restart) and check its root against rootAt (cheap); a store that is
 *     inconsistent or no longer matches the chain is ignored (cold sync).
 *  2. Read the head. Nothing newer than the current epoch, or the head epoch not yet confirmed on chain (rootAt = 0): done.
 *     RootAnchor.anchorAt(epoch) gives the root and the leafCount that bound the run (P4-R21): no more new leaves than
 *     leafCount are taken in, and the rebuilt branches must hold exactly leafCount leaves.
 *  3. Invalidated on chain: the epoch is refused ("invalidated"), nothing is downloaded.
 *  4. Deltas from the current epoch (span ≤ 168), else (cold start, too wide, deltas not served) the full snapshot.
 *     Changed branches are copies (the current state keeps serving meanwhile); EVERY registry's root-tree leaf is
 *     re-hashed as branchValueHash(branchRoot, leafCount, epoch).
 *  5. A leaf that fails verification ("verify_failed") or a root that differs from rootAt ("root_mismatch"): the full
 *     snapshot is fetched ONCE more; if that fails too, the epoch is REFUSED: recorded (store meta refused_epochs, /health
 *     refusedEpochs, ar_refused_total{reason="epoch_<reason>"}), logged as an error (the alert), and the previous epoch
 *     keeps serving. A refused epoch is tried again after retryRefusedMs (an invalidated one never).
 *  6. Accepted: branch + root-tree snapshots, leaves and sync_state stored in one transaction (KEEP_EPOCHS epochs kept),
 *     then the new VerifiedState replaces the current one.
 *
 * The API is never trusted blindly (Task 6 carried minors): every page's `epoch` (and `root`) must be the epoch being
 * paged; the registries (id, branch root, leaf count) must be the same on every page of a run, while their key lists are
 * merged across pages and only compared with the chain (a listed key that differs from keyAt is reported as a
 * key_mismatch); leaves must ascend strictly by (registryId, key) across pages (no duplicates, guaranteed progress).
 * Transport failures (API or RPC unreachable, 5xx) throw: nothing is refused, the next call tries again.
 *
 * Refusals asking again cannot fix (owner decision 2026-12-16, node operator approval) PAUSE sync instead: 403
 * operator_not_approved / agreement_required / suspended for pauseMs (15 min: the operator must act in the console), 429
 * (snapshot_pace_exceeded: the hub's limit on full snapshot downloads per node and day) until its Retry-After (else the
 * body's retryAt). The pause is logged ONCE when it begins; until it ends syncOnce throws SyncPausedError without asking
 * the hub or the chain anything.
 */

export type SyncResult = { epoch: bigint; applied: number } | { refused: bigint; reason: RefusalReason };
export type RefusalReason = "root_mismatch" | "invalidated" | "verify_failed";

/** Widest delta span the API serves (apps/api SYNC_MAX_DELTA_SPAN). */
export const MAX_DELTA_SPAN = 168n;
export const DEFAULT_PAGE_LIMIT = 2000;
const MAX_PAGE_LIMIT = 2000;
const LOCAL_CHAIN_ID = 31337;
const UINT64_MAX = (1n << 64n) - 1n;
const MAX_REFUSED_KEPT = 100;
export const REFUSED_META = "refused_epochs";

/** What syncOnce reports to /health and /metrics (main.ts NodeState / NodeMetrics). */
export interface SyncStateHooks {
  setSynced(o: { epoch: bigint; root: Hex }): void;
  /** the served epoch was dropped (invalidated on chain while it was served): the node holds no verified epoch now */
  dropSynced?(epoch: bigint): void;
  refuseEpoch(epoch: bigint): void;
  unrefuseEpoch(epoch: bigint): void;
}
export interface SyncMetricsHooks {
  buildSeconds(seconds: number): void;
  refused(reason: string): void;
}

export interface SyncContextOptions {
  /** the node's signed API client (snapshot and deltas need node auth) */
  api: Pick<ApiClient, "get">;
  publicClient: PublicClient;
  deployment: PinnedDeployment;
  store: NodeStore;
  log: Logger;
  /** CONFIRMATIONS: blocks behind latest where the RPC has no finalized block (and always on 31337) */
  confirmations: number;
  /** leaves per page (1..2000, default 2000) */
  pageLimit?: number;
  /** how long a refused epoch is left alone before it is tried again (default 5 min) */
  retryRefusedMs?: number;
  /** hard upper bound on the leaves one run takes in (default 10 000 000; RootAnchor.anchorAt(epoch).leafCount bounds it first) */
  maxLeaves?: number;
  /** after the RPC answered that it has no finalized block: how long until the tag is tried again (default 10 min) */
  finalizedReprobeMs?: number;
  /** how long sync pauses after a 403 the operator must act on (default OPERATOR_ACTION_PAUSE_MS, 15 min) */
  pauseMs?: number;
  /** the clock of the pauses, ms since the epoch (tests; default Date.now) */
  now?: () => number;
  state?: SyncStateHooks;
  metrics?: SyncMetricsHooks;
}

export interface SyncContext extends Required<Omit<SyncContextOptions, "state" | "metrics">> {
  state: SyncStateHooks | undefined;
  metrics: SyncMetricsHooks | undefined;
  /** the accepted epoch the node serves (null until the first sync or warm start) */
  current: VerifiedState | null;
  /** set by the node's stop(): a running sync ends at the next page */
  stopped: boolean;
  /** refused epochs (decimal) → why and when */
  refused: Map<string, { reason: RefusalReason; at: number }>;
  /** kid → its on-chain key, also as base64url of the raw 32 bytes (keyAt never changes once set) */
  keyCache: Map<string, { key: KeyObject; raw: string }>;
  running: Promise<SyncResult> | null;
  warmChecked: boolean;
  finalized: boolean | undefined;
  /** while `finalized` is false: when (ms since the epoch) the finalized tag is probed again */
  finalizedProbeAt: number;
  /** the pause on (see the module comment), or null */
  pause: SyncPause | null;
}

/** the default hard upper bound on the leaves of one epoch (SyncContextOptions.maxLeaves); the search index is sized from it */
export const DEFAULT_MAX_LEAVES = 10_000_000;

export function createSyncContext(o: SyncContextOptions): SyncContext {
  const ctx: SyncContext = {
    api: o.api, publicClient: o.publicClient, deployment: o.deployment, store: o.store, log: o.log, confirmations: o.confirmations,
    pageLimit: o.pageLimit ?? DEFAULT_PAGE_LIMIT, retryRefusedMs: o.retryRefusedMs ?? 300_000, maxLeaves: o.maxLeaves ?? DEFAULT_MAX_LEAVES,
    finalizedReprobeMs: o.finalizedReprobeMs ?? 600_000, pauseMs: o.pauseMs ?? OPERATOR_ACTION_PAUSE_MS, now: o.now ?? Date.now,
    state: o.state, metrics: o.metrics, current: null, stopped: false, refused: new Map(), keyCache: new Map(), running: null,
    warmChecked: false, finalized: undefined, finalizedProbeAt: 0, pause: null,
  };
  // refusals survive restarts
  try {
    const kept = JSON.parse(o.store.getMeta(REFUSED_META) ?? "[]") as { epoch: string; reason: RefusalReason; at: number }[];
    for (const r of kept) {
      if (typeof r.epoch !== "string" || !/^[0-9]{1,20}$/.test(r.epoch)) continue;
      ctx.refused.set(r.epoch, { reason: r.reason, at: Number(r.at) || 0 });
      ctx.state?.refuseEpoch(BigInt(r.epoch));
    }
  } catch {
    o.log.warn({}, "sync: the stored list of refused epochs is unreadable; starting with none");
  }
  return ctx;
}

/** One sync step (see the module comment). Calls never overlap: a call during a running sync gets that sync's result. */
export function syncOnce(ctx: SyncContext): Promise<SyncResult> {
  ctx.running ??= paced(ctx).finally(() => {
    ctx.running = null;
  });
  return ctx.running;
}

/** `run`, unless a pause is on (nothing is asked of the hub or the chain then); a refusal that pauses begins one, logged once. */
async function paced(ctx: SyncContext): Promise<SyncResult> {
  if (ctx.pause && ctx.now() < ctx.pause.until) throw new SyncPausedError(ctx.pause.code, ctx.pause.until);
  ctx.pause = null;
  try {
    return await run(ctx);
  } catch (e) {
    const p = e instanceof ApiError ? pauseOf(ctx, e) : null;
    if (!p) throw e;
    ctx.pause = p;
    logPause(ctx, e as ApiError, p);
    throw new SyncPausedError(p.code, p.until);
  }
}

/** The pause an API refusal begins (see the module comment), or null for an error the next interval tries again. */
function pauseOf(ctx: SyncContext, e: ApiError): SyncPause | null {
  const now = ctx.now();
  if (e.status === 429) {
    let ms = e.retryAfterMs;
    const retryAt = typeof e.details.retryAt === "string" ? Date.parse(e.details.retryAt) : Number.NaN;
    if (ms === undefined && !Number.isNaN(retryAt)) ms = Math.max(0, retryAt - now);
    if (ms === undefined) {
      if (e.code !== "snapshot_pace_exceeded") return null;
      ms = ctx.pauseMs;
    }
    return { code: e.code, until: now + Math.min(ms, MAX_RETRY_AFTER_MS) };
  }
  if (operatorActionRefusal(e)) return { code: e.code, until: now + ctx.pauseMs };
  return null;
}

/** The one line a pause is logged with: what the operator has to do, and when sync tries again. */
function logPause(ctx: SyncContext, e: ApiError, p: SyncPause): void {
  const retryAt = new Date(p.until).toISOString();
  const fields = { code: e.code, retryAt, hubMessage: e.message };
  switch (e.code) {
    case "operator_not_approved": {
      const status = typeof e.details.operatorStatus === "string" ? e.details.operatorStatus : "unknown";
      ctx.log.warn({ ...fields, operatorStatus: status }, `sync paused: the hub syncs only nodes of an approved node operator, and this node's operator is not approved (status: ${status}). The operator must apply to run a node in the console${status === "pending" ? " (an application is waiting for an admin's review)" : ""}; sync tries again at ${retryAt}`);
      return;
    }
    case "agreement_required": {
      const version = typeof e.details.agreementVersion === "string" ? ` (version ${e.details.agreementVersion})` : "";
      ctx.log.warn(fields, `sync paused: the node's operator must accept the current Node Operator Agreement${version} in the console; sync tries again at ${retryAt}`);
      return;
    }
    case "suspended":
      ctx.log.warn(fields, `sync paused: the hub reports this node or its operator's account as suspended (an operator whose approval was revoked has its nodes suspended). Contact support; sync tries again at ${retryAt}`);
      return;
    case "snapshot_pace_exceeded": {
      const perDay = typeof e.details.passesPerDay === "number" ? `${e.details.passesPerDay} ` : "";
      ctx.log.info(fields, `sync waits: the hub allows ${perDay}full snapshot downloads per node per 24 hours and this node used them; the next may start at ${retryAt}`);
      return;
    }
    default:
      ctx.log.info(fields, `sync waits: the hub asked this node to wait (${e.status} ${e.code}); sync tries again at ${retryAt}`);
  }
}

export class SyncStoppedError extends Error {
  constructor() {
    super("sync stopped");
    this.name = "SyncStoppedError";
  }
}

/** Why sync is paused and until when (ms since the epoch): see the module comment. */
export interface SyncPause { code: string; until: number }
/** syncOnce while a pause is on, or the run that began it: the hub refused this node in a way asking again cannot fix yet. */
export class SyncPausedError extends Error {
  constructor(readonly code: string, readonly until: number) {
    super(`sync paused until ${new Date(until).toISOString()} (${code})`);
    this.name = "SyncPausedError";
  }
}
/** how long sync waits after a refusal only the node's operator can lift (SyncContextOptions.pauseMs default) */
export const OPERATOR_ACTION_PAUSE_MS = 15 * 60_000;
/** 403 codes the operator lifts in the console (apply, accept the agreement) or support lifts (suspended) */
const OPERATOR_ACTION_CODES = new Set(["operator_not_approved", "agreement_required", "suspended"]);
/** A 403 only the node's operator (in the console) or support can lift: sync and the heartbeat (heartbeat-pause.ts) pause on it. */
export const operatorActionRefusal = (e: unknown): e is ApiError => e instanceof ApiError && e.status === 403 && OPERATOR_ACTION_CODES.has(e.code);
/** the longest wait a 429 is honoured for (the hub's snapshot pace counts a rolling 24 h); a longer one is cut to this */
export const MAX_RETRY_AFTER_MS = 25 * 3_600_000;

// ------------------------------------------------------------------------------------------------ wire shapes

const lower = (h: string) => h.toLowerCase() as Hex;
const hex32 = z.string().regex(/^0x[0-9a-fA-F]{64}$/).transform(lower);
const dec = z.string().regex(/^(0|[1-9][0-9]{0,19})$/);
const headSchema = z.object({ epoch: dec, root: hex32, txHash: hex32.nullable().optional() }).nullable();
const leafSchema = z.object({
  registryId: hex32, key: hex32, valueHash: hex32,
  agentId: z.string().max(2048).nullable(),
  id: z.string().max(200).nullable(),
  card: z.record(z.string(), z.unknown()).nullable(),
  cardHash: hex32.nullable(),
  tier: z.number().int().nullable(),
  status: z.number().int().nullable(),
  kyaCredHash: hex32.nullable(),
  updatedEpoch: dec.nullable(),
  kya: z.object({ jwt: z.string().max(64 * 1024), attestationUid: hex32.nullable() }).nullable(),
});
const pageSchema = z.object({
  epoch: dec,
  root: hex32,
  registries: z.array(z.object({
    registryId: hex32, branchRoot: hex32, leafCount: dec,
    keys: z.array(z.object({ kid: z.string().max(200), publicKey: z.string().regex(/^[A-Za-z0-9_-]{43}$/), retired: z.boolean() })).max(10_000),
  })).max(1_000_000),
  leaves: z.array(leafSchema).max(MAX_PAGE_LIMIT),
  nextCursor: z.string().regex(/^[A-Za-z0-9_-]{1,400}$/).nullable(),
});
type Page = z.infer<typeof pageSchema>;
type Leaf = z.infer<typeof leafSchema>;

const issues = (e: z.ZodError) => e.issues.slice(0, 3).map((i) => `${i.path.join(".")}: ${i.message}`).join("; ");

// ------------------------------------------------------------------------------------------------ chain reads

const UNSUPPORTED_TAG = /invalid block tag|unknown block tag|unsupported block tag|block tag .*not (supported|recogni[sz]ed)|"?finalized"? (is )?not (supported|available)|method not found|invalid params/i;
function looksLikeUnsupportedTag(err: unknown): boolean {
  for (let e = err as Record<string, unknown> | undefined, i = 0; e && i < 8; e = e.cause as Record<string, unknown> | undefined, i++) {
    if (e.code === -32601 || e.code === -32602) return true;
    for (const k of ["message", "shortMessage", "details"]) if (typeof e[k] === "string" && UNSUPPORTED_TAG.test(e[k] as string)) return true;
  }
  return false;
}

/** An answer to the finalized tag must look "unsupported" this many times in a row before the weaker rule is taken. */
const UNSUPPORTED_PROBES = 3;

async function finalizedBlock(ctx: SyncContext): Promise<bigint> {
  const n = (await ctx.publicClient.getBlock({ blockTag: "finalized" })).number;
  if (n === null || n === undefined) throw new Error("the finalized block has no number");
  return n;
}

/**
 * The confirmed block (P2-R48). A transient error throws (never downgrades to the weaker rule). An "unsupported tag"
 * answer downgrades only when it repeats UNSUPPORTED_PROBES times in a row, and not for good (P4-R21 M8): the finalized
 * tag is probed again every finalizedReprobeMs and taken back as soon as the RPC serves it. Once the RPC has served a
 * finalized block, the node never downgrades.
 */
async function confirmedBlock(ctx: SyncContext): Promise<bigint> {
  if (ctx.deployment.chainId !== LOCAL_CHAIN_ID) {
    if (ctx.finalized !== false) {
      for (let i = 1; ; i++) {
        try {
          const n = await finalizedBlock(ctx);
          ctx.finalized = true;
          return n;
        } catch (err) {
          if (ctx.finalized === true || !looksLikeUnsupportedTag(err)) throw err;
          if (i < UNSUPPORTED_PROBES) continue;
          ctx.finalized = false;
          ctx.finalizedProbeAt = Date.now() + ctx.finalizedReprobeMs;
          ctx.log.warn({ err: err as Error }, "sync: the RPC has no finalized block; trust reads use latest minus CONFIRMATIONS until it serves one");
          break;
        }
      }
    } else if (Date.now() >= ctx.finalizedProbeAt) {
      ctx.finalizedProbeAt = Date.now() + ctx.finalizedReprobeMs;
      try {
        const n = await finalizedBlock(ctx);
        ctx.finalized = true;
        ctx.log.info({ block: n }, "sync: the RPC serves the finalized block again; trust reads use it from now on");
        return n;
      } catch {
        /* still unsupported (or a transient error): latest minus CONFIRMATIONS until the next probe */
      }
    }
  }
  const latest = await ctx.publicClient.getBlockNumber({ cacheTime: 0 });
  const back = BigInt(ctx.confirmations);
  return latest > back ? latest - back : 0n;
}

const rootAt = async (ctx: SyncContext, epoch: bigint, blockNumber: bigint) =>
  lower((await ctx.publicClient.readContract({ address: ctx.deployment.contracts.RootAnchor, abi: RootAnchorAbi, functionName: "rootAt", args: [epoch], blockNumber })) as string);
/** RootAnchor.anchorAt(epoch): its root (ZERO when not posted) and leafCount (the sum of its branch sizes, worker anchor.ts). */
const anchorAt = async (ctx: SyncContext, epoch: bigint, blockNumber: bigint) => {
  const a = (await ctx.publicClient.readContract({ address: ctx.deployment.contracts.RootAnchor, abi: RootAnchorAbi, functionName: "anchorAt", args: [epoch], blockNumber })) as { root: string; leafCount: bigint };
  return { root: lower(a.root), leafCount: BigInt(a.leafCount) };
};
const isInvalidated = async (ctx: SyncContext, epoch: bigint, blockNumber: bigint) =>
  (await ctx.publicClient.readContract({ address: ctx.deployment.contracts.RootAnchor, abi: RootAnchorAbi, functionName: "isInvalidated", args: [epoch], blockNumber })) !== false;

const SPKI_ED25519 = Buffer.from("302a300506032b6570032100", "hex");
const RAW_KEY = /^0x[0-9a-f]{64}$/;
/** chain reads issued at once (P4-R21 I1: key reads go out in batches, not one sequential round trip per kid) */
const READS_AT_ONCE = 8;

async function inBatches<T>(items: readonly T[], fn: (item: T) => Promise<void>): Promise<void> {
  for (let i = 0; i < items.length; i += READS_AT_ONCE) await Promise.all(items.slice(i, i + READS_AT_ONCE).map(fn));
}

/** What one sync run (its delta build and its one more snapshot) learnt from RegistryDirectory at its confirmed block. */
interface RunCache {
  /** registry → getRegistry(id).keyVersion: no key exists above it */
  keyVersions: Map<Hex, number>;
  /** kids with no usable key on chain (above keyVersion, ZERO, or not an importable Ed25519 key) */
  noKey: Set<string>;
}
const newRunCache = (): RunCache => ({ keyVersions: new Map(), noKey: new Set() });

/** A raw on-chain key as a KeyObject, or null when it is not a 32-byte key OpenSSL imports (P4-R21 M3: never throws). */
function importKey(raw: unknown): { key: KeyObject; raw: string } | null {
  if (typeof raw !== "string") return null;
  const hex = raw.toLowerCase();
  if (!RAW_KEY.test(hex) || hex === ZERO) return null;
  const bytes = Buffer.from(hex.slice(2), "hex");
  try {
    return { key: createPublicKey({ key: Buffer.concat([SPKI_ED25519, bytes]), format: "der", type: "spki" }), raw: bytes.toString("base64url") };
  } catch {
    return null;
  }
}

/**
 * The on-chain keys of `kids` (RegistryDirectory at the confirmed block). A set key never changes, so it is cached per
 * kid for good. The API is untrusted and signatures are outside cardHash, so kids cost bounded reads only (P4-R21 I1):
 * each registry's keyVersion is read once per run and a kid above it is never read (no key exists there); a kid with no
 * usable key is remembered for the run; reads go out in batches. `listed` is what the API's pages list per kid: a kid
 * listed with any other key than the chain's is returned in `mismatched`.
 */
async function chainKeys(ctx: SyncContext, block: bigint, kids: Iterable<string>, listed: ReadonlyMap<string, ReadonlySet<string>>, run: RunCache) {
  const want: { kid: string; registryId: Hex; version: number }[] = [];
  for (const kid of kids) {
    const p = parseKid(kid);
    if (p && !ctx.keyCache.has(kid) && !run.noKey.has(kid)) want.push({ kid, ...p });
  }
  const registries = [...new Set(want.map((w) => w.registryId))].filter((id) => !run.keyVersions.has(id));
  await inBatches(registries, async (id) => {
    const r = (await ctx.publicClient.readContract({ address: ctx.deployment.contracts.RegistryDirectory, abi: RegistryDirectoryAbi, functionName: "getRegistry", args: [id], blockNumber: block })) as { keyVersion: number | bigint };
    run.keyVersions.set(id, Number(r.keyVersion));
  });
  const reads = want.filter((w) => {
    if (w.version <= run.keyVersions.get(w.registryId)!) return true;
    run.noKey.add(w.kid);
    return false;
  });
  await inBatches(reads, async ({ kid, registryId, version }) => {
    const raw: unknown = await ctx.publicClient.readContract({ address: ctx.deployment.contracts.RegistryDirectory, abi: RegistryDirectoryAbi, functionName: "keyAt", args: [registryId, version], blockNumber: block });
    const known = importKey(raw);
    if (!known) {
      run.noKey.add(kid);
      if (typeof raw !== "string" || raw.toLowerCase() !== ZERO) ctx.log.warn({ kid }, "sync: RegistryDirectory holds a key for this kid that is not an importable Ed25519 key; nothing verifies with it");
      return;
    }
    ctx.keyCache.set(kid, known);
  });

  const keys = new Map<string, KeyObject>();
  const mismatched = new Set<string>();
  for (const kid of kids) {
    const known = ctx.keyCache.get(kid);
    if (!known) continue;
    keys.set(kid, known.key);
    if ([...(listed.get(kid) ?? [])].some((k) => k !== known.raw)) mismatched.add(kid);
  }
  return { keys, mismatched };
}

/**
 * Stops serving `epoch` at once (P4 Task 11; Task 10 review M1): when it is the current epoch, `current` is dropped (the
 * resolver then answers not_synced, the watcher has nothing to judge with) and /health shows no epoch; either way the epoch
 * is recorded as refused for `reason` (store, /health refusedEpochs, ar_refused_total, the error log) unless it already
 * is. A sync never takes an "invalidated" epoch back. Returns whether the current epoch was dropped.
 */
export function dropEpoch(ctx: SyncContext, epoch: bigint, reason: RefusalReason, detail: string): boolean {
  const dropped = ctx.current !== null && ctx.current.epoch === epoch;
  if (dropped) {
    ctx.current = null;
    ctx.state?.dropSynced?.(epoch);
  }
  if (ctx.refused.get(epoch.toString())?.reason !== reason) refuse(ctx, epoch, reason, detail);
  return dropped;
}

/**
 * Re-reads RootAnchor.isInvalidated(current epoch) at `latest` (main.ts every 30 s): an invalidation takes effect as soon
 * as it is mined, not after the confirmation depth. Drops the epoch when it is invalidated (dropEpoch) and returns true;
 * false when it stands or nothing is served. An RPC failure throws (the caller logs it and tries again).
 */
export async function recheckInvalidation(ctx: SyncContext): Promise<boolean> {
  const cur = ctx.current;
  if (!cur) return false;
  const invalidated = (await ctx.publicClient.readContract({ address: ctx.deployment.contracts.RootAnchor, abi: RootAnchorAbi, functionName: "isInvalidated", args: [cur.epoch] })) !== false;
  if (!invalidated) return false;
  dropEpoch(ctx, cur.epoch, "invalidated", "RootAnchor.isInvalidated(epoch) became true while the node served it");
  return true;
}

// ------------------------------------------------------------------------------------------------ building an epoch

type Mode = { kind: "snapshot" } | { kind: "deltas"; base: VerifiedState };
interface Built { trees: EpochTrees; leaves: LeafChanges; applied: number }
type BuildResult = { ok: true; built: Built } | { ok: false; reason: RefusalReason | "unavailable"; detail: string };

const rejected = (reason: RefusalReason, detail: string): BuildResult => ({ ok: false, reason, detail });

/** RootAnchor.anchorAt(epoch) at the confirmed block: the root and the total leaf count the epoch must rebuild to. */
interface Anchor { root: Hex; leafCount: bigint }

/**
 * Pages one snapshot or delta run of `target` and builds its trees from verified leaves. Intake is bounded by the anchor
 * (P4-R21 I2): a run never takes in more new leaves than anchor.leafCount, nor (deltas) removes more than its base
 * holds, and the built branches must hold exactly anchor.leafCount leaves.
 */
async function build(ctx: SyncContext, mode: Mode, target: bigint, anchor: Anchor, block: bigint, txHash: Hex | null, cache: RunCache): Promise<BuildResult> {
  const chainRoot = anchor.root;
  const limit = Math.min(Math.max(1, Math.floor(ctx.pageLimit)), MAX_PAGE_LIMIT);
  const base = mode.kind === "deltas" ? mode.base : null;
  const baseLeaves = base ? base.registries.reduce((n, id) => n + base.branch(id).size, 0) : 0;
  const work = new Map<Hex, SparseMerkleTree>(); // the branches this run changes (copies, never the serving trees)
  const tree = (id: Hex): SparseMerkleTree => {
    let t = work.get(id);
    if (!t) {
      const b = base?.branch(id);
      t = b && b.size > 0 ? SparseMerkleTree.fromSnapshot(b.toSnapshot()) : new SparseMerkleTree();
      work.set(id, t);
    }
    return t;
  };
  const put: LeafRow[] = [];
  const remove: { registryId: Hex; key: Hex }[] = [];
  const listed = new Map<string, Set<string>>();
  let registries: Page["registries"] | null = null;
  let last = "";
  let taken = 0;
  let puts = 0;
  let removals = 0;
  let cursor: string | null = null;

  do {
    if (ctx.stopped) throw new SyncStoppedError();
    const q = `limit=${limit}${cursor ? `&cursor=${cursor}` : ""}`;
    const path = base ? `/api/v1/sync/deltas?from=${base.epoch}&to=${target}&${q}` : `/api/v1/sync/snapshot?epoch=${target}&${q}`;
    let raw: unknown;
    try {
      raw = await ctx.api.get(path);
    } catch (e) {
      // deltas this API cannot serve (pruned, not posted, too wide): the caller takes the snapshot instead
      if (base && e instanceof ApiError && [400, 404, 409, 410].includes(e.status)) return { ok: false, reason: "unavailable", detail: `${e.status} ${e.code}` };
      throw e;
    }
    const parsed = pageSchema.safeParse(raw);
    if (!parsed.success) return rejected("verify_failed", `malformed page: ${issues(parsed.error)}`);
    const page = parsed.data;
    if (page.epoch !== target.toString()) return rejected("verify_failed", `a page of epoch ${page.epoch} while paging epoch ${target}`);
    if (page.root !== chainRoot) return rejected("root_mismatch", `the API's root ${page.root} of epoch ${target} is not rootAt ${chainRoot}`);
    if (page.leaves.length > limit) return rejected("verify_failed", `a page of ${page.leaves.length} leaves (limit ${limit})`);
    if (page.nextCursor !== null && page.leaves.length === 0) return rejected("verify_failed", "an empty page with a cursor");

    // the registries of the epoch: the same on every page; their keys are merged (and only checked against the chain)
    const shape = page.registries.map((r) => `${r.registryId}:${r.branchRoot}:${r.leafCount}`).join(",");
    if (registries === null) {
      registries = page.registries;
      if (new Set(registries.map((r) => r.registryId)).size !== registries.length) return rejected("verify_failed", "a registry is listed twice");
    } else if (shape !== registries.map((r) => `${r.registryId}:${r.branchRoot}:${r.leafCount}`).join(",")) {
      return rejected("verify_failed", "the registries of the epoch differ between pages");
    }
    for (const r of page.registries) for (const k of r.keys) {
      if (!k.kid.toLowerCase().startsWith(`${r.registryId}#`)) continue; // another registry's kid is nobody's key here
      let s = listed.get(k.kid);
      if (!s) listed.set(k.kid, (s = new Set()));
      s.add(k.publicKey);
    }
    const inEpoch = new Set(registries.map((r) => r.registryId));

    // order (strictly ascending across pages), size bounds, and the kids the cards are signed with
    const kids = new Set<string>();
    for (const l of page.leaves) {
      const id = `${l.registryId}|${l.key}`;
      if (id <= last) return rejected("verify_failed", `leaves out of order or repeated at ${id}`);
      last = id;
      if (l.valueHash === ZERO) removals++;
      else puts++;
      if (!l.card) continue;
      if (tooManySignatures(l.card)) return rejected("verify_failed", `leaf ${l.key} of registry ${l.registryId}: card_signature: more than ${MAX_CARD_SIGNATURES} signatures`);
      for (const kid of cardKids(l.card)) if (parseKid(kid)?.registryId === l.registryId) kids.add(kid);
    }
    taken += page.leaves.length;
    if (taken > ctx.maxLeaves) return rejected("verify_failed", `more than ${ctx.maxLeaves} leaves`);
    if (BigInt(puts) > anchor.leafCount) return rejected("verify_failed", `more leaves than RootAnchor.anchorAt(${target}).leafCount ${anchor.leafCount}`);
    if (removals > baseLeaves) return rejected("verify_failed", `more removals (${removals}) than the ${baseLeaves} leaves of epoch ${base?.epoch ?? "none"}`);
    const { keys, mismatched } = await chainKeys(ctx, block, kids, listed, cache);

    for (const l of page.leaves as Leaf[]) {
      if (l.valueHash === ZERO) {
        // a removal (deltas only): nothing else may be set, and it must be of a registry of either epoch
        if (!base) return rejected("verify_failed", `a removal in a snapshot (${l.key})`);
        if (l.agentId !== null || l.id !== null || l.card !== null || l.cardHash !== null || l.tier !== null || l.status !== null || l.kyaCredHash !== null || l.updatedEpoch !== null || l.kya !== null) {
          return rejected("verify_failed", `removal ${l.key} of ${l.registryId} carries leaf data`);
        }
        if (!inEpoch.has(l.registryId) && base.branch(l.registryId).size === 0) return rejected("verify_failed", `removal ${l.key} of unknown registry ${l.registryId}`);
        tree(l.registryId).set(l.key, ZERO);
        remove.push({ registryId: l.registryId, key: l.key });
        continue;
      }
      if (!inEpoch.has(l.registryId)) return rejected("verify_failed", `leaf ${l.key} of registry ${l.registryId}, which is not in epoch ${target}`);
      const check = await verifyLeaf(l as SyncLeaf, keys, { epoch: target, mismatched });
      if (!check.ok) return rejected("verify_failed", `leaf ${l.key} of registry ${l.registryId}: ${check.reason}`);
      tree(l.registryId).set(l.key, l.valueHash);
      put.push({ registryId: l.registryId, key: l.key, valueHash: l.valueHash, data: JSON.stringify(l) });
    }
    cursor = page.nextCursor;
  } while (cursor !== null);

  // the epoch's branches (changed copies, else the serving trees, which are never mutated) and its root tree
  const branches = new Map<Hex, SparseMerkleTree>();
  const rootTree = new SparseMerkleTree();
  const differs: string[] = [];
  for (const r of registries ?? []) {
    const t = work.get(r.registryId) ?? base?.branch(r.registryId) ?? new SparseMerkleTree();
    branches.set(r.registryId, t);
    rootTree.set(r.registryId, branchValueHash(t.root, BigInt(t.size), target));
    if (t.root !== r.branchRoot || t.size.toString() !== r.leafCount) differs.push(r.registryId);
  }
  if (rootTree.root !== chainRoot) {
    return rejected("root_mismatch", `rebuilt root ${rootTree.root} of epoch ${target} is not rootAt ${chainRoot}${differs.length ? `; branches that differ from the API's: ${differs.slice(0, 5).join(", ")}` : ""}`);
  }
  const total = [...branches.values()].reduce((n, t) => n + BigInt(t.size), 0n);
  if (total !== anchor.leafCount) return rejected("root_mismatch", `the branches of epoch ${target} hold ${total} leaves, RootAnchor.anchorAt(${target}).leafCount is ${anchor.leafCount}`);
  // a registry that left the epoch: its stored leaves go (the API lists them as removals; this also covers it if not)
  if (base) {
    for (const id of base.registries) {
      if (branches.has(id)) continue;
      for (const [key] of base.branch(id).entries()) remove.push({ registryId: id, key });
    }
  }
  const applied = put.length + remove.filter((r) => branches.has(r.registryId)).length;
  return { ok: true, built: { trees: { epoch: target, root: rootTree.root, txHash, rootTree, branches }, leaves: { replace: !base, put, remove }, applied } };
}

// ------------------------------------------------------------------------------------------------ the sync step

function recordRefusals(ctx: SyncContext) {
  while (ctx.refused.size > MAX_REFUSED_KEPT) ctx.refused.delete(ctx.refused.keys().next().value!);
  const list = [...ctx.refused].map(([epoch, r]) => ({ epoch, reason: r.reason, at: r.at }));
  ctx.store.setMeta(REFUSED_META, JSON.stringify(list));
}

function refuse(ctx: SyncContext, epoch: bigint, reason: RefusalReason, detail: string): SyncResult {
  ctx.refused.delete(epoch.toString());
  ctx.refused.set(epoch.toString(), { reason, at: Date.now() });
  recordRefusals(ctx);
  ctx.state?.refuseEpoch(epoch);
  ctx.metrics?.refused(`epoch_${reason}`);
  ctx.log.error({ epoch, reason, detail, serving: ctx.current?.epoch ?? null },
    "EPOCH REFUSED: the node will not serve this epoch (it did not verify against the chain); the previous epoch keeps serving. Check the API and RootAnchor.");
  return { refused: epoch, reason };
}

const stateOf = (ctx: SyncContext, e: EpochTrees) =>
  new VerifiedState(e.epoch, e.root, e.rootTree, e.branches, { chainId: ctx.deployment.chainId, contract: ctx.deployment.contracts.RootAnchor, txHash: e.txHash }, ctx.store);

/** Warm restart: the newest stored epoch, if it is consistent and still rootAt on chain (and not invalidated). */
async function warmStart(ctx: SyncContext): Promise<void> {
  let stored: EpochTrees | null;
  try {
    stored = loadStoredEpoch(ctx.store);
  } catch (e) {
    ctx.log.warn({ err: e as Error }, "sync: the stored trees are not consistent; syncing from a full snapshot");
    return;
  }
  if (!stored) return;
  const block = await confirmedBlock(ctx);
  const onChain = await rootAt(ctx, stored.epoch, block);
  if (onChain !== stored.root) {
    ctx.log.warn({ epoch: stored.epoch, stored: stored.root, onChain }, "sync: the stored epoch's root is not rootAt on chain (a reorg, or another chain); syncing from a full snapshot");
    return;
  }
  if (await isInvalidated(ctx, stored.epoch, block)) {
    ctx.log.warn({ epoch: stored.epoch }, "sync: the stored epoch was invalidated on chain; syncing from a full snapshot");
    return;
  }
  ctx.current = stateOf(ctx, stored);
  ctx.state?.setSynced({ epoch: stored.epoch, root: stored.root });
  ctx.log.info({ epoch: stored.epoch, root: stored.root }, "sync: resumed from the stored trees");
}

async function run(ctx: SyncContext): Promise<SyncResult> {
  if (!ctx.warmChecked && ctx.current === null) {
    await warmStart(ctx);
    ctx.warmChecked = true;
  }
  const have = ctx.current?.epoch ?? 0n;
  const head = headSchema.safeParse(await ctx.api.get("/api/v1/sync/head"));
  if (!head.success) throw new Error(`sync: the API's head is malformed (${issues(head.error)})`);
  if (head.data === null) return { epoch: have, applied: 0 };
  const target = BigInt(head.data.epoch);
  if (target === 0n || target > UINT64_MAX) throw new Error(`sync: the API's head epoch ${target} is out of range`);
  if (ctx.current && target <= ctx.current.epoch) return { epoch: have, applied: 0 };

  const prev = ctx.refused.get(target.toString());
  if (prev && (prev.reason === "invalidated" || Date.now() - prev.at < ctx.retryRefusedMs)) return { refused: target, reason: prev.reason };

  const block = await confirmedBlock(ctx);
  const anchor = await anchorAt(ctx, target, block);
  if (anchor.root === ZERO) {
    ctx.log.debug({ epoch: target, block }, "sync: the head epoch is not confirmed on chain yet");
    return { epoch: have, applied: 0 };
  }
  if (await isInvalidated(ctx, target, block)) return refuse(ctx, target, "invalidated", "RootAnchor.isInvalidated(epoch) is true");

  const t0 = performance.now();
  const txHash = head.data.txHash ?? null;
  const cache = newRunCache();
  const snapshot = () => build(ctx, { kind: "snapshot" }, target, anchor, block, txHash, cache);
  let r = ctx.current && target - ctx.current.epoch <= MAX_DELTA_SPAN ? await build(ctx, { kind: "deltas", base: ctx.current }, target, anchor, block, txHash, cache) : await snapshot();
  if (!r.ok && r.reason === "unavailable") {
    ctx.log.info({ epoch: target, from: have, detail: r.detail }, "sync: deltas not available; taking the full snapshot");
    r = await snapshot();
  }
  if (!r.ok) {
    ctx.log.warn({ epoch: target, reason: r.reason, detail: r.detail }, "sync: the epoch did not verify; fetching the full snapshot once more");
    r = await snapshot();
  }
  if (!r.ok) return refuse(ctx, target, r.reason === "unavailable" ? "verify_failed" : r.reason, r.detail);

  const { trees, leaves, applied } = r.built;
  persistEpoch(ctx.store, trees, leaves);
  ctx.current = stateOf(ctx, trees);
  const seconds = (performance.now() - t0) / 1000;
  ctx.metrics?.buildSeconds(seconds);
  ctx.state?.setSynced({ epoch: target, root: trees.root });
  if (ctx.refused.delete(target.toString())) {
    recordRefusals(ctx);
    ctx.state?.unrefuseEpoch(target);
  }
  ctx.log.info({ epoch: target, root: trees.root, applied, full: leaves.replace, seconds: Number(seconds.toFixed(3)) }, "sync: epoch verified and accepted");
  return { epoch: target, applied };
}
