import { randomInt } from "node:crypto";
import type { Account, Address, Hex, PublicClient, WalletClient } from "viem";
import type { SafeFetch } from "@ar/api/safe-fetch";
import { createTxSender, type TxStore } from "@ar/chain";
import type { Answer } from "@ar/verify/answer";
import type { PinnedDeployment } from "../deployment.js";
import type { Logger } from "../log.js";
import type { NodeStore } from "../store.js";
import type { VerifiedState } from "../sync/trees.js";
import { challengeFault, retryChallenges, type ChallengeContext, type ChallengeOutcome } from "./challenge.js";
import { probeOnce, type ProbeResult } from "./probes.js";
import { REPORT_MS, reportOnce, type ReportRun } from "./reporter.js";
import { evidenceOnce, sampleOnce, type SampleResult, type SamplerContext } from "./sampler.js";

/**
 * The watcher (P4 Task 15): wires the sampler, the challenger and the reporter around one @ar/chain tx sender for the
 * challenger account (CHALLENGER_KEY, else the watcher's signer) persisting in the node store's `txs` table.
 * Timers (each 0 = off; then only the methods run it): sampleOnce every SAMPLE_MS (60 s); probeOnce (endpoint probes, probes.ts) every PROBE_MS (60 s); every REPORT_MS (60 s) the
 * evidence feed, the retry of queued / in-flight challenges, then the report. Runs never overlap their own kind.
 */

export const SAMPLE_MS = 60_000;
/** ms between probe rounds (probes.ts: up to PROBES_PER_MIN agents each) */
export const PROBE_MS = 60_000;

export interface WatcherOptions {
  publicClient: PublicClient;
  walletClient: WalletClient;
  /** the challenger account (a local account: it signs locally) */
  account: Account;
  /** the watcher's SIGNER account, which signs the measurements (default: `account`; the API binds measurements to the node's signer) */
  signer?: Account;
  deployment: PinnedDeployment;
  store: NodeStore;
  /** default store.txs (tests wrap it) */
  txStore?: TxStore;
  verified(): VerifiedState | null;
  api: SamplerContext["api"] & { post<T = unknown>(path: string, body: unknown): Promise<T> };
  fetch: SafeFetch;
  allowHttp: boolean;
  log: Logger;
  self?: SamplerContext["self"];
  random?: () => number;
  now?: () => number;
  maxFeePerGasWei?: bigint | null;
  maxPostCostWei?: bigint;
  receiptTimeoutMs?: number;
  receiptPollMs?: number;
  /** REPLACE_AFTER_SEC of the challenger's sender (default 300) */
  replaceAfterSec?: number;
  sampleMs?: number;
  reportMs?: number;
  probeMs?: number;
}

export interface Watcher {
  ctx: SamplerContext;
  sampleOnce(): Promise<SampleResult>;
  evidenceOnce(): ReturnType<typeof evidenceOnce>;
  retryChallenges(): Promise<ChallengeOutcome[]>;
  challengeFault(a: Answer, sig: Hex): Promise<ChallengeOutcome>;
  probeOnce(): Promise<ProbeResult>;
  reportOnce(): Promise<ReportRun>;
  start(): void;
  stop(): Promise<void>;
}

/** uniform in [0, 1); randomInt needs max - min below 2^48 */
const cryptoRandom = () => randomInt(0, 2 ** 48 - 1) / 2 ** 48;

export function createWatcher(o: WatcherOptions): Watcher {
  const txStore = o.txStore ?? o.store.txs;
  const sender = createTxSender({
    publicClient: o.publicClient, walletClient: o.walletClient, account: o.account, chainId: o.deployment.chainId, store: txStore,
    ...(o.maxFeePerGasWei !== undefined ? { maxFeePerGasWei: o.maxFeePerGasWei } : {}),
    ...(o.maxPostCostWei !== undefined ? { maxPostCostWei: o.maxPostCostWei } : {}),
    ...(o.receiptTimeoutMs !== undefined ? { receiptTimeoutMs: o.receiptTimeoutMs } : {}),
    ...(o.receiptPollMs !== undefined ? { receiptPollMs: o.receiptPollMs } : {}),
    ...(o.replaceAfterSec !== undefined ? { replaceAfterSec: o.replaceAfterSec } : {}),
    log: o.log,
  });
  const ctx: SamplerContext & ChallengeContext = {
    publicClient: o.publicClient, deployment: o.deployment, store: o.store, txStore, sender, challenger: o.account.address as Address,
    verified: o.verified, log: o.log, api: o.api, fetch: o.fetch, allowHttp: o.allowHttp, random: o.random ?? cryptoRandom,
    ...(o.self ? { self: o.self } : {}), ...(o.now ? { now: o.now } : {}),
  };
  const probeAccount = o.signer ?? o.account;
  const probeCtx = {
    store: o.store, verified: o.verified, fetch: o.fetch, allowHttp: o.allowHttp, random: ctx.random, log: o.log, chainId: o.deployment.chainId,
    account: { address: probeAccount.address, signTypedData: (a: never) => probeAccount.signTypedData!(a) },
    ...(o.now ? { now: o.now } : {}),
  };
  const reporterCtx = { api: o.api, store: o.store, txStore, log: o.log, ...(o.now ? { now: o.now } : {}) };

  const running = new Map<string, Promise<unknown>>();
  /** at most one run of each kind at a time (a timer tick while one runs is skipped) */
  const once = <T>(kind: string, fn: () => Promise<T>): Promise<T> => {
    const cur = running.get(kind) as Promise<T> | undefined;
    if (cur) return cur;
    const p = fn().finally(() => running.delete(kind));
    running.set(kind, p);
    return p;
  };
  const w: Watcher = {
    ctx,
    sampleOnce: () => once("sample", () => sampleOnce(ctx)),
    evidenceOnce: () => once("evidence", () => evidenceOnce(ctx)),
    retryChallenges: () => once("retry", () => retryChallenges(ctx)),
    challengeFault: (a, sig) => challengeFault(ctx, a, sig),
    probeOnce: () => once("probe", () => probeOnce(probeCtx)),
    reportOnce: () => once("report", () => reportOnce(reporterCtx)),
    start() {
      const every = (ms: number, fn: () => Promise<unknown>, what: string) => {
        if (ms <= 0) return;
        const t = setInterval(() => void fn().catch((e: unknown) => o.log.warn({ err: e as Error }, `watcher: ${what} failed; trying again next interval`)), ms);
        t.unref();
        timers.push(t);
      };
      every(o.sampleMs ?? SAMPLE_MS, () => w.sampleOnce(), "sampling");
      every(o.probeMs ?? PROBE_MS, () => w.probeOnce(), "probing");
      every(o.reportMs ?? REPORT_MS, async () => {
        await w.evidenceOnce().catch((e: unknown) => o.log.warn({ err: e as Error }, "watcher: the evidence feed could not be read"));
        await w.retryChallenges().catch((e: unknown) => o.log.warn({ err: e as Error }, "watcher: retrying challenges failed"));
        await w.reportOnce();
      }, "reporting");
    },
    async stop() {
      for (const t of timers.splice(0)) clearInterval(t);
      await Promise.allSettled([...running.values()]);
    },
  };
  const timers: NodeJS.Timeout[] = [];
  return w;
}
