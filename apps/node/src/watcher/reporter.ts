import type { TxStore } from "@ar/chain";
import type { Address, Hex } from "viem";
import { ApiError } from "../api-client.js";
import type { Logger } from "../log.js";
import type { NodeStore } from "../store.js";
import { challengeTxOf } from "./challenge.js";
import { MEASUREMENT_KIND, type StoredMeasurement } from "./probes.js";
import { HELD_KIND, SAMPLE_KIND, type StoredSample } from "./sampler.js";

/**
 * The watch reporter (P4 Task 15): every REPORT_MS (60 s) the stored samples not reported yet go to
 * POST /api/v1/watch/reports (signed node request), in id order, at most WATCH_REPORT_MAX_ITEMS (200) per report, one
 * report per run of samples taken under the same resolver-set epoch (the report's epoch). An invalid sample carries
 * `challengeTx`: the FaultVerifier.challenge transaction as far as the watcher knows it when the report is built (none
 * when the watcher was unfunded: evidence only). The API stores a sample once (per watcher and requestId), so an invalid
 * sample whose challenge is still pending (kind "sample_held") is held back until its challenge row is final (mined:
 * the mined hash, also after a fee-bump replacement; refused: reported as error "unconfirmed_<reason>") or evidence only,
 * at most HOLD_MS (the report's epoch must stay the head posted epoch or the one before, P4-R31): then it goes with what
 * the tx store knows (M4). The signed endpoint measurements (probes.ts, store kind "measurement", Task 16) go the same way
 * in reports of their own (`measurements`, no samples; same epoch rule, cursor meta "watch_report_cursor_m").
 *
 * The cursor (meta "watch_report_cursor", the last reported sample id) moves past a report the API accepted, and past one it
 * refused as a whole with 400 (epoch_stale, epoch_not_posted, a validation error: re-sending cannot fix it; logged). Any other
 * failure (unreachable, 5xx, 429, 401/403) stops the run: the same samples go next time. Reported samples older than a day
 * are pruned.
 */

export const REPORT_MS = 60_000;
export const REPORT_MAX_ITEMS = 200;
/** the longest an invalid sample waits for its challenge to be final before it is reported anyway */
export const HOLD_MS = 10 * 60_000;
const HELD_PER_RUN = 1_000;
const CURSOR_META = "watch_report_cursor";
const M_CURSOR_META = "watch_report_cursor_m";
const KEEP_MS = 24 * 3_600_000;
const REPORTS_PER_RUN = 10;

export interface ReporterContext {
  api: { post<T = unknown>(path: string, body: unknown): Promise<T> };
  store: NodeStore;
  txStore: TxStore;
  log: Logger;
  now?: () => number;
}

export interface ReportRun { reports: number; samples: number; measurements: number; dropped: number; failed: boolean }

const isSample = (v: unknown): v is StoredSample => {
  const s = v as StoredSample;
  return typeof s === "object" && s !== null && typeof s.operator === "string" && typeof s.requestId === "string" && typeof s.round === "string"
    && typeof s.epoch === "string" && ["valid", "invalid", "timeout", "error"].includes(s.verdict) && Number.isInteger(s.latencyMs);
};

/** Moves held samples whose challenge is final (or whose hold is over) to the report queue (see the module comment). */
function releaseHeld(ctx: ReporterContext, now: number): void {
  for (const h of ctx.store.samples(HELD_KIND, { limit: HELD_PER_RUN })) {
    const s = h.data;
    if (!isSample(s)) {
      ctx.store.deleteSample(h.id);
      continue;
    }
    const row = s.digest && s.signer ? ctx.store.getChallenge(s.signer as Address, s.digest) : null;
    const settled = !row || row.status === "mined" || row.status === "reverted" || row.status === "refused" || (row.status === "queued" && row.reason === "unfunded");
    if (!settled && now - h.at.getTime() < HOLD_MS) continue;
    const out: StoredSample = row?.status === "refused"
      ? { ...s, verdict: "error", reason: `unconfirmed_${s.reason ?? "fault"}`, challenge: "refused" }
      : { ...s, ...(row ? { challenge: row.status === "queued" && row.reason === "unfunded" ? "unfunded" : row.status === "sent" || row.status === "queued" ? "pending" : row.status } : {}) };
    ctx.store.transaction(() => {
      ctx.store.addSample(SAMPLE_KIND, out, h.at);
      ctx.store.deleteSample(h.id);
    });
  }
}

/** Sends the unreported samples (see the module comment). Never throws. */
export async function reportOnce(ctx: ReporterContext): Promise<ReportRun> {
  const run: ReportRun = { reports: 0, samples: 0, measurements: 0, dropped: 0, failed: false };
  releaseHeld(ctx, ctx.now?.() ?? Date.now());
  let cursor = Number(ctx.store.getMeta(CURSOR_META) ?? "0");
  if (!Number.isSafeInteger(cursor) || cursor < 0) cursor = 0;
  for (let n = 0; n < REPORTS_PER_RUN; n++) {
    const rows = ctx.store.samplesAfter(SAMPLE_KIND, cursor, REPORT_MAX_ITEMS);
    if (!rows.length) break;
    // one report per run of rows with the same epoch (malformed rows are skipped)
    const batch: { id: number; s: StoredSample }[] = [];
    for (const r of rows) {
      if (!isSample(r.data)) {
        if (!batch.length) cursor = r.id;
        continue;
      }
      if (batch.length && batch[0]!.s.epoch !== r.data.epoch) break;
      batch.push({ id: r.id, s: r.data });
    }
    if (!batch.length) {
      ctx.store.setMeta(CURSOR_META, String(cursor));
      continue;
    }
    const samples = [];
    for (const { s } of batch) {
      const challengeTx = s.verdict === "invalid" && s.digest && s.signer ? await challengeTxOf(ctx, s.signer as Address, s.digest, s.requestId) : null;
      samples.push({ operator: s.operator, requestId: s.requestId, round: s.round, verdict: s.verdict, latencyMs: Math.min(0xffff_ffff, Math.max(0, s.latencyMs)), ...(challengeTx ? { challengeTx } : {}) });
    }
    const last = batch.at(-1)!.id;
    try {
      const res = await ctx.api.post<{ rejected?: unknown[] }>("/api/v1/watch/reports", { epoch: batch[0]!.s.epoch, measurements: [], samples });
      run.reports++;
      run.samples += samples.length;
      const rejected = Array.isArray(res?.rejected) ? res.rejected.length : 0;
      if (rejected) ctx.log.info({ epoch: batch[0]!.s.epoch, rejected }, "watch report: some samples were not stored");
    } catch (e) {
      if (e instanceof ApiError && e.status === 400) {
        ctx.log.warn({ status: e.status, code: e.code, epoch: batch[0]!.s.epoch, samples: samples.length }, "watch report refused; its samples are dropped");
        run.dropped += samples.length;
      } else {
        ctx.log.warn({ err: e as Error }, "watch report failed; it is sent again next time");
        run.failed = true;
        break;
      }
    }
    cursor = last;
    ctx.store.setMeta(CURSOR_META, String(cursor));
  }
  if (!run.failed) await reportMeasurements(ctx, run);
  ctx.store.pruneSamples(new Date((ctx.now?.() ?? Date.now()) - KEEP_MS));
  return run;
}

const isMeasurement = (v: unknown): v is StoredMeasurement => {
  const m = v as StoredMeasurement;
  return typeof m === "object" && m !== null && typeof m.agentKey === "string" && typeof m.epoch === "string" && typeof m.observedAt === "string"
    && typeof m.up === "boolean" && Number.isInteger(m.httpStatus) && Number.isInteger(m.latencyMs) && typeof m.probeId === "string" && typeof m.sig === "string";
};

/** The stored measurements not reported yet, one report per run of the same epoch, the cursor kept as for samples. */
async function reportMeasurements(ctx: ReporterContext, run: ReportRun): Promise<void> {
  let cursor = Number(ctx.store.getMeta(M_CURSOR_META) ?? "0");
  if (!Number.isSafeInteger(cursor) || cursor < 0) cursor = 0;
  for (let n = 0; n < REPORTS_PER_RUN; n++) {
    const rows = ctx.store.samplesAfter(MEASUREMENT_KIND, cursor, REPORT_MAX_ITEMS);
    if (!rows.length) break;
    const batch: { id: number; m: StoredMeasurement }[] = [];
    for (const r of rows) {
      if (!isMeasurement(r.data)) {
        if (!batch.length) cursor = r.id;
        continue;
      }
      if (batch.length && batch[0]!.m.epoch !== r.data.epoch) break;
      batch.push({ id: r.id, m: r.data });
    }
    if (!batch.length) {
      ctx.store.setMeta(M_CURSOR_META, String(cursor));
      continue;
    }
    const epoch = batch[0]!.m.epoch;
    const measurements = batch.map(({ m }) => ({ agentKey: m.agentKey, epoch: m.epoch, observedAt: m.observedAt, up: m.up, httpStatus: m.httpStatus, latencyMs: m.latencyMs, probeId: m.probeId, sig: m.sig }));
    try {
      const res = await ctx.api.post<{ rejected?: unknown[] }>("/api/v1/watch/reports", { epoch, measurements, samples: [] });
      run.reports++;
      run.measurements += measurements.length;
      const rejected = Array.isArray(res?.rejected) ? res.rejected.length : 0;
      if (rejected) ctx.log.info({ epoch, rejected }, "watch report: some measurements were not stored");
    } catch (e) {
      if (e instanceof ApiError && e.status === 400) {
        ctx.log.warn({ status: e.status, code: e.code, epoch, measurements: measurements.length }, "watch report refused; its measurements are dropped");
        run.dropped += measurements.length;
      } else {
        ctx.log.warn({ err: e as Error }, "watch report failed; it is sent again next time");
        run.failed = true;
        return;
      }
    }
    cursor = batch.at(-1)!.id;
    ctx.store.setMeta(M_CURSOR_META, String(cursor));
  }
}
