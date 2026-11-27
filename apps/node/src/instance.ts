import { randomBytes } from "node:crypto";
import type { Logger } from "./log.js";

/**
 * Duplicate-instance protection, the node's side (P4 Task 15B, SECURITY-CRITICAL, ruling P4-R-DS). A failover that starts a
 * second copy of a node (same keys) is the classic way operators get slashed for double signing, so:
 *
 * Instance id. Every node process draws a random 128-bit id at start (32 lowercase hex digits) and sends it with every
 * heartbeat (`instanceId`). The API answers `duplicateInstance: true` and the other instance's short id (its first 8 hex
 * digits; `otherInstance`) when another instance id of the same node was seen within its window (NODE_INSTANCE_WINDOW_SEC,
 * default 240 s), else `duplicateInstance: false`. On a graceful stop the node sends one last heartbeat with
 * `stopping: true` and the API forgets its instance at once (a restart then only waits the doppelganger wait).
 *
 * The signing gate (states):
 *   holding    the start, and whenever the node cannot confirm it is alone. The node signs nothing. It leaves for
 *              `signing` once the API has answered duplicateInstance: false on every heartbeat for the whole doppelganger
 *              wait: DOPPELGANGER_WAIT_INTERVALS (default 2) heartbeat intervals measured from the first such answer
 *              (0 = the first confirmed heartbeat is enough; config.ts allows it on the local chain only). A failed
 *              heartbeat, or an answer without a duplicateInstance boolean (an older API, a malformed body), restarts the
 *              wait. If the API is unreachable at start the node therefore never signs (FAIL CLOSED; no override).
 *   signing    signFor may sign (resolver/answer.ts asks allowed() before the chain reads and again right before the journal
 *              write and the signature). It goes back to `holding` when the node has had no confirmed heartbeat for 2.5
 *              intervals (a copy started where the API sees this one dead must never sign at the same time as this one:
 *              the copy's own first clear answer needs this one silent for the API's window, plus its wait).
 *              The invariant: 2.5 intervals (150 s) < the window − one interval; the API refuses a window that breaks it
 *              at start (apps/api network/config.ts NODE_SILENCE_LIMIT_SEC; fix r1 M1), so a copy can sign at the
 *              earliest more than one interval after this node has stopped.
 *              One failed heartbeat in between is tolerated.
 *   duplicate  the API reported another live instance (or the data-dir lock was taken by another process: lockLost()).
 *              Signing stops at once and is logged as an error (DUPLICATE INSTANCE). It ends only when the API stops
 *              reporting the other instance (it stopped, or was not seen for the API's window): the node is then
 *              `holding` and runs the whole wait again. A lost lock ends only with a restart.
 */

export const INSTANCE_ID = /^[0-9a-f]{32}$/;
const SHORT_ID = /^[0-9a-f]{8}$/;
/** a signing node without a confirmed heartbeat for this many intervals holds again */
export const MAX_SILENCE_INTERVALS = 2.5;

export const newInstanceId = (): string => randomBytes(16).toString("hex");
export const shortId = (id: string): string => id.slice(0, 8);

export type SigningState = "holding" | "signing" | "duplicate";
export interface GateSnapshot {
  state: SigningState;
  /** signing is held (state is not signing) */
  held: boolean;
  /** the API (or the lock) reports another live instance of this node */
  duplicateInstance: boolean;
  /** the other instance's short id, as the API reported it (null when none, or not well formed) */
  otherInstance: string | null;
  /** this process's short id */
  instance: string;
}

export interface SigningGate {
  readonly instanceId: string;
  /** may the node sign right now */
  allowed(): boolean;
  /** a heartbeat answered (2xx): its JSON body */
  observe(body: unknown): void;
  /** a heartbeat got no usable answer (unreachable, timeout, refused) */
  failed(): void;
  /** the data-dir lock was taken over by another process */
  lockLost(): void;
  snapshot(): GateSnapshot;
}

export function createSigningGate(o: { instanceId?: string; heartbeatMs: number; waitIntervals: number; now?: () => number; log?: Logger }): SigningGate {
  const instanceId = o.instanceId ?? newInstanceId();
  if (!INSTANCE_ID.test(instanceId)) throw new Error("createSigningGate: instanceId must be 32 lowercase hex digits");
  if (!Number.isInteger(o.waitIntervals) || o.waitIntervals < 0) throw new Error("createSigningGate: waitIntervals must be a non-negative integer");
  const now = o.now ?? Date.now;
  const waitMs = o.waitIntervals * o.heartbeatMs;
  const maxSilenceMs = MAX_SILENCE_INTERVALS * o.heartbeatMs;
  let state: SigningState = "holding";
  let other: string | null = null;
  let lockLost = false;
  /** start of the current run of confirmed heartbeats while holding */
  let clearSince: number | null = null;
  /** the last confirmed (duplicateInstance: false) heartbeat */
  let confirmedAt: number | null = null;

  const toHolding = (why: string) => {
    if (state === "signing") o.log?.warn({ instance: shortId(instanceId) }, `signing held: ${why}`);
    state = "holding";
    clearSince = null;
  };
  /** a signing node that has not confirmed for too long holds (checked lazily) */
  const expire = () => {
    if (state === "signing" && (confirmedAt === null || now() - confirmedAt > maxSilenceMs)) toHolding(`no confirmed heartbeat for ${Math.round(maxSilenceMs / 1000)} s: this node cannot rule out another running copy`);
  };

  return {
    instanceId,
    allowed() {
      expire();
      return state === "signing";
    },
    observe(body) {
      expire();
      const b = body && typeof body === "object" ? (body as Record<string, unknown>) : {};
      if (lockLost) return;
      if (b.duplicateInstance === true) {
        const o2 = typeof b.otherInstance === "string" && SHORT_ID.test(b.otherInstance) ? b.otherInstance : null;
        if (state !== "duplicate" || o2 !== other) {
          o.log?.error({ instance: shortId(instanceId), otherInstance: o2 }, "DUPLICATE INSTANCE: the API sees another live instance of this node (same keys); signing stopped. Stop the other copy: two copies signing is a double sign, slashed in full");
        }
        state = "duplicate";
        other = o2;
        clearSince = null;
        return;
      }
      if (b.duplicateInstance !== false) {
        // no verdict: nothing is confirmed (a signing node keeps signing until the silence limit)
        if (state !== "signing") clearSince = null;
        return;
      }
      const t = now();
      confirmedAt = t;
      if (state === "duplicate") {
        o.log?.warn({ instance: shortId(instanceId), otherInstance: other }, "the other instance is gone: holding signing for the doppelganger wait");
        state = "holding";
        other = null;
        clearSince = null;
      }
      if (state === "signing") return;
      clearSince ??= t;
      if (t - clearSince >= waitMs) {
        state = "signing";
        o.log?.info({ instance: shortId(instanceId) }, "the API confirmed this is the only live instance of this node: signing");
      }
    },
    failed() {
      expire();
      if (state === "holding") clearSince = null;
    },
    lockLost() {
      if (!lockLost) o.log?.error({ instance: shortId(instanceId) }, "DUPLICATE INSTANCE: another process took this node's data-dir lock; signing stopped until this node is restarted");
      lockLost = true;
      state = "duplicate";
      other = null;
      clearSince = null;
    },
    snapshot() {
      expire();
      return { state, held: state !== "signing", duplicateInstance: state === "duplicate", otherInstance: other, instance: shortId(instanceId) };
    },
  };
}
