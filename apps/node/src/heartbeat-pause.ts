import type { ApiError } from "./api-client.js";
import type { Logger } from "./log.js";
import { OPERATOR_ACTION_PAUSE_MS, operatorActionRefusal } from "./sync/sync.js";

/**
 * The heartbeat's back-off (owner decision 2026-12-16, node operator approval). The hub refuses the heartbeat of a node it
 * suspended, or whose owner's account is suspended (403 suspended; the nodes of an operator an admin rejects or revokes
 * are suspended). Asking again every minute cannot lift that, so the heartbeat pauses the way sync does (sync/sync.ts): for
 * pauseMs (OPERATOR_ACTION_PAUSE_MS, 15 min) after a 403 sync pauses on (suspended; operator_not_approved and
 * agreement_required too, should the hub ever answer them here). The pause is logged ONCE, as a warning, when it begins:
 * what to do and when the heartbeat tries again. While it is on, a beat asks the hub nothing (main.ts logs it at debug
 * level); the first beat after it tries again (one new line if it is still refused: one per 15 minutes, never one a
 * minute). An answer from the hub ends it.
 */
export interface HeartbeatPause {
  readonly code: string;
  /** when the heartbeat tries again, ms since the epoch */
  readonly until: number;
}

export interface HeartbeatBackoff {
  /** the pause on now, or null: beat */
  current(): HeartbeatPause | null;
  /** a heartbeat failed with `e`: true when that began a pause (logged here), false for an error the caller logs as before */
  refused(e: unknown): boolean;
  /** the hub answered a heartbeat: no pause */
  answered(): void;
}

export function createHeartbeatBackoff(o: { log: Logger; pauseMs?: number; now?: () => number }): HeartbeatBackoff {
  const pauseMs = o.pauseMs ?? OPERATOR_ACTION_PAUSE_MS;
  const now = o.now ?? Date.now;
  let pause: HeartbeatPause | null = null;
  return {
    current() {
      if (pause && now() >= pause.until) pause = null;
      return pause;
    },
    refused(e) {
      if (!operatorActionRefusal(e)) return false;
      pause = { code: e.code, until: now() + pauseMs };
      const retryAt = new Date(pause.until).toISOString();
      o.log.warn({ status: e.status, code: e.code, retryAt, hubMessage: e.message }, pauseLine(e, retryAt));
      return true;
    },
    answered() {
      pause = null;
    },
  };
}

/** The one line a heartbeat pause is logged with. */
function pauseLine(e: ApiError, retryAt: string): string {
  switch (e.code) {
    case "suspended":
      return `heartbeat paused: the hub reports this node or its operator's account as suspended (an operator whose application is rejected or whose approval is revoked has its nodes suspended). Contact support; the heartbeat tries again at ${retryAt}`;
    case "operator_not_approved": {
      const status = typeof e.details.operatorStatus === "string" ? e.details.operatorStatus : "unknown";
      return `heartbeat paused: the hub accepts only nodes of an approved node operator, and this node's operator is not approved (status: ${status}). The operator must apply to run a node in the console; the heartbeat tries again at ${retryAt}`;
    }
    default: {
      const version = typeof e.details.agreementVersion === "string" ? ` (version ${e.details.agreementVersion})` : "";
      return `heartbeat paused: the node's operator must accept the current Node Operator Agreement${version} in the console; the heartbeat tries again at ${retryAt}`;
    }
  }
}
