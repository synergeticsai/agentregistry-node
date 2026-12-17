import { test } from "node:test";
import assert from "node:assert/strict";
import { ApiError } from "../src/api-client.js";
import { createHeartbeatBackoff } from "../src/heartbeat-pause.js";
import { OPERATOR_ACTION_PAUSE_MS, operatorActionRefusal } from "../src/sync/sync.js";

/**
 * Owner decision 2026-12-16 (node operator approval): a hub that answers a heartbeat 403 suspended (the node, or its
 * operator's account: a rejected or revoked operator's nodes are suspended) is not asked again every minute. The heartbeat
 * pauses 15 minutes, as sync does, with ONE warning when the pause begins; any answer ends it. main.ts sends nothing and
 * logs at debug level while it is on (upgrade.test.ts runs a real node against it).
 */

const MIN = 60_000;

function fixture() {
  let clock = Date.parse("2026-12-16T12:00:00.000Z");
  const lines: { level: string; msg: string; obj: Record<string, unknown> }[] = [];
  const at = (level: string) => (obj: Record<string, unknown>, msg: string) => { lines.push({ level, msg, obj }); };
  const log = { debug: at("debug"), info: at("info"), warn: at("warn"), error: at("error") };
  const backoff = createHeartbeatBackoff({ log, now: () => clock });
  return { backoff, lines, now: () => clock, advance: (ms: number) => { clock += ms; } };
}
const suspended = () => new ApiError(403, "suspended", "This account or node is suspended. Contact support.", { error: "suspended" });

test("403 suspended: the heartbeat pauses 15 minutes with one clear warning; the next refusal after it, one more (one per 15 minutes, never one a minute)", () => {
  const f = fixture();
  assert.equal(f.backoff.current(), null, "no pause before any refusal");
  const t0 = f.now();
  assert.equal(f.backoff.refused(suspended()), true);
  assert.deepEqual(f.backoff.current(), { code: "suspended", until: t0 + OPERATOR_ACTION_PAUSE_MS });
  assert.equal(f.lines.length, 1);
  const [line] = f.lines;
  assert.equal(line!.level, "warn");
  assert.match(line!.msg, /^heartbeat paused: the hub reports this node or its operator's account as suspended/);
  assert.match(line!.msg, /Contact support/);
  assert.equal(line!.obj.code, "suspended");
  assert.equal(line!.obj.retryAt, new Date(t0 + OPERATOR_ACTION_PAUSE_MS).toISOString());
  assert.equal(line!.obj.hubMessage, "This account or node is suspended. Contact support.");

  // the main loop beats every minute: the pause holds for 15 minutes and logs nothing more here
  for (let m = 1; m < 15; m++) {
    f.advance(MIN);
    assert.ok(f.backoff.current(), `minute ${m}: still paused`);
  }
  assert.equal(f.lines.length, 1);
  f.advance(MIN);
  assert.equal(f.backoff.current(), null, "15 minutes later the heartbeat tries again");
  assert.equal(f.backoff.refused(suspended()), true, "refused again: a new pause");
  assert.equal(f.lines.length, 2);
  assert.equal(f.backoff.current()!.until, f.now() + OPERATOR_ACTION_PAUSE_MS);

  // an answer from the hub (an admin enabled the node again) ends any pause
  f.backoff.answered();
  assert.equal(f.backoff.current(), null);
});

test("only a refusal the operator or support must lift pauses the heartbeat; other failures are left to the caller (logged as before)", () => {
  const f = fixture();
  for (const e of [
    new ApiError(403, "node_not_allowed", "This node cannot use this endpoint."),
    new ApiError(401, "unauthorized", "Not signed."),
    new ApiError(426, "NODE_UPGRADE_REQUIRED", "Upgrade."),
    new ApiError(409, "recertification_required", "Keep the certified URL."),
    new ApiError(429, "rate_limited", "Slow down.", {}, 30_000),
    new ApiError(503, "unavailable", "Down."),
    new Error("socket hang up"),
  ]) {
    assert.equal(f.backoff.refused(e), false, String(e));
    assert.equal(f.backoff.current(), null);
  }
  assert.equal(f.lines.length, 0);
  // the codes sync pauses on pause the heartbeat too, each with its own line
  const approval = fixture();
  assert.equal(approval.backoff.refused(new ApiError(403, "operator_not_approved", "Apply first.", { operatorStatus: "pending", applied: true })), true);
  assert.match(approval.lines[0]!.msg, /not approved \(status: pending\)\. The operator must apply to run a node in the console/);
  const agreement = fixture();
  assert.equal(agreement.backoff.refused(new ApiError(403, "agreement_required", "Accept.", { agreementVersion: "2026-12-16" })), true);
  assert.match(agreement.lines[0]!.msg, /must accept the current Node Operator Agreement \(version 2026-12-16\) in the console/);
  assert.equal(operatorActionRefusal(new ApiError(403, "suspended", "x")), true);
  assert.equal(operatorActionRefusal(new ApiError(404, "suspended", "x")), false);
});
