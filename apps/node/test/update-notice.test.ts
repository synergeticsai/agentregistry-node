import { test } from "node:test";
import assert from "node:assert/strict";
import { createLogger } from "../src/log.js";
import { UPGRADE_COMMAND, createUpdateWatch, isNewer, readUpdate } from "../src/update-notice.js";

/** The hub's update notice: checked before it reaches a log, /health or update.sh; logged when it is news and then once a day. */

const hub = (over: Record<string, unknown> = {}) => ({ current: "0.3.0", latest: "0.4.0", required: false, by: null, command: "./do-it.sh", notesUrl: "https://example.org/notes", ...over });

test("isNewer compares numbers, not text; a prerelease is below its release; anything else is not a version", () => {
  assert.ok(isNewer("0.10.0", "0.9.9"));
  assert.ok(isNewer("1.0.0", "0.99.99"));
  assert.ok(isNewer("0.3.1", "0.3.0"));
  assert.ok(isNewer("0.4.0", "0.4.0-rc.1"));
  for (const [a, b] of [["0.3.0", "0.3.0"], ["0.2.9", "0.3.0"], ["0.4.0-rc.1", "0.4.0"], ["latest", "0.3.0"], ["0.4", "0.3.0"], ["v0.4.0", "0.3.0"], ["00.4.0", "0.3.0"], ["0.4.0\n", "0.3.0"], ["9999999.0.0", "0.3.0"]] as const) {
    assert.equal(isNewer(a, b), false, `${JSON.stringify(a)} over ${b}`);
  }
});

test("readUpdate: a good notice as it is; none, not newer or malformed is null", () => {
  assert.deepEqual(readUpdate(hub(), "0.3.0"), { current: "0.3.0", latest: "0.4.0", required: false, by: null, command: "./do-it.sh", notesUrl: "https://example.org/notes" });
  assert.deepEqual(readUpdate(hub({ required: true, by: "2027-01-15T09:00:00.000Z" }), "0.3.0")?.by, "2027-01-15T09:00:00.000Z");
  for (const bad of [undefined, null, "x", 7, [], {}, hub({ latest: "0.3.0" }), hub({ latest: "0.1.0" }), hub({ latest: "$(reboot)" }), hub({ latest: 4 }), hub({ latest: "0.4.0; rm -rf /" })]) {
    assert.equal(readUpdate(bad, "0.3.0"), null, JSON.stringify(bad));
  }
});

test("readUpdate: the version is this node's own, and unusable members fall back", () => {
  const u = readUpdate(hub({ current: "9.9.9", command: "a\nb", notesUrl: "javascript:alert(1)", required: "yes", by: "soon", extra: "x" }), "0.3.0");
  assert.deepEqual(u, { current: "0.3.0", latest: "0.4.0", required: false, by: null, command: UPGRADE_COMMAND, notesUrl: "https://github.com/synergeticsai/agentregistry-node/releases" });
  assert.equal(readUpdate(hub({ command: "x".repeat(201) }), "0.3.0")?.command, UPGRADE_COMMAND);
  assert.equal(readUpdate(hub({ required: true, by: "not a time" }), "0.3.0")?.by, null);
});

test("the fallback command stays whole in a log line (log.ts shortens https addresses)", () => {
  const lines: string[] = [];
  createUpdateWatch({ log: createLogger("info", (l) => lines.push(l)), current: "0.3.0" }).observe(hub({ command: null }));
  assert.ok((JSON.parse(lines[0]!) as { msg: string }).msg.endsWith(`or: ${UPGRADE_COMMAND}`), lines[0]);
});

test("the watch warns when the notice appears or changes, then once a day; an answer without one in between is not news", () => {
  let t = 1_000_000;
  const lines: { level: string; msg: string; latest: string }[] = [];
  const w = createUpdateWatch({ log: createLogger("info", (l) => lines.push(JSON.parse(l))), now: () => t, current: "0.3.0" });
  assert.equal(w.observe(undefined), null);
  assert.equal(lines.length, 0);
  assert.equal(w.observe(hub())?.latest, "0.4.0");
  for (let i = 0; i < 60; i++) { t += 60_000; w.observe(hub()); }
  assert.equal(lines.length, 1, "an hour of heartbeats: one line");
  assert.equal(lines[0]!.level, "warn");
  w.observe(hub());
  assert.match(lines[0]!.msg, /version 0\.4\.0 is out, this node runs 0\.3\.0\. Update: \.\/update\.sh/);
  w.observe(undefined); // a hub server of the older release answered
  w.observe(hub());
  assert.equal(lines.length, 1);
  w.observe(hub({ required: true, by: "2027-01-15T09:00:00.000Z" }));
  assert.equal(lines.length, 2, "a deadline is news");
  assert.match(lines[1]!.msg, /stops accepting 0\.3\.0 on 2027-01-15T09:00:00\.000Z/);
  w.observe(hub({ latest: "0.5.0" }));
  assert.equal(lines.length, 3, "and so is another version");
  t += 24 * 3_600_000;
  w.observe(hub({ latest: "0.5.0" }));
  assert.equal(lines.length, 4, "and again a day later");
});
