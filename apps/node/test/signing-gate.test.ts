import { after, test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, utimesSync, writeFileSync } from "node:fs";
import { hostname, tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { createLogger } from "../src/log.js";
import { createSigningGate, newInstanceId, shortId } from "../src/instance.js";
import { DataDirLockedError, LOCK_FILE, LOCK_REFRESH_MS, acquireDataDirLock } from "../src/lock.js";

/**
 * P4 Task 15B (SECURITY-CRITICAL, ruling P4-R-DS): a node never signs while another copy of it may be running.
 *  - the signing gate (instance.ts): a starting node holds signing until the API has confirmed, over the doppelganger wait
 *    (DOPPELGANGER_WAIT_INTERVALS heartbeat intervals), that it is the only live instance of its key; it stops at once when
 *    the API reports another instance, and holds again when it can no longer confirm (no answer for 2.5 intervals);
 *  - the data-dir lock (lock.ts): two processes can never share DATA_DIR.
 */

const dirs: string[] = [];
const tmp = () => { const d = mkdtempSync(join(tmpdir(), "ar-node-gate-")); dirs.push(d); return d; };
after(() => { for (const d of dirs) rmSync(d, { recursive: true, force: true }); });

const MIN = 60_000;
function gateAt(o: { waitIntervals?: number } = {}) {
  const clock = { now: 1_000_000 };
  const lines: string[] = [];
  const gate = createSigningGate({ instanceId: newInstanceId(), heartbeatMs: MIN, waitIntervals: o.waitIntervals ?? 2, now: () => clock.now, log: createLogger("debug", (l) => lines.push(l)) });
  return { gate, clock, lines };
}
const clear = { ok: true, duplicateInstance: false };
const dup = (other: string) => ({ ok: true, duplicateInstance: true, otherInstance: other });

test("instance ids are 128-bit random hex; the short id is the first 8 hex digits", () => {
  const a = newInstanceId();
  assert.match(a, /^[0-9a-f]{32}$/);
  assert.notEqual(a, newInstanceId());
  assert.equal(shortId(a), a.slice(0, 8));
});

test("a starting node holds until the API confirmed it alone for the whole doppelganger wait", () => {
  const { gate, clock } = gateAt();
  assert.equal(gate.allowed(), false);
  assert.equal(gate.snapshot().state, "holding");
  gate.observe(clear); // t0
  assert.equal(gate.allowed(), false);
  clock.now += MIN;
  gate.observe(clear);
  assert.equal(gate.allowed(), false, "one interval is not the wait");
  clock.now += MIN;
  gate.observe(clear);
  assert.equal(gate.allowed(), true, "two intervals of confirmed heartbeats");
  assert.deepEqual({ ...gate.snapshot(), instance: undefined }, { state: "signing", held: false, duplicateInstance: false, otherInstance: null, instance: undefined });
});

test("the API unreachable at start: the node never signs (fail closed); a failure restarts the wait", () => {
  const { gate, clock } = gateAt();
  for (let i = 0; i < 10; i++) {
    gate.failed();
    clock.now += MIN;
  }
  assert.equal(gate.allowed(), false);
  gate.observe(clear);
  clock.now += MIN;
  gate.failed();
  clock.now += MIN;
  gate.observe(clear);
  assert.equal(gate.allowed(), false, "the wait starts again after a failed heartbeat");
  clock.now += 2 * MIN;
  gate.observe(clear);
  assert.equal(gate.allowed(), true);
});

test("an answer without the duplicate verdict (an older API, a malformed body) confirms nothing", () => {
  const { gate, clock } = gateAt();
  for (const r of [{ ok: true }, null, "x", { ok: true, duplicateInstance: "false" }]) {
    gate.observe(r);
    clock.now += MIN;
  }
  assert.equal(gate.allowed(), false);
});

test("two instances: the newcomer is told about the other and never signs; the running one stops at its next heartbeat", () => {
  const a = gateAt();
  a.gate.observe(clear);
  a.clock.now += 2 * MIN;
  a.gate.observe(clear);
  assert.equal(a.gate.allowed(), true);
  const b = gateAt();
  b.gate.observe(dup("abcdef01"));
  assert.equal(b.gate.allowed(), false);
  assert.deepEqual({ ...b.gate.snapshot(), instance: undefined }, { state: "duplicate", held: true, duplicateInstance: true, otherInstance: "abcdef01", instance: undefined });
  for (let i = 0; i < 5; i++) {
    b.clock.now += MIN;
    b.gate.observe(dup("abcdef01"));
  }
  assert.equal(b.gate.allowed(), false, "never, while the other is live");
  // the running instance hears about the newcomer: it stops at once
  a.clock.now += MIN;
  a.gate.observe(dup("12345678"));
  assert.equal(a.gate.allowed(), false);
  assert.equal(a.gate.snapshot().state, "duplicate");
  assert.ok(a.lines.some((l) => /DUPLICATE INSTANCE/.test(l) && JSON.parse(l).level === "error"));
  // the other goes away: the duplicate state ends, the full wait runs again before signing
  a.clock.now += MIN;
  a.gate.observe(clear);
  assert.equal(a.gate.snapshot().state, "holding");
  a.clock.now += MIN;
  a.gate.observe(clear);
  assert.equal(a.gate.allowed(), false);
  a.clock.now += MIN;
  a.gate.observe(clear);
  assert.equal(a.gate.allowed(), true);
  // a malformed other id is never echoed
  b.gate.observe(dup("<script>"));
  assert.equal(b.gate.snapshot().otherInstance, null);
});

test("a signing node that can no longer confirm (no answer for 2.5 intervals) holds; one missed heartbeat is tolerated", () => {
  const { gate, clock } = gateAt();
  gate.observe(clear);
  clock.now += 2 * MIN;
  gate.observe(clear);
  assert.equal(gate.allowed(), true);
  clock.now += MIN;
  gate.failed();
  assert.equal(gate.allowed(), true, "one failed heartbeat");
  clock.now += MIN;
  gate.observe(clear);
  assert.equal(gate.allowed(), true);
  clock.now += 2.5 * MIN + 1;
  assert.equal(gate.allowed(), false, "silent too long: another copy may have started where the API saw this one dead");
  assert.equal(gate.snapshot().state, "holding");
  gate.observe(clear);
  assert.equal(gate.allowed(), false, "the whole wait again");
});

test("DOPPELGANGER_WAIT_INTERVALS=0 still needs one confirmed heartbeat; a lost lock is a duplicate for good", () => {
  const { gate } = gateAt({ waitIntervals: 0 });
  assert.equal(gate.allowed(), false);
  gate.observe(clear);
  assert.equal(gate.allowed(), true);
  gate.lockLost();
  assert.equal(gate.allowed(), false);
  gate.observe(clear);
  assert.equal(gate.snapshot().state, "duplicate", "only a restart clears a lost lock");
});

// ------------------------------------------------------------------------------------------------ data-dir lock

test("the data-dir lock: one holder per directory, released on release(), stale locks detected by pid and age", () => {
  const dir = tmp();
  const a = acquireDataDirLock(dir, { instanceId: newInstanceId() });
  const content = JSON.parse(readFileSync(join(dir, LOCK_FILE), "utf8"));
  assert.equal(content.pid, process.pid);
  assert.equal(content.instanceId, a.instanceId);
  assert.equal(content.hostname, hostname());
  assert.throws(() => acquireDataDirLock(dir, { instanceId: newInstanceId() }), DataDirLockedError, "a second holder in this process");
  a.release();
  assert.equal(existsSync(join(dir, LOCK_FILE)), false);
  const b = acquireDataDirLock(dir, { instanceId: newInstanceId() });
  b.release();

  // a lock left by a dead process on this host is stale once it is no longer refreshed (3 refresh intervals), not before
  writeFileSync(join(dir, LOCK_FILE), JSON.stringify({ pid: 2 ** 30, instanceId: newInstanceId(), hostname: hostname(), startedAt: new Date().toISOString() }));
  assert.throws(() => acquireDataDirLock(dir, { instanceId: newInstanceId() }), DataDirLockedError, "a dead pid alone never grants a fresh lock");
  const untouched = new Date(Date.now() - 3 * LOCK_REFRESH_MS - 5_000);
  utimesSync(join(dir, LOCK_FILE), untouched, untouched);
  acquireDataDirLock(dir, { instanceId: newInstanceId() }).release();
  // a fresh lock from another host is live: refused, with no secret and a clear reason
  const other = newInstanceId();
  writeFileSync(join(dir, LOCK_FILE), JSON.stringify({ pid: 1234, instanceId: other, hostname: "another-host", startedAt: new Date().toISOString() }));
  assert.throws(() => acquireDataDirLock(dir, { instanceId: newInstanceId() }), (e: unknown) => e instanceof DataDirLockedError && e.message.includes(shortId(other)) && /another-host/.test(e.message));
  // ... until it is older than staleMs (its holder stopped refreshing it)
  const old = new Date(Date.now() - 120_000);
  utimesSync(join(dir, LOCK_FILE), old, old);
  acquireDataDirLock(dir, { instanceId: newInstanceId(), staleMs: 90_000 }).release();
});

test("two holders with the same pid on the same host (containers sharing a hostname, both pid 1): a fresh lock is never taken over", () => {
  // fix r1 I2: the pid of another pid namespace says nothing; only a lock that stopped being refreshed may be taken
  const dir = tmp();
  const holder = newInstanceId();
  const live = JSON.stringify({ pid: process.pid, instanceId: holder, hostname: hostname(), startedAt: new Date().toISOString() });
  writeFileSync(join(dir, LOCK_FILE), live);
  assert.throws(() => acquireDataDirLock(dir, { instanceId: newInstanceId() }), (e: unknown) => e instanceof DataDirLockedError && e.message.includes(shortId(holder)));
  assert.equal(JSON.parse(readFileSync(join(dir, LOCK_FILE), "utf8")).instanceId, holder, "the live holder's lock is untouched");
  // still refreshed within 3 intervals: still live
  const recent = new Date(Date.now() - 2 * LOCK_REFRESH_MS);
  utimesSync(join(dir, LOCK_FILE), recent, recent);
  assert.throws(() => acquireDataDirLock(dir, { instanceId: newInstanceId() }), DataDirLockedError);
  // a live pid on this host is not taken on its pid either (it is live)
  writeFileSync(join(dir, LOCK_FILE), JSON.stringify({ pid: process.ppid, instanceId: holder, hostname: hostname(), startedAt: new Date().toISOString() }));
  assert.throws(() => acquireDataDirLock(dir, { instanceId: newInstanceId() }), DataDirLockedError);
  // truly stale (untouched for longer than 3 refresh intervals): a restarted container takes its own old lock
  writeFileSync(join(dir, LOCK_FILE), live);
  const stale = new Date(Date.now() - 3 * LOCK_REFRESH_MS - 5_000);
  utimesSync(join(dir, LOCK_FILE), stale, stale);
  const mine = acquireDataDirLock(dir, { instanceId: newInstanceId() });
  assert.equal(JSON.parse(readFileSync(join(dir, LOCK_FILE), "utf8")).instanceId, mine.instanceId);
  mine.release();
});

test("a holder refreshes its lock and notices when another process took it (lost -> onLost)", async () => {
  const dir = tmp();
  let lost = 0;
  const a = acquireDataDirLock(dir, { instanceId: newInstanceId(), refreshMs: 20, onLost: () => void lost++ });
  const old = new Date(Date.now() - 60_000);
  utimesSync(join(dir, LOCK_FILE), old, old);
  await new Promise((r) => setTimeout(r, 120));
  assert.ok(Date.now() - (await import("node:fs")).statSync(join(dir, LOCK_FILE)).mtimeMs < 10_000, "refreshed");
  writeFileSync(join(dir, LOCK_FILE), JSON.stringify({ pid: 1234, instanceId: newInstanceId(), hostname: "another-host", startedAt: new Date().toISOString() }));
  await new Promise((r) => setTimeout(r, 120));
  assert.equal(lost, 1);
  a.release();
  assert.equal(existsSync(join(dir, LOCK_FILE)), true, "release never deletes another holder's lock");
});

test("a second OS process cannot take the data dir while the first holds it", () => {
  const dir = tmp();
  const a = acquireDataDirLock(dir, { instanceId: newInstanceId() });
  try {
    const lockUrl = pathToFileURL(join(import.meta.dirname, "..", "src", "lock.ts")).href;
    const script = `import { acquireDataDirLock } from ${JSON.stringify(lockUrl)};
try { acquireDataDirLock(${JSON.stringify(dir)}, { instanceId: "0".repeat(32) }); console.log("ACQUIRED"); process.exit(0); }
catch (e) { console.log(e.name + ": " + e.message); process.exit(3); }`;
    const r = spawnSync(process.execPath, ["--import", "tsx", "--input-type=module", "-e", script], { encoding: "utf8", timeout: 60_000 });
    assert.equal(r.status, 3, r.stdout + r.stderr);
    assert.match(r.stdout, /DataDirLockedError/);
  } finally {
    a.release();
  }
});
