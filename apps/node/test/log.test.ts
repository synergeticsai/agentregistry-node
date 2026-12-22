import { test } from "node:test";
import assert from "node:assert/strict";
import { createLogger } from "../src/log.js";

/** P4 Task 9A fix round 1: caller fields never overwrite the logger's own level / time / msg. */
test("log fields cannot overwrite level, time or msg", () => {
  const lines: string[] = [];
  const log = createLogger("info", (l) => lines.push(l));
  log.warn({ level: "debug", time: "1970-01-01T00:00:00.000Z", msg: "forged", node: 7 }, "real message");
  log.debug({}, "below the level");
  assert.equal(lines.length, 1);
  const rec = JSON.parse(lines[0]!) as Record<string, unknown>;
  assert.equal(rec.level, "warn");
  assert.equal(rec.msg, "real message");
  assert.notEqual(rec.time, "1970-01-01T00:00:00.000Z");
  assert.equal(rec.node, 7);
  assert.deepEqual(Object.keys(rec).slice(0, 3), ["level", "time", "msg"], "the logger's fields stay first on the line");
});

test("a logged error has its stack, code and causes, without URLs' paths or a query's values", () => {
  const lines: string[] = [];
  const cause = Object.assign(new Error("connect to https://rpc.example/v2/KEY failed"), { code: "ECONNREFUSED" });
  createLogger("info", (l) => lines.push(l)).error({ err: Object.assign(new Error("Failed query: insert\nparams: jane@doe.example,\nmore", { cause }), { code: "E1" }) }, "x");
  const { err } = JSON.parse(lines[0]!) as { err: Record<string, any> };
  assert.deepEqual([err.type, err.message, err.code, err.cause.code, err.cause.message], ["Error", "Failed query: insert\nparams: [redacted]", "E1", "ECONNREFUSED", "connect to https://rpc.example/… failed"]);
  assert.match(err.stack, /\n {4}at /);
  assert.ok(!/doe\.example|more|KEY/.test(lines[0]!), lines[0]);
});
