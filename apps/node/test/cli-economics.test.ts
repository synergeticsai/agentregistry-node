import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { runCli, type OperatorEconomicsView } from "../src/cli.js";

// P7b-10: ar stake status, ar earnings, ar payout status against a fake API (GET /api/v1/economics/operators/:address).
const OP = "0x00000000000000000000000000000000000000c1";
const E18 = 10n ** 18n;
const view = (over: Partial<OperatorEconomicsView["stake"]> = {}, payout: Partial<OperatorEconomicsView["payout"]> = {}): OperatorEconomicsView => ({
  operator: OP,
  kind: "resolver",
  stake: {
    own: (60_000n * E18).toString(), unbondingOwn: "0", unbondingOwnEndsAt: 0, earned: (15_000n * E18).toString(), unbondingEarned: "0", unbondingEarnedEndsAt: 0,
    unvested: (25_000n * E18).toString(), vested: (1_000n * E18).toString(), vestEnd: 1_816_000_000, credit: "0", lent: "0", delegated: "0",
    value: (100_000n * E18).toString(), required: (100_000n * E18).toString(), requiredUsd6: "5000000000", stakePrice8: "5000000", stakePriceSetAt: 1_800_000_000,
    price8: "6000000", active: true, inPriceGrace: false, ...over,
  },
  earnings: {
    paidThisMonthUsd6: "250000000", filledStake: (15_000n * E18).toString(),
    vesting: { unvested: (25_000n * E18).toString(), vested: (1_000n * E18).toString(), vestEnd: 1_816_000_000 },
    periods: [{ seq: "3", period: "3", from: 1_800_000_000, to: 1_800_604_800, status: "bridged", amount: (20_000n * E18).toString() }],
    held: [{ reason: "uncleared", amount: (500n * E18).toString(), fromSeq: "2" }],
  },
  payout: { address: OP, status: "pending", onchain: { holder: true, cleared: false }, sanctionsCheckedAt: "2027-01-02T00:00:00.000Z", decidedAt: null, ...payout },
});

async function cli(argv: string[], answer: { status: number; body: unknown }, env: Record<string, string> = {}) {
  const dir = mkdtempSync(join(tmpdir(), "ar-cli-econ-"));
  const out: string[] = [];
  const err: string[] = [];
  const urls: string[] = [];
  const fetch = (async (url: string, init: RequestInit) => {
    urls.push(url);
    assert.equal(init.method, "GET");
    assert.equal((init.headers as Record<string, string>)["x-ar-sig"], undefined, "public route: not signed");
    return new Response(JSON.stringify(answer.body), { status: answer.status, headers: { "content-type": "application/json" } });
  }) as unknown as typeof globalThis.fetch;
  try {
    const code = await runCli(argv, { env: { DATA_DIR: dir, API_URL: "https://api.example", ...env }, out: (t) => out.push(t), err: (t) => err.push(t), fetch });
    return { code, out: out.join("\n"), err: err.join("\n"), urls };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test("ar stake status: components, the required stake in SGTX and USD, the price", async () => {
  const r = await cli(["stake", "status", "--operator", OP], { status: 200, body: view() });
  assert.equal(r.code, 0, r.err);
  assert.deepEqual(r.urls, [`https://api.example/api/v1/economics/operators/${OP}`]);
  assert.match(r.out, /resolver\): active/);
  assert.match(r.out, /required\s+100000 SGTX \(\$5000\.00 at the stake price \$0\.0500, set 2027-01-15\)/);
  assert.match(r.out, /own\s+60000 SGTX/);
  assert.match(r.out, /earned\s+15000 SGTX/);
  assert.match(r.out, /vesting\s+25000 SGTX \(until 2027-07-19; 1000 SGTX vested, claimable\)/);
  assert.match(r.out, /30-day price\s+\$0\.0600/);
  assert.doesNotMatch(r.out, /short by/);
});

test("ar stake status: short of the required stake, inside the price grace", async () => {
  const r = await cli(["stake", "status"], { status: 200, body: view({ value: (90_000n * E18).toString(), inPriceGrace: true }) }, { OPERATOR_ADDRESS: OP });
  assert.equal(r.code, 0, r.err);
  assert.match(r.out, /short by\s+10000 SGTX \(still active: the stake price changed recently, price grace/);
});

test("ar earnings: paid, filled stake, vesting with dates, held for clearance, periods", async () => {
  const r = await cli(["earnings", "--operator", OP], { status: 200, body: view() });
  assert.equal(r.code, 0, r.err);
  assert.match(r.out, /paid this month\s+\$250\.00/);
  assert.match(r.out, /filled stake\s+15000 SGTX/);
  assert.match(r.out, /vesting\s+25000 SGTX until 2027-07-19; vested 1000 SGTX/);
  assert.match(r.out, /500 SGTX from period 2: waiting for payout clearance/);
  assert.match(r.out, /#3\s+2027-01-15 to 2027-01-22\s+20000 SGTX\s+bridged/);
});

test("ar payout status: pending and cleared; --json", async () => {
  let r = await cli(["payout", "status", "--operator", OP], { status: 200, body: view() });
  assert.equal(r.code, 0, r.err);
  assert.match(r.out, /payout address 0x0+c1: pending/);
  assert.match(r.out, /not cleared, allowed to hold SGTX/);
  assert.match(r.out, /held until the address is cleared/);
  r = await cli(["payout", "status", "--operator", OP], { status: 200, body: view({}, { status: "cleared", onchain: { holder: true, cleared: true }, decidedAt: "2027-01-03T00:00:00.000Z" }) });
  assert.match(r.out, /: cleared/);
  assert.doesNotMatch(r.out, /held until/);
  r = await cli(["payout", "status", "--operator", OP, "--json"], { status: 200, body: view() });
  assert.equal((JSON.parse(r.out) as { status: string }).status, "pending");
});

test("refusals: no operator, no API, a non-SGTX network, an http API off the local chain", async () => {
  let r = await cli(["stake", "status"], { status: 200, body: view() });
  assert.equal(r.code, 2);
  assert.match(r.err, /--operator/);
  r = await cli(["earnings", "--operator", OP], { status: 409, body: { error: "economics_unavailable", message: "This deployment has no SGTX economics." } });
  assert.equal(r.code, 1);
  assert.match(r.err, /no SGTX economics/);
  r = await cli(["earnings", "--operator", OP, "--api", "http://api.example"], { status: 200, body: view() });
  assert.equal(r.code, 2);
  assert.deepEqual(r.urls, []);
  r = await cli(["stake", "nope"], { status: 200, body: view() });
  assert.equal(r.code, 2);
});
