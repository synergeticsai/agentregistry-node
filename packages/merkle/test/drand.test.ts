import { test } from "node:test";
import assert from "node:assert/strict";
import { DRAND_QUICKNET, answerHour, bucketAnswersByHour, drandRoundAt, drandRoundTime, hourRounds } from "../src/index.ts";

const G = DRAND_QUICKNET.genesis;

test("quicknet round times: round 1 at genesis, 3 s apart; roundAt is the latest round at or before t", () => {
  assert.equal(drandRoundTime(1n), G);
  assert.equal(drandRoundTime(2n), G + 3n);
  assert.equal(drandRoundAt(G), 1n);
  assert.equal(drandRoundAt(G + 2n), 1n);
  assert.equal(drandRoundAt(G + 3n), 2n);
  for (const t of [G, G + 1n, 1_800_000_000n, 1_800_003_599n]) {
    const r = drandRoundAt(t);
    assert.ok(drandRoundTime(r) <= t && t < drandRoundTime(r + 1n));
  }
  assert.throws(() => drandRoundTime(0n), /uint64 >= 1/);
  assert.throws(() => drandRoundAt(G - 1n), /before the drand genesis/);
  assert.throws(() => drandRoundTime(1n, { genesis: 0n, period: 3n }));
  assert.throws(() => drandRoundTime(1n, { genesis: 1n, period: 3601n }));
});

test("hour boundaries: the last round of H and the first of H + 1 (as WorkSettlement dates them)", () => {
  const H = 500_000n; // 1.8e9 s, the Solidity tests' H0
  const { first, last } = hourRounds(H);
  assert.equal(answerHour(first), H);
  assert.equal(answerHour(last), H);
  assert.equal(answerHour(first - 1n), H - 1n);
  assert.equal(answerHour(last + 1n), H + 1n);
  assert.ok(drandRoundTime(first) >= H * 3600n && drandRoundTime(first - 1n) < H * 3600n);
  assert.ok(drandRoundTime(last) < (H + 1n) * 3600n && drandRoundTime(last + 1n) >= (H + 1n) * 3600n);
  assert.equal(last - first + 1n, 1200n); // 3600 / 3 rounds per hour
  // another chain: 30 s rounds whose genesis is one hour before H
  const c = { genesis: H * 3600n - 3600n, period: 30n };
  assert.deepEqual(hourRounds(H, c), { first: 121n, last: 240n });
  assert.equal(answerHour(241n, c), H + 1n); // matches test_setDrandBoundsEventRoleAndSnapshot
});

test("bucketAnswersByHour: by round time, not by receipt time", () => {
  const H = 500_000n;
  const { first, last } = hourRounds(H);
  const entries = [
    { id: "late", receivedAt: (H + 1n) * 3600n + 2n, answer: { drandRound: last } }, // round of H, received in H + 1
    { id: "next", receivedAt: (H + 1n) * 3600n + 1n, answer: { drandRound: last + 1n } },
    { id: "early", receivedAt: H * 3600n + 5n, answer: { drandRound: first } },
    { id: "prev", receivedAt: H * 3600n, answer: { drandRound: first - 1n } }, // round of H - 1, received in H
  ];
  const b = bucketAnswersByHour(entries);
  assert.deepEqual([...b.keys()], [H - 1n, H, H + 1n]);
  assert.deepEqual(b.get(H)!.map((e) => e.id), ["late", "early"]);
  assert.deepEqual(b.get(H + 1n)!.map((e) => e.id), ["next"]);
  assert.deepEqual(b.get(H - 1n)!.map((e) => e.id), ["prev"]);
  assert.throws(() => bucketAnswersByHour([{ answer: { drandRound: 0n } }]));
});
