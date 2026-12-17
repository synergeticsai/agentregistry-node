import assert from "node:assert/strict";
import { test } from "node:test";
import { FLOOR_PRICE8, floorPrice8Of, formatTokenAmount, formatUsd6, tokensToUsd6, usd6ToTokens } from "../src/index.ts";

const E18 = 10n ** 18n;

test("usd6ToTokens: the token paper's stake vectors at $0.05 and $0.015", () => {
  // $5,000 resolver / $1,000 watcher at $0.05 = 100,000 / 20,000 SGTX (spec delta pre-TGE item 7)
  assert.equal(usd6ToTokens(5_000_000_000n, 5_000_000n), 100_000n * E18);
  assert.equal(usd6ToTokens(1_000_000_000n, 5_000_000n), 20_000n * E18);
  // at the Seed price $0.015: 333,333.33… SGTX, rounded UP for a required stake, DOWN for a payout
  const ceil = usd6ToTokens(5_000_000_000n, 1_500_000n);
  const floor = usd6ToTokens(5_000_000_000n, 1_500_000n, { rounding: "floor" });
  assert.equal(floor, 333_333_333_333_333_333_333_333n);
  assert.equal(ceil, floor + 1n);
});

test("usd6ToTokens on a USDC pool (6 decimals, price8 = 1e8) is the identity", () => {
  for (const v of [0n, 1n, 999_999n, 5_000_000_000n]) {
    assert.equal(usd6ToTokens(v, 100_000_000n, { decimals: 6 }), v);
    assert.equal(tokensToUsd6(v, 100_000_000n, { decimals: 6 }), v);
  }
});

test("tokensToUsd6 rounds down and round-trips a floor conversion within one micro-dollar", () => {
  assert.equal(tokensToUsd6(100_000n * E18, 5_000_000n), 5_000_000_000n);
  assert.equal(tokensToUsd6(1n, 5_000_000n), 0n);
  for (const usd6 of [1n, 7n, 250_000_000n, 123_456_789n]) {
    for (const p of [1_500_000n, 5_000_000n, 100_000n, 1_000_000_000n]) {
      const back = tokensToUsd6(usd6ToTokens(usd6, p, { rounding: "floor" }), p);
      assert.ok(back <= usd6 && usd6 - back <= 1n, `${usd6} @ ${p}: ${back}`);
    }
  }
});

test("bad inputs throw instead of returning a wrong amount", () => {
  assert.throws(() => usd6ToTokens(1n, 0n), RangeError);
  assert.throws(() => usd6ToTokens(-1n, 1n), RangeError);
  assert.throws(() => tokensToUsd6(-1n, 1n), RangeError);
  assert.throws(() => usd6ToTokens(1n, 1n, { decimals: -1 }), RangeError);
});

test("floor price guard and formatting", () => {
  assert.equal(floorPrice8Of(1_500_000n), FLOOR_PRICE8);
  assert.equal(floorPrice8Of(9_000_000n), 9_000_000n);
  assert.equal(formatTokenAmount(100_000n * E18), "100000");
  assert.equal(formatTokenAmount(15n * 10n ** 17n), "1.5");
  assert.equal(formatTokenAmount(-1n, 2), "-0.01");
  assert.equal(formatUsd6(5_000_000_000n), "5000.00");
  assert.equal(formatUsd6(1_239_999n), "1.23");
});
