import { test } from "node:test";
import assert from "node:assert/strict";
import { microFromWholeUsdc, microUsdcString, parseMicroUsdc, stakeAsset, wholeUsdc } from "../src/index.js";

test("microUsdcString renders integer micro-units as a decimal string, never a number", () => {
  assert.equal(microUsdcString(5_000_000_000n), "5000000000");
  assert.equal(microUsdcString(0n), "0");
  assert.equal(microUsdcString(12345), "12345");
  assert.equal(microUsdcString("5000000000"), "5000000000");
  assert.equal(microUsdcString(2n ** 70n), "1180591620717411303424", "beyond 2^53 stays exact");
});

test("microUsdcString refuses what is not a non-negative integer amount", () => {
  for (const bad of [-1, 1.5, Number.NaN, Number.POSITIVE_INFINITY, 2 ** 53, -1n, "", "1.0", "-5", "01", "1e6", " 5", "0x10"]) {
    assert.throws(() => microUsdcString(bad as never), RangeError, String(bad));
  }
});

test("parseMicroUsdc reads only canonical decimal strings", () => {
  assert.equal(parseMicroUsdc("5000000000"), 5_000_000_000n);
  assert.equal(parseMicroUsdc("0"), 0n);
  assert.equal(parseMicroUsdc("1180591620717411303424"), 2n ** 70n);
  for (const bad of ["", "-1", "1.5", "01", "1e3", "0x1", " 1", 5 as never, null as never]) assert.throws(() => parseMicroUsdc(bad), RangeError, String(bad));
});

test("the stake asset and its decimals are read from one place", () => {
  assert.deepEqual(stakeAsset(), { symbol: "USDC", decimals: 6 });
  assert.equal(microFromWholeUsdc(5000), 5_000_000_000n);
  assert.equal(wholeUsdc("5000000000"), 5000);
  assert.equal(wholeUsdc(1_999_999n), 1, "whole units are floored");
  assert.equal(wholeUsdc("0"), 0);
});
