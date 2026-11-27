import { test } from "node:test";
import assert from "node:assert/strict";
import { inspect } from "node:util";
import { ZERO } from "@ar/merkle";
import { privateKeyToAccount } from "viem/accounts";
import { recoverAnswerSigner, signAnswer, type Answer } from "../src/internal.ts";

/**
 * MAIN-S1 (S1-m2): signAnswer is a library export that turns a key string into an account. viem / noble reject an off-curve
 * key with "expected valid private key: 1 <= n < <order>, got <the key in decimal>", so signAnswer must refuse it with a
 * generic error that holds no part of the key (no cause, nothing in message, stack, inspect or JSON forms).
 */

const ORDER = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const hex = (n: bigint) => `0x${n.toString(16).padStart(64, "0")}`;
const BAD_KEYS = [hex(0n), hex(ORDER), hex(ORDER + 1n), hex(2n ** 256n - 1n), `0xzz${"11".repeat(31)}`, "0x1234", "ab".repeat(32), ` ${hex(7n)}`];
const D = { chainId: 31337, faultVerifier: "0x00000000000000000000000000000000000000d4" as const };
const A: Answer = { key: `0x${"01".repeat(32)}`, registryId: `0x${"02".repeat(32)}`, present: false, valueHash: ZERO, epoch: 3n, root: `0x${"03".repeat(32)}`, drandRound: 9n, requestId: `0x${"04".repeat(32)}` };

function printed(e: unknown): string {
  const err = e as { message?: unknown; stack?: unknown; cause?: unknown };
  let json = "";
  try { json = JSON.stringify(e); } catch { /* circular */ }
  return [String(err.message), String(err.stack), inspect(e, { depth: 10 }), json].join("\n").toLowerCase();
}

test("S1-m2: signAnswer refuses an off-curve or malformed key without printing it", async () => {
  for (const bad of BAD_KEYS) {
    let caught: unknown;
    try {
      await signAnswer(A, D, bad as `0x${string}`);
    } catch (e) {
      caught = e;
    }
    assert.ok(caught instanceof Error, `${bad.slice(0, 10)}... is refused`);
    assert.match(caught.message, /^signAnswer: privateKey is not a valid/);
    assert.equal(caught.cause, undefined, "no cause chain");
    const text = printed(caught);
    const digits = bad.trim().replace(/^0x/i, "").toLowerCase();
    for (const needle of [bad.trim().toLowerCase(), digits, digits.replace(/^0+/, "")]) {
      if (needle.length >= 4) assert.ok(!text.includes(needle), `the key (${needle.slice(0, 12)}...) leaked`);
    }
    if (/^[0-9a-f]+$/.test(digits)) {
      const n = BigInt(`0x${digits}`);
      if (n > 9_999n) assert.ok(!text.includes(n.toString()), "the key in decimal leaked");
    }
    assert.ok(!/expected valid private key|got \d/.test(text), "the library's message leaked");
  }
  const good = hex(7n) as `0x${string}`;
  const sig = await signAnswer(A, D, good);
  assert.equal(await recoverAnswerSigner(A, sig, D), privateKeyToAccount(good).address);
});
