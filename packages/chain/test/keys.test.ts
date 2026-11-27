import assert from "node:assert/strict";
import { test } from "node:test";
import { parsePrivateKeySafe } from "../src/index.ts";

/**
 * P6 Task 7 (MAIN-S1): a private key setting is parsed into an account, or refused with an error that names the setting
 * only. The curve library's own message for an out-of-range key ends with the key in decimal, so neither its text nor a
 * `cause` may come through.
 */

// Hardhat / Anvil development account #0 (public)
const HARDHAT_0 = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
/** the secp256k1 group order n: the first value past the valid range 1 <= k < n */
const ORDER_N = "0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141";

/** Every form in which a key value could show up: verbatim, bare hex, upper case, decimal. */
function forms(value: string): string[] {
  const out = [value, value.toLowerCase()];
  const hex = value.replace(/^0x/i, "");
  if (hex.length >= 6) out.push(hex.toLowerCase());
  if (/^0x[0-9a-f]+$/i.test(value)) out.push(BigInt(value).toString(10));
  return out.filter((f) => f.length >= 6);
}

function assertRefusedSafely(name: string, value: string) {
  let caught: unknown;
  try {
    parsePrivateKeySafe(name, value);
  } catch (err) {
    caught = err;
  }
  assert.ok(caught instanceof Error, `${JSON.stringify(value.slice(0, 8))}… was accepted`);
  assert.equal(caught.message, `${name} is not a valid secp256k1 private key`);
  assert.equal(caught.cause, undefined, "no cause chain");
  const text = `${caught.message}\n${caught.stack ?? ""}\n${JSON.stringify(caught)}\n${String(caught)}`.toLowerCase();
  for (const f of forms(value)) assert.ok(!text.includes(f.toLowerCase()), "the key (or a form of it) is in the error");
}

test("parsePrivateKeySafe returns the account of a valid key (any hex case)", () => {
  assert.equal(parsePrivateKeySafe("ANCHOR_POSTER_KEY", HARDHAT_0).address, "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266");
  assert.equal(parsePrivateKeySafe("ANCHOR_POSTER_KEY", `0x${HARDHAT_0.slice(2).toUpperCase()}`).address, "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266");
  // the largest valid key, n - 1
  assert.match(parsePrivateKeySafe("K", `0x${(BigInt(ORDER_N) - 1n).toString(16)}`).address, /^0x[0-9a-fA-F]{40}$/);
});

test("parsePrivateKeySafe refuses an off-curve / out-of-range key without echoing it (hex or decimal)", () => {
  assertRefusedSafely("ANCHOR_POSTER_KEY", `0x${"ff".repeat(32)}`);
  assertRefusedSafely("ROOT_CONTROLLER_KEY", ORDER_N);
  assertRefusedSafely("ATTEST_RELAYER_KEY", `0x${"00".repeat(32)}`);
});

test("parsePrivateKeySafe refuses a malformed key without echoing it", () => {
  for (const bad of [
    `0x${"a1".repeat(31)}`, // 31 bytes
    `0x${"a1".repeat(33)}`, // 33 bytes
    `0x${"zz".repeat(32)}`, // not hex
    "a1".repeat(32), // no 0x
    ` 0x${"a1".repeat(32)}`, // whitespace
    `0x${"a1".repeat(32)}\n`,
    "not-a-key-SEKRET-value",
    "",
  ]) {
    assertRefusedSafely("HOSTED_CONTROLLER_KEY", bad);
  }
  // a non-string (an unset optional setting passed through by mistake) is refused the same way
  assert.throws(() => parsePrivateKeySafe("GOVERNANCE_KEY", undefined as unknown as string), (e: Error) => e.message === "GOVERNANCE_KEY is not a valid secp256k1 private key" && e.cause === undefined);
});

test("parsePrivateKeySafe's message names only the setting it was given", () => {
  assert.throws(() => parsePrivateKeySafe("SOME_OTHER_KEY", "0x"), { message: "SOME_OTHER_KEY is not a valid secp256k1 private key" });
});
