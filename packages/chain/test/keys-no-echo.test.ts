import assert from "node:assert/strict";
import { test } from "node:test";
import { inspect } from "node:util";
import { privateKeyToAddress } from "viem/accounts";
import * as chainPkg from "../src/index.ts";
import { registerSignerAs, stakeAs, type LocalChain } from "../src/index.ts";

/**
 * MAIN-S1: parsing an off-curve or malformed private key makes viem / noble throw "expected valid private key: 1 <= n <
 * <order>, got <the key in decimal>". No P4 path may let that (or any part of the value) reach an error, its cause chain,
 * a log line, stdout or stderr: parsePrivateKeySafe throws a generic error naming only the setting.
 */

const ORDER = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const hex = (n: bigint) => `0x${n.toString(16).padStart(64, "0")}`;

/** off-curve (0, the curve order n, n + 1, 2^256 - 1) and malformed values */
export const BAD_KEYS: string[] = [
  hex(0n), hex(ORDER), hex(ORDER + 1n), hex(2n ** 256n - 1n),
  `0xzz${"11".repeat(31)}`, "0x1234", "ab".repeat(32), ` ${hex(7n)}`, `${hex(ORDER)}00`,
];

/** every form of `value` that must never be printed: as given, its hex digits, and (if it is a number) its decimal */
export function needlesOf(value: string): string[] {
  const out = [value.trim()];
  const digits = value.trim().replace(/^0x/i, "");
  if (digits.length >= 8) out.push(digits.toLowerCase(), digits.toUpperCase(), digits.replace(/^0+/, "").toLowerCase());
  if (/^(0x)?[0-9a-f]+$/i.test(value.trim())) {
    const n = BigInt(`0x${digits}`);
    out.push(n === 0n ? "got 0" : n.toString());
  }
  return out.filter((s) => s.length >= 4 || s === "got 0");
}

/** everything an error can print: message, stack, every cause, inspect and JSON forms */
export function printedForms(e: unknown): string {
  const parts: string[] = [];
  let cur: unknown = e;
  for (let i = 0; cur !== undefined && cur !== null && i < 10; i++) {
    const err = cur as { message?: unknown; stack?: unknown; cause?: unknown };
    parts.push(String(err.message), String(err.stack), inspect(cur, { depth: 10 }));
    try { parts.push(JSON.stringify(cur)); } catch { /* circular */ }
    cur = err.cause;
  }
  return parts.join("\n");
}

const assertClean = (printed: string, value: string, where: string) => {
  for (const n of needlesOf(value)) assert.ok(!printed.toLowerCase().includes(n.toLowerCase()), `${where}: the key (${n.slice(0, 12)}...) leaked`);
  assert.ok(!/expected valid private key|got \d/.test(printed), `${where}: the library's message leaked`);
};

test("MAIN-S1: parsePrivateKeySafe throws a generic error naming only the setting, never the value", () => {
  // P4-R-MERGE1: the shared helper (keys.ts) takes (name, value); P4's own (value, name) copy is gone
  const parse = (chainPkg as Record<string, unknown>).parsePrivateKeySafe as ((name: string, v: unknown) => { address: string }) | undefined;
  assert.equal(typeof parse, "function", "@ar/chain exports parsePrivateKeySafe");
  for (const bad of BAD_KEYS) {
    let caught: unknown;
    try {
      parse!("REPUTATION_RELAYER_KEY", bad);
    } catch (e) {
      caught = e;
    }
    assert.ok(caught instanceof Error, `${bad.slice(0, 10)}... is refused`);
    assert.match(caught.message, /^REPUTATION_RELAYER_KEY /);
    assert.equal(caught.cause, undefined, "no cause chain");
    assertClean(printedForms(caught), bad, "parsePrivateKeySafe");
  }
  for (const v of [undefined, null, 7, ""]) assert.throws(() => parse!("CHALLENGER_KEY", v), (e: Error) => e.message.startsWith("CHALLENGER_KEY ") && e.cause === undefined);
  // a valid key in either hex case is covered by keys.test.ts
});

test("MAIN-S1: the local operator helpers refuse an off-curve operator key without printing it", async () => {
  const chain = {
    rpcUrl: "http://127.0.0.1:1",
    deployment: { chainId: 31337, contracts: { USDC: { address: "0x0000000000000000000000000000000000000001" }, OperatorStaking: { address: "0x0000000000000000000000000000000000000002" } } },
  } as unknown as LocalChain;
  for (const bad of BAD_KEYS) {
    for (const run of [() => stakeAs(chain, bad as `0x${string}`, 1, 1n), () => registerSignerAs(chain, bad as `0x${string}`, "0x0000000000000000000000000000000000000003")]) {
      let caught: unknown;
      try {
        await run();
      } catch (e) {
        caught = e;
      }
      assert.ok(caught instanceof Error);
      assert.match(caught.message, /^operatorKey /);
      assertClean(printedForms(caught), bad, "local operator helper");
    }
  }
});

test("S1-I1: createChainClients refuses an off-curve or malformed key without printing it, naming only the setting", () => {
  const base = { rpcUrl: "http://127.0.0.1:1", chainId: 31337 };
  for (const bad of BAD_KEYS) {
    for (const [keyName, label] of [[undefined, "privateKey"], ["ANCHOR_POSTER_KEY", "ANCHOR_POSTER_KEY"]] as const) {
      let caught: unknown;
      try {
        chainPkg.createChainClients({ ...base, privateKey: bad as `0x${string}`, ...(keyName ? { keyName } : {}) });
      } catch (e) {
        caught = e;
      }
      assert.ok(caught instanceof Error, `${bad.slice(0, 10)}... is refused`);
      assert.ok(caught.message.startsWith(`${label} `), caught.message.slice(0, 40));
      assert.equal(caught.cause, undefined, "no cause chain");
      assertClean(printedForms(caught), bad, "createChainClients");
    }
  }
  const good = hex(7n) as `0x${string}`;
  assert.equal(chainPkg.createChainClients({ ...base, privateKey: good }).account?.address, privateKeyToAddress(good));
  assert.equal(chainPkg.createChainClients(base).account, undefined, "no key: read-only clients");
});
