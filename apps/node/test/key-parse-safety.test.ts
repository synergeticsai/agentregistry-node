import { after, test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { inspect } from "node:util";
import { runCli } from "../src/cli.js";
import { KEY_FILES, confirmSigner, createKeys, loadKeys, rotateSigner } from "../src/keys.js";
import { serve as serveCommand } from "../src/main.js";
import { openStore } from "../src/store.js";

/**
 * MAIN-S1 (security, binding): an off-curve or malformed private key in a node key file makes viem / noble throw an
 * error ending with the key in decimal. No node path (key loading, rotation confirm, `ar keys ...`, `ar node register`,
 * `ar serve` start-up) may print the value, in hex or decimal: not in the thrown message, its cause chain, stdout or
 * stderr. No chain is needed: every path fails while reading the key file.
 */

const ORDER = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const hex = (n: bigint) => `0x${n.toString(16).padStart(64, "0")}`;
const BAD_SIGNER_KEYS = [hex(0n), hex(ORDER), hex(ORDER + 1n), hex(2n ** 256n - 1n), `0xzz${"11".repeat(31)}`, "0x1234", "ab".repeat(32)];
const BAD_SEEDS = ["not+base64/at=all".repeat(3), "A".repeat(42), "_".repeat(44)];
const ADDRESS = "0x00000000000000000000000000000000000000A1";

const dirs: string[] = [];
const tmp = () => { const d = mkdtempSync(join(tmpdir(), "ar-node-s1-")); dirs.push(d); return d; };
after(() => { for (const d of dirs) rmSync(d, { recursive: true, force: true }); });

/** every form of `value` that must never be printed: as given, its hex digits, and (if it is a number) its decimal */
function needlesOf(value: string): string[] {
  const out = [value];
  const digits = value.replace(/^0x/i, "");
  if (digits.length >= 8) out.push(digits, digits.replace(/^0+/, ""));
  if (/^(0x)?[0-9a-f]+$/i.test(value)) {
    const n = BigInt(`0x${digits}`);
    out.push(n === 0n ? "got 0" : n.toString());
  }
  return out.filter((s) => s.length >= 4 || s === "got 0");
}

function printedForms(e: unknown): string {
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

function assertClean(printed: string, value: string, where: string) {
  const low = printed.toLowerCase();
  for (const n of needlesOf(value)) assert.ok(!low.includes(n.toLowerCase()), `${where}: the key (${n.slice(0, 12)}...) leaked:\n${printed.slice(0, 400)}`);
  assert.ok(!/expected valid private key|got \d/.test(printed), `${where}: the library's message leaked`);
}

/** a node data directory with valid keys, then `file` replaced by a key file of `type` holding `secret` */
function dirWith(file: string, type: "secp256k1" | "ed25519", secret: string, o: { registered?: boolean } = {}) {
  const dir = tmp();
  writeFileSync(join(dir, "node.env"), "ROLE=resolver\nREGION=eu-west\nNETWORK=sandbox\nAPI=https://api.example.org\nPUBLIC_URL=https://node.example.org\nRPC_URL=https://127.0.0.1:1\nCHAIN_ID=31337\n", { mode: 0o600 });
  createKeys(dir);
  const id = type === "secp256k1" ? { address: ADDRESS } : { publicKey: "A".repeat(43) };
  writeFileSync(join(dir, file), `${JSON.stringify({ v: 1, type, ...id, privateKey: secret })}\n`, { mode: 0o600 });
  if (o.registered) {
    const store = openStore(dir);
    store.setMeta("node_id", "00000000-0000-4000-8000-000000000001");
    store.close();
  }
  return dir;
}

/**
 * runs `fn` with what it writes to process.stdout / process.stderr recorded (a stray log line counts too). Writes are
 * passed on as well: the test runner reports through this process's stdout.
 */
async function capturingStdio<T>(fn: () => Promise<T>): Promise<{ result: T; stdio: string }> {
  const chunks: string[] = [];
  const realOut = process.stdout.write.bind(process.stdout);
  const realErr = process.stderr.write.bind(process.stderr);
  const tee = (real: typeof process.stdout.write) => ((c: unknown, ...rest: unknown[]) => {
    chunks.push(typeof c === "string" ? c : Buffer.from(c as Uint8Array).toString("utf8"));
    return (real as (...a: unknown[]) => boolean)(c, ...rest);
  }) as typeof process.stdout.write;
  process.stdout.write = tee(realOut);
  process.stderr.write = tee(realErr);
  try {
    return { result: await fn(), stdio: chunks.join("") };
  } finally {
    process.stdout.write = realOut;
    process.stderr.write = realErr;
  }
}

async function ar(dir: string, args: string[]) {
  const out: string[] = [];
  const err: string[] = [];
  const fetchCalls: string[] = [];
  const { result: code, stdio } = await capturingStdio(() => runCli(args, {
    env: { DATA_DIR: dir }, out: (s) => out.push(s), err: (s) => err.push(s),
    fetch: (async (u: string) => { fetchCalls.push(String(u)); throw new Error("no network in this test"); }) as unknown as typeof fetch,
  }));
  return { code, printed: [out.join("\n"), err.join("\n"), stdio].join("\n"), fetchCalls };
}

test("MAIN-S1: loading an off-curve or malformed signer key never prints it (current and pending files)", () => {
  for (const bad of BAD_SIGNER_KEYS) {
    const dir = dirWith(KEY_FILES.signer, "secp256k1", bad);
    let caught: unknown;
    try { loadKeys(dir); } catch (e) { caught = e; }
    assert.ok(caught instanceof Error, `${bad.slice(0, 10)}... refused`);
    assert.match(caught.message, /^node key file signer\.json: /);
    assert.equal(caught.cause, undefined);
    assertClean(printedForms(caught), bad, "loadKeys");

    // a pending signer (rotation): rotateSigner re-reads it, confirmSigner decrypts and derives it before promoting
    const pend = dirWith(KEY_FILES.signerPending, "secp256k1", bad);
    for (const step of [() => loadKeys(pend), () => rotateSigner(pend), () => confirmSigner(pend, ADDRESS)]) {
      let e2: unknown;
      try { step(); } catch (e) { e2 = e; }
      assert.ok(e2 instanceof Error);
      assert.match(e2.message, /^node key file signer\.pending\.json: /);
      assertClean(printedForms(e2), bad, "pending signer");
    }
  }
});

test("MAIN-S1: loading a malformed Ed25519 seed never prints it", () => {
  for (const bad of BAD_SEEDS) {
    const dir = dirWith(KEY_FILES.ed25519, "ed25519", bad);
    let caught: unknown;
    try { loadKeys(dir); } catch (e) { caught = e; }
    assert.ok(caught instanceof Error);
    assert.match(caught.message, /^node key file ed25519\.json: /);
    assert.ok(!printedForms(caught).includes(bad), "the seed is not printed");
  }
});

test("MAIN-S1: ar keys rotate / node register / keys show / --json never print an off-curve key", async () => {
  for (const bad of BAD_SIGNER_KEYS) {
    const dir = dirWith(KEY_FILES.signer, "secp256k1", bad, { registered: true });
    const rotate = await ar(dir, ["keys", "rotate"]);
    assert.equal(rotate.code, 1, rotate.printed);
    assert.match(rotate.printed, /node key file signer\.json/);
    assert.deepEqual(rotate.fetchCalls, [], "refused before anything is sent");
    assertClean(rotate.printed, bad, "ar keys rotate");

    const register = await ar(dir, ["node", "register", "--role", "resolver", "--region", "eu-west", "--code", "AR-ABCD-EFGH-JKLM", "--api", "https://api.example.org"]);
    assert.equal(register.code, 1, register.printed);
    assert.deepEqual(register.fetchCalls, []);
    assertClean(register.printed, bad, "ar node register");

    // the P4 `ar` CLI has no --json output mode: the flag is a usage error, refused before any key file is read
    for (const args of [["keys", "rotate", "--json"], ["keys", "show", "--json"], ["keys", "create", "--json"], ["node", "register", "--json"]]) {
      const r = await ar(dir, args);
      assert.equal(r.code, 2, `${args.join(" ")}: ${r.printed}`);
      assertClean(r.printed, bad, `ar ${args.join(" ")}`);
    }
    const show = await ar(dir, ["keys", "show"]);
    assertClean(show.printed, bad, "ar keys show");
  }
});

test("MAIN-S1: ar serve start-up with an off-curve signer key fails without printing it", async () => {
  for (const bad of BAD_SIGNER_KEYS) {
    const dir = dirWith(KEY_FILES.signer, "secp256k1", bad, { registered: true });
    const err: string[] = [];
    const { result: code, stdio } = await capturingStdio(() => serveCommand({ env: { DATA_DIR: dir }, err: (s) => err.push(s) }));
    assert.equal(code, 1);
    const printed = `${err.join("\n")}\n${stdio}`;
    assert.match(printed, /node key file signer\.json/);
    assertClean(printed, bad, "ar serve");
  }
});
