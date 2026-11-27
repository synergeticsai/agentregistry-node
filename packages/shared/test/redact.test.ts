import { test } from "node:test";
import assert from "node:assert/strict";
import { checkConfigReport, redactConfig, redactSecretValues } from "../src/index.js";

/** P6 Task 7: what `--check-config` prints. Secret-shaped settings never leave the process; URLs keep scheme and host only. */

test("redactConfig hides every secret-shaped key and keeps only scheme and host of URLs", () => {
  const out = redactConfig({
    KEY_ENCRYPTION_KEY: "kek-SEKRET-1",
    ANCHOR_POSTER_KEY: "0xSEKRET-2",
    IAM_JWT_SECRET: "SEKRET-3",
    IAM_DEV_SECRET: "",
    ADMIN_TOKEN: "SEKRET-4",
    DB_PASSWORD: "SEKRET-5",
    KEYSTORE_PASSPHRASE: "SEKRET-6",
    SEED_SERVICE_CLIENTS: "client:SEKRET-7",
    DATABASE_URL: "postgres://ar:SEKRET-8@db.internal:5432/ar?sslmode=require",
    CHAIN_RPC_URL: "https://base-mainnet.g.alchemy.com/v2/SEKRET-9",
    BASE_RPC_URL: "wss://user:SEKRET-10@rpc.example:8546/x",
    SMTP_URL: "smtps://mailer:SEKRET-11@smtp.example",
    GOVERNANCE_KEY: undefined,
    ROOT_SIGNING_KEY: null,
    kek: Buffer.from("SEKRET-12-SEKRET-12-SEKRET-12-SE"),
    // non-secret settings are kept, stringified
    PORT: 8787,
    RATE_LIMITS: true,
    APP_ORIGIN: "https://registry.example",
    IPFS_GATEWAY: "https://u:SEKRET-13@ipfs.example/ipfs?token=SEKRET-14#SEKRET-15",
    MAX_POST_COST: 2000000000000000n,
    adminEmails: new Set(["a@agentregistry.test"]),
    erc8004: { fromBlock: 12n, confirmations: 64n, useFinalized: true, NESTED_KEY: "SEKRET-16" },
    LOG_LEVEL: undefined,
  });
  for (const k of ["KEY_ENCRYPTION_KEY", "ANCHOR_POSTER_KEY", "IAM_JWT_SECRET", "ADMIN_TOKEN", "DB_PASSWORD", "KEYSTORE_PASSPHRASE", "SEED_SERVICE_CLIENTS", "kek"]) {
    assert.equal(out[k], "[set]", k);
  }
  for (const k of ["IAM_DEV_SECRET", "GOVERNANCE_KEY", "ROOT_SIGNING_KEY", "LOG_LEVEL"]) assert.equal(out[k], "[unset]", k);
  assert.equal(out.DATABASE_URL, "postgres://db.internal:5432");
  assert.equal(out.CHAIN_RPC_URL, "https://base-mainnet.g.alchemy.com");
  assert.equal(out.BASE_RPC_URL, "wss://rpc.example:8546");
  assert.equal(out.SMTP_URL, "smtps://smtp.example");
  assert.equal(out.PORT, "8787");
  assert.equal(out.RATE_LIMITS, "true");
  assert.equal(out.APP_ORIGIN, "https://registry.example");
  assert.equal(out.MAX_POST_COST, "2000000000000000");
  assert.equal(out.adminEmails, '["a@agentregistry.test"]');
  assert.deepEqual(JSON.parse(out.erc8004!), { fromBlock: "12", confirmations: "64", useFinalized: "true", NESTED_KEY: "[set]" });
  // a non-secret URL loses credentials, query and fragment
  assert.equal(out.IPFS_GATEWAY, "https://ipfs.example/ipfs");
  assert.doesNotMatch(JSON.stringify(out), /SEKRET/);
});

test("redactConfig: a secret URL that does not parse, or has no host, is only [set]", () => {
  const out = redactConfig({ DATABASE_URL: "pglite:.data/SEKRET", CHAIN_RPC_URL: "not a url SEKRET", SMTP_URL: "" });
  assert.deepEqual(out, { DATABASE_URL: "[set]", CHAIN_RPC_URL: "[set]", SMTP_URL: "[unset]" });
});

test("redactSecretValues removes secret env values from a message, in hex, bare hex and decimal form", () => {
  const key = `0x${"ff".repeat(32)}`;
  const env = { ANCHOR_POSTER_KEY: key, IAM_JWT_SECRET: "jwt-secret-SEKRET", PORT: "8787", SHORT_KEY: "abc" };
  const msg = `got ${BigInt(key).toString(10)}; ${key}; ${"FF".repeat(32)}; jwt-secret-SEKRET on 8787 abc`;
  const out = redactSecretValues(msg, env);
  assert.equal(out, "got [redacted]; [redacted]; [redacted]; [redacted] on 8787 abc");
});

test("checkConfigReport: a passing load prints the redacted summary; a failing one the sanitized loader message", () => {
  const env = { IAM_JWT_SECRET: "jwt-secret-SEKRET-xyz", DATABASE_URL: "postgres://u:pw-SEKRET@db:5432/x" };
  const ok = checkConfigReport("api", env, () => ({ deployEnv: "prod", chainId: 8453, settings: { ...env, PORT: 1 } }));
  assert.equal(ok.ok, true);
  assert.deepEqual(JSON.parse(ok.line), { ok: true, app: "api", deployEnv: "prod", chainId: 8453, settings: { IAM_JWT_SECRET: "[set]", DATABASE_URL: "postgres://db:5432", PORT: "1" } });
  assert.doesNotMatch(ok.line, /\n/);

  const bad = checkConfigReport("worker", env, () => { throw new Error("Invalid configuration:\n  X is wrong (jwt-secret-SEKRET-xyz, postgres://u:pw-SEKRET@db:5432/x)"); });
  assert.equal(bad.ok, false);
  assert.deepEqual(JSON.parse(bad.line), { ok: false, app: "worker", error: "Invalid configuration:\n  X is wrong ([redacted], [redacted])" });
  assert.doesNotMatch(bad.line, /SEKRET/);

  // the final guard: whatever the scrubber misses never reaches the output
  const leaky = checkConfigReport("api", env, () => { throw new Error("x"); }, () => `leak ${env.IAM_JWT_SECRET}`);
  assert.doesNotMatch(leaky.line, /SEKRET/);
  assert.equal(JSON.parse(leaky.line).ok, false);
  const chainNull = checkConfigReport("api", {}, () => ({ deployEnv: "dev", chainId: undefined, settings: {} }));
  assert.equal(JSON.parse(chainNull.line).chainId, null);
});

test("checkConfigReport: a secret URL that is only scheme://host (a public RPC, the overlays' Base endpoints) passes", () => {
  for (const env of [
    { CHAIN_RPC_URL: "https://mainnet.base.org" },
    { CHAIN_RPC_URL: "https://sepolia.base.org" },
    { CHAIN_RPC_URL: "https://Sepolia.Base.org/" },
    { DATABASE_URL: "postgres://db.internal:5432" },
  ]) {
    const r = checkConfigReport("worker", env, () => ({ deployEnv: "prod", chainId: 8453, settings: { ...env } }));
    assert.equal(r.ok, true, `${JSON.stringify(env)}: ${r.line}`);
    const [key, value] = Object.entries(env)[0]!;
    const u = new URL(value);
    assert.equal(JSON.parse(r.line).settings[key], `${u.protocol}//${u.host}`);
  }
});

test("checkConfigReport: a secret URL with a path, query or credentials is still redacted and guarded", () => {
  for (const url of ["https://base-mainnet.g.alchemy.com/v2/SEKRET-path", "https://rpc.example?apikey=SEKRET-q", "postgres://ar:SEKRET-pw@db.internal:5432", "wss://SEKRET-user@rpc.example"]) {
    const env = { CHAIN_RPC_URL: url };
    // the summary keeps scheme://host only
    const ok = checkConfigReport("worker", env, () => ({ deployEnv: "prod", chainId: 8453, settings: { ...env } }));
    assert.equal(ok.ok, true, ok.line);
    assert.doesNotMatch(ok.line, /SEKRET/);
    // a loader message that quotes the URL is sanitized
    const bad = checkConfigReport("worker", env, () => { throw new Error(`cannot use ${url}`); });
    assert.equal(bad.ok, false);
    assert.doesNotMatch(bad.line, /SEKRET/);
    // the final guard still withholds a line in which the scrubber let the URL through
    const leaky = checkConfigReport("worker", env, () => { throw new Error("x"); }, () => `leak ${url}`);
    assert.deepEqual(JSON.parse(leaky.line), { ok: false, app: "worker", error: "output withheld: it contained the value of a secret setting" });
  }
});
