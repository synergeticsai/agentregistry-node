import { test } from "node:test";
import assert from "node:assert/strict";
import { loadConfig } from "../src/config.js";
import { createLogger } from "../src/log.js";

/** P4 Task 9A: node config (zod). Keys are never in env; /data/node.env names (Task 7B installer) map onto it. */

const BASE = { MODE: "resolver", API_URL: "https://agentregistry.example", CHAIN_RPC_URL: "https://rpc.example/v2/SECRETKEY", CHAIN_ID: "8453" };

test("config defaults and the installer's node.env names", () => {
  const c = loadConfig(BASE);
  assert.equal(c.MODE, "resolver");
  assert.equal(c.DATA_DIR, "/data");
  assert.equal(c.PORT, 8443);
  assert.equal(c.CONFIRMATIONS, 64);
  assert.equal(c.LOG_LEVEL, "info");
  assert.equal(c.MAX_FEE_PER_GAS_WEI, 2_000_000_000n);
  assert.equal(c.MAX_POST_COST_WEI, 2_000_000_000_000_000n);
  assert.equal(c.NODE_KEY_PASSPHRASE, undefined);

  // local chain 31337: no confirmations, no fee cap, http allowed for the platform URLs
  const local = loadConfig({ ...BASE, API_URL: "http://127.0.0.1:3000", CHAIN_RPC_URL: "http://127.0.0.1:8546", CHAIN_ID: "31337" });
  assert.equal(local.CONFIRMATIONS, 0);
  assert.equal(local.MAX_FEE_PER_GAS_WEI, null);

  // /data/node.env as the installer writes it: ROLE, REGION, NETWORK, API, RPC_URL, PUBLIC_URL, CHAIN_ID
  const env = loadConfig({ ROLE: "watcher", REGION: "eu-west", NETWORK: "sandbox", API: "https://agentregistry.example", RPC_URL: "https://rpc.example/x", PUBLIC_URL: "https://node.example:8443", CHAIN_ID: "84532" });
  assert.equal(env.MODE, "watcher");
  assert.equal(env.API_URL, "https://agentregistry.example");
  assert.equal(env.CHAIN_RPC_URL, "https://rpc.example/x");
  assert.equal(env.REGION, "eu-west");
  assert.equal(env.NETWORK, "sandbox");
  assert.equal(env.PUBLIC_URL, "https://node.example:8443");
  assert.equal(env.CHAIN_ID, 84532);
  // the same value under both names is fine; two different values are refused
  assert.equal(loadConfig({ ...BASE, ROLE: "resolver" }).MODE, "resolver");
  assert.throws(() => loadConfig({ ...BASE, ROLE: "watcher" }), /ROLE.*MODE|MODE.*ROLE/);
  assert.throws(() => loadConfig({ ...BASE, API: "https://other.example" }), /API_URL/);
  // CHAIN_ID is optional in node.env: then the safe (non-local) defaults apply
  const noChain = loadConfig({ MODE: "resolver", API_URL: BASE.API_URL, CHAIN_RPC_URL: BASE.CHAIN_RPC_URL });
  assert.equal(noChain.CHAIN_ID, undefined);
  assert.equal(noChain.CONFIRMATIONS, 64);
  assert.equal(noChain.MAX_FEE_PER_GAS_WEI, 2_000_000_000n);

  // explicit values
  const x = loadConfig({ ...BASE, PORT: "9443", CONFIRMATIONS: "5", MAX_FEE_PER_GAS_WEI: "unlimited", MAX_POST_COST_WEI: "123", NODE_KEY_PASSPHRASE: "a long passphrase", LOG_LEVEL: "debug", DATA_DIR: "/tmp/x", DEPLOYMENT_FILE: "/etc/deployment.json" });
  assert.equal(x.PORT, 9443);
  assert.equal(x.CONFIRMATIONS, 5);
  assert.equal(x.MAX_FEE_PER_GAS_WEI, null);
  assert.equal(x.MAX_POST_COST_WEI, 123n);
  assert.equal(x.NODE_KEY_PASSPHRASE, "a long passphrase");
  assert.equal(x.DEPLOYMENT_FILE, "/etc/deployment.json");
});

test("config refuses unsafe or invalid values", () => {
  const bad = (env: Record<string, string>, re: RegExp) => assert.throws(() => loadConfig(env), re, JSON.stringify(env));
  bad({ ...BASE, MODE: "miner" }, /MODE/);
  bad({ API_URL: BASE.API_URL, CHAIN_RPC_URL: BASE.CHAIN_RPC_URL }, /MODE/);
  bad({ ...BASE, API_URL: "http://agentregistry.example" }, /API_URL.*https/);
  bad({ ...BASE, CHAIN_RPC_URL: "http://rpc.example" }, /CHAIN_RPC_URL.*https/);
  bad({ ...BASE, PUBLIC_URL: "http://node.example" }, /PUBLIC_URL.*https/);
  // an http PUBLIC_URL needs the local chain AND NODE_ALLOW_HTTP (the local network demo)
  bad({ ...BASE, PUBLIC_URL: "http://127.0.0.1:9000", NODE_ALLOW_HTTP: "true" }, /PUBLIC_URL.*https/);
  bad({ ...BASE, CHAIN_ID: "31337", PUBLIC_URL: "http://127.0.0.1:9000" }, /PUBLIC_URL.*https/);
  assert.equal(loadConfig({ ...BASE, API_URL: "http://127.0.0.1:8787", CHAIN_RPC_URL: "http://127.0.0.1:9", CHAIN_ID: "31337", PUBLIC_URL: "http://127.0.0.1:9000", NODE_ALLOW_HTTP: "true" }).PUBLIC_URL, "http://127.0.0.1:9000");
  bad({ ...BASE, API_URL: "https://u:p@agentregistry.example" }, /API_URL/);
  bad({ ...BASE, API_URL: "https://agentregistry.example/?x=1" }, /API_URL/);
  bad({ ...BASE, NODE_KEY_PASSPHRASE: "short" }, /NODE_KEY_PASSPHRASE/);
  bad({ ...BASE, PORT: "70000" }, /PORT/);
  bad({ ...BASE, MAX_POST_COST_WEI: "1e18" }, /MAX_POST_COST_WEI/);
  bad({ ...BASE, CHAIN_ID: "0" }, /CHAIN_ID/);
  bad({ ...BASE, REGION: "EU West" }, /REGION/);
});

test("the logger never prints secrets or URL paths", () => {
  const lines: string[] = [];
  const log = createLogger("debug", (l) => lines.push(l));
  const c = loadConfig({ ...BASE, NODE_KEY_PASSPHRASE: "a long passphrase" });
  log.info({ config: c, privateKey: "0xabc", nested: { passphrase: "p", seed: "s" }, err: new Error(`fetch https://rpc.example/v2/SECRETKEY failed`) }, "start");
  const out = lines.join("\n");
  assert.ok(!out.includes("a long passphrase"));
  assert.ok(!out.includes("SECRETKEY"));
  assert.ok(!out.includes("0xabc"));
  assert.ok(!out.includes('"p"') && !out.includes('"s"'));
  assert.match(out, /"level":"info"/);
  const quiet = createLogger("warn", (l) => lines.push(l));
  const n = lines.length;
  quiet.info({}, "hidden");
  assert.equal(lines.length, n);
});
