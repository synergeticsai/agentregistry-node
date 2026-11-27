import { z } from "zod";
import { LOG_LEVELS } from "./log.js";
import { parseTrustedProxies } from "./resolver/client-ip.js";

/**
 * Node configuration (P4 Task 9A). Settings only: the node's keys are NEVER in the environment; they live in the key
 * files under DATA_DIR (keys.ts), optionally encrypted with NODE_KEY_PASSPHRASE. The one exception is the optional watcher
 * funding key CHALLENGER_KEY (Task 15): not part of this config; main.ts reads it from the environment and parses it with
 * @ar/chain parsePrivateKeySafe (MAIN-S1: an error names the variable, never the value).
 *
 * Names. The installer (Task 7B) writes /data/node.env with ROLE, REGION, NETWORK, API, RPC_URL, PUBLIC_URL and CHAIN_ID.
 * Those load as they are; three are aliases of the canonical names:
 *   ROLE    → MODE            (resolver | watcher)
 *   API     → API_URL         (the API's origin; see api-client.ts apiBase for the URL rule)
 *   RPC_URL → CHAIN_RPC_URL
 * REGION, NETWORK, PUBLIC_URL and CHAIN_ID are the same name in both. Giving an alias and its canonical name with two
 * different values is refused (never a silent pick). Task 9B reads the file into the env object passed here.
 *
 * Local chain rule (as the worker, P2): on CHAIN_ID 31337 CONFIRMATIONS defaults to 0, the fee cap to unlimited and the
 * platform URLs (API_URL, CHAIN_RPC_URL) may be http; everywhere else (including when CHAIN_ID is not set: the chain id
 * then comes from the RPC and the pinned deployment) CONFIRMATIONS defaults to 64, MAX_FEE_PER_GAS_WEI to 2 gwei, and
 * every URL must be https. PUBLIC_URL (where clients reach this node) is https always.
 */

const LOCAL_CHAIN_ID = 31337;
const ALIASES = { ROLE: "MODE", API: "API_URL", RPC_URL: "CHAIN_RPC_URL" } as const;

const optional = <T extends z.ZodType>(s: T) => z.preprocess((v) => (typeof v === "string" && v.trim() === "" ? undefined : v), s.optional());
const wei = z.string().trim().regex(/^\d{1,78}$/, "must be a wei amount (digits only)");
const url = z.string().trim().refine((v) => {
  try {
    const u = new URL(v);
    return (u.protocol === "https:" || u.protocol === "http:") && !u.username && !u.password && !u.search && !u.hash;
  } catch {
    return false;
  }
}, "must be an http(s) URL without credentials, query or fragment");

const schema = z.object({
  MODE: z.enum(["resolver", "watcher"], { message: "MODE (or ROLE) must be resolver or watcher" }),
  API_URL: url,
  CHAIN_RPC_URL: url,
  CHAIN_ID: optional(z.coerce.number().int().positive().max(2 ** 53 - 1)),
  DATA_DIR: z.string().trim().min(1).default("/data"),
  PORT: z.coerce.number().int().min(1).max(65_535).default(8443),
  PUBLIC_URL: optional(url),
  REGION: optional(z.string().trim().regex(/^[a-z0-9-]{1,40}$/, "lowercase letters, digits and dashes, at most 40")),
  /** The network name the node was installed for (installer --network). */
  NETWORK: optional(z.string().trim().regex(/^[a-z0-9-]{1,40}$/, "lowercase letters, digits and dashes, at most 40")),
  /** Encrypts the key files (scrypt + AES-256-GCM). Unset: the node warns at start (keys.ts loadKeys). */
  NODE_KEY_PASSPHRASE: optional(z.string().min(12, "NODE_KEY_PASSPHRASE must be at least 12 characters").max(1024)),
  /** Overrides the pinned deployment (deployment.ts): read from this file instead of DATA_DIR/deployment.json. */
  DEPLOYMENT_FILE: optional(z.string().trim().min(1)),
  CONFIRMATIONS: optional(z.coerce.number().int().min(0).max(100_000)),
  LOG_LEVEL: z.enum(LOG_LEVELS).default("info"),
  /** Cap on maxFeePerGas (wei, or "unlimited"). Default: unlimited on 31337, 2 gwei elsewhere. */
  MAX_FEE_PER_GAS_WEI: optional(z.union([z.literal("unlimited"), wei])),
  /** Cap on gasLimit × maxFeePerGas of one transaction (wei). Default 0.002 ETH. */
  MAX_POST_COST_WEI: wei.default("2000000000000000"),
  /**
   * Resolver: the reverse proxies (IP addresses or CIDRs, comma-separated) whose X-Forwarded-For names the client for the
   * per-client rate limit. Default none: the header is ignored and the socket peer is the client (resolver/client-ip.ts).
   */
  TRUSTED_PROXIES: optional(z.string().max(4_096)),
  /**
   * Task 15B: the doppelganger wait. A starting node signs nothing until the API has confirmed, on every heartbeat for this
   * many heartbeat intervals, that no other instance of it (same keys) is live (instance.ts). Default 2. 0 (sign after the
   * first confirmed heartbeat) only on the local chain. The safety margin against a copy started while this node is silent
   * does not depend on it: the API's NODE_INSTANCE_WINDOW_SEC alone exceeds the silence limit (2.5 intervals) by more
   * than one interval (apps/api network/config.ts refuses a smaller window; instance.ts).
   */
  DOPPELGANGER_WAIT_INTERVALS: z.coerce.number().int().min(0).max(1_000).default(2),
  /**
   * MVP A3, the local API for hosted agents (local-api.ts). LOCAL_API_HOST: the interface (default 127.0.0.1, loopback only).
   * LOCAL_API_PORT: the port; unset = 8444 for a node that joined with a token, off for any other node. LOCAL_API_TOKEN: the
   * bearer token (at least 24 characters); unset = DATA_DIR/local-api.token, made at first start.
   */
  LOCAL_API_HOST: z.string().trim().min(1).max(253).default("127.0.0.1"),
  LOCAL_API_PORT: optional(z.coerce.number().int().min(0).max(65_535)),
  LOCAL_API_TOKEN: optional(z.string().min(24, "LOCAL_API_TOKEN must be at least 24 characters").max(1024)),
  /** MVP A3: hosted agents may have an http:// address (local tests); default https only. */
  NODE_ALLOW_HTTP: z.enum(["true", "false"]).default("false").transform((v) => v === "true"),
});

export interface NodeConfig {
  MODE: "resolver" | "watcher";
  API_URL: string;
  CHAIN_RPC_URL: string;
  CHAIN_ID: number | undefined;
  DATA_DIR: string;
  PORT: number;
  PUBLIC_URL: string | undefined;
  REGION: string | undefined;
  NETWORK: string | undefined;
  NODE_KEY_PASSPHRASE: string | undefined;
  DEPLOYMENT_FILE: string | undefined;
  CONFIRMATIONS: number;
  LOG_LEVEL: (typeof LOG_LEVELS)[number];
  /** null = unlimited (the @ar/chain TxSender's maxFeePerGasWei). */
  MAX_FEE_PER_GAS_WEI: bigint | null;
  MAX_POST_COST_WEI: bigint;
  /** the TRUSTED_PROXIES entries (validated; empty = none) */
  TRUSTED_PROXIES: string[];
  /** heartbeat intervals of confirmed single-instance heartbeats before a starting node signs (instance.ts) */
  DOPPELGANGER_WAIT_INTERVALS: number;
  LOCAL_API_HOST: string;
  LOCAL_API_PORT: number | undefined;
  LOCAL_API_TOKEN: string | undefined;
  NODE_ALLOW_HTTP: boolean;
}

const fail = (msgs: string[]) => new Error(`Invalid node configuration:\n  ${msgs.join("\n  ")}`);

export function loadConfig(env: Record<string, string | undefined> = process.env): NodeConfig {
  const merged: Record<string, string | undefined> = { ...env };
  for (const [alias, name] of Object.entries(ALIASES)) {
    const a = env[alias]?.trim() || undefined;
    const n = env[name]?.trim() || undefined;
    if (a !== undefined && n !== undefined && a !== n) throw fail([`${alias} and ${name} are both set, to different values (${alias} is the node.env name of ${name}); keep one`]);
    merged[name] = n ?? a;
  }
  const r = schema.safeParse(merged);
  if (!r.success) throw fail(r.error.issues.map((i) => `${i.path.join(".") || "config"}: ${i.message}`));
  const c = r.data;
  const local = c.CHAIN_ID === LOCAL_CHAIN_ID;
  const problems: string[] = [];
  if (!local) {
    for (const k of ["API_URL", "CHAIN_RPC_URL"] as const) if (!c[k].startsWith("https://")) problems.push(`${k} must be an https URL (http only on the local chain, CHAIN_ID 31337)`);
  }
  if (!local && c.DOPPELGANGER_WAIT_INTERVALS === 0) problems.push("DOPPELGANGER_WAIT_INTERVALS must be at least 1 (0 only on the local chain, CHAIN_ID 31337)");
  // https always, except a local demo: on the local chain with NODE_ALLOW_HTTP=true a node may announce its loopback http address (the hub must allow http too)
  if (c.PUBLIC_URL !== undefined && !c.PUBLIC_URL.startsWith("https://") && !(local && c.NODE_ALLOW_HTTP)) problems.push("PUBLIC_URL must be an https URL (clients reach the node over https)");
  const trustedProxies = (c.TRUSTED_PROXIES ?? "").split(",").map((x) => x.trim()).filter(Boolean);
  try {
    parseTrustedProxies(trustedProxies);
  } catch (e) {
    problems.push((e as Error).message);
  }
  if (problems.length) throw fail(problems);
  return {
    MODE: c.MODE,
    API_URL: c.API_URL,
    CHAIN_RPC_URL: c.CHAIN_RPC_URL,
    CHAIN_ID: c.CHAIN_ID,
    DATA_DIR: c.DATA_DIR,
    PORT: c.PORT,
    PUBLIC_URL: c.PUBLIC_URL,
    REGION: c.REGION,
    NETWORK: c.NETWORK,
    NODE_KEY_PASSPHRASE: c.NODE_KEY_PASSPHRASE,
    DEPLOYMENT_FILE: c.DEPLOYMENT_FILE,
    CONFIRMATIONS: c.CONFIRMATIONS ?? (local ? 0 : 64),
    LOG_LEVEL: c.LOG_LEVEL,
    MAX_FEE_PER_GAS_WEI: c.MAX_FEE_PER_GAS_WEI === "unlimited" ? null : c.MAX_FEE_PER_GAS_WEI !== undefined ? BigInt(c.MAX_FEE_PER_GAS_WEI) : local ? null : 2_000_000_000n,
    MAX_POST_COST_WEI: BigInt(c.MAX_POST_COST_WEI),
    TRUSTED_PROXIES: trustedProxies,
    DOPPELGANGER_WAIT_INTERVALS: c.DOPPELGANGER_WAIT_INTERVALS,
    LOCAL_API_HOST: c.LOCAL_API_HOST,
    LOCAL_API_PORT: c.LOCAL_API_PORT,
    LOCAL_API_TOKEN: c.LOCAL_API_TOKEN,
    NODE_ALLOW_HTTP: c.NODE_ALLOW_HTTP,
  };
}
