import { createHash, sign } from "node:crypto";
import { closeSync, existsSync, fsyncSync, mkdirSync, openSync, readFileSync, readdirSync, renameSync, statSync, writeSync } from "node:fs";
import { join } from "node:path";
import { parseArgs } from "node:util";
import { ApiError, createApiClient, getPublic, readCapped, requestTarget } from "./api-client.js";
import { formatTokenAmount, formatUsd6 } from "@ar/chain";
import { loadConfig } from "./config.js";
import { localDeployment } from "./deployment.js";
import { newInstanceId } from "./instance.js";
import { HostedError, createHostedService, fetchRegistry, loadRegistry, syncHosted, type AgentView, type RegistryCreds } from "./hosted.js";
import { JOIN_TOKEN, JoinError, joinHub, joinTokenFromEnv } from "./join.js";
import { DataDirLockedError, acquireDataDirLock, type DataDirLock } from "./lock.js";
import { JOURNAL_NETWORK_META, exportJournal, importJournal, networkId, type JournalNetwork } from "./resolver/journal.js";
import { KEY_FILES, confirmEd25519, createKeys, loadKeys, publicKeys, rotateEd25519, type Ed25519Key } from "./keys.js";
import { createLogger, redactUrls, type Logger } from "./log.js";
import { dataDirOf, withNodeEnv } from "./node-env.js";
import { openStore, type NodeStore } from "./store.js";
import type { Address } from "viem";
import { StakeError, operatorKey, planStake, sendStake, stakeChainError, stakeClient } from "./stake.js";
import { NODE_VERSION, nodeImageVersion } from "./version.js";

/**
 * The `ar` command line (P4 Task 9B), as the installer (Task 7B, apps/api/src/routes/install-script.ts) drives it:
 *
 *   ar init --network <name>                       create DATA_DIR and the local store; the name must match node.env
 *   ar keys create [--force]                       make the node's two keys (see below)
 *   ar keys show                                   public ids only: the signer address first, then the rest
 *   ar keys rotate                                 rotate the Ed25519 key at the API (a node restart is not needed to keep it valid)
 *   ar node register --role --region --code --api [--public-url]
 *   ar node join --hub --token --endpoint --label  (MVP open testnet: join with a console join token, join.ts; keys are made if missing)
 *   ar node stake [--amount <tSGTX>] [--yes]       (MVP A5, testnet only: stake test SGTX from the operator wallet and bind the node's signer, stake.ts; dry run without --yes)
 *   ar agent add --name --url [--description --capabilities a,b]   host an agent in this node's hub registry (MVP A3, hosted.ts)
 *   ar agent list [--json] | update <id> [--name --url --description --capabilities] | rm <id>
 *   ar serve                                       run the node (the default command)
 *   ar journal export [--out <file>]               the signing journal in the interchange format (resolver/journal.ts)
 *   ar journal import --in <file>                  merge a journal file (moving a node to a new host; conservative)
 *
 * `ar journal` (Task 15B) needs the node STOPPED: it takes the data-dir lock (lock.ts), so it refuses while `ar serve`
 * runs on DATA_DIR (an export of a running node would miss the answers it signs afterwards). Moving a node:
 *   1. stop it on the old host (and keep it stopped: never start the old one again);
 *   2. `ar journal export --out journal.json` there: the file holds the journal, the node's id and its key version;
 *   3. copy to the new host's DATA_DIR: the key files (ed25519.json, signer.json, and any *.pending.json), node.env, and
 *      the deployment (deployment.json, unless DEPLOYMENT_FILE names it);
 *   4. `ar journal import --in journal.json` on the new host: the journal merges and, as that data dir has no node id
 *      yet, the node id and key version are restored (no new registration);
 *   5. start the new node.
 * Never copy an older node.db over an import: node.db holds the journal; a copy of the whole stopped DATA_DIR (node.db
 * included, node.lock excluded) is the other complete way to move. The journal's network (chain id, FaultVerifier) is
 * the node's deployment (DEPLOYMENT_FILE, else DATA_DIR/deployment.json); a new host that has none yet records the
 * file's network and refuses to start on another. --out never overwrites a file (mode 0600).
 *
 * Settings come from the environment and /data/node.env (node-env.ts). The passphrase comes from NODE_KEY_PASSPHRASE only
 * (never a flag: flags show in `ps`). Exit codes: 0 done, 1 failed, 2 usage.
 *
 * `keys create` when keys already exist: REFUSES (exit 1, nothing touched). `--force` moves the existing key files, the
 * pending ones included, into DATA_DIR/keys.old.<time>/ (mode 0700; never deleted: the old signer may hold funds) and then
 * creates new keys; the node has to register again afterwards, so it says so. Keys are never overwritten silently.
 *
 * The node's id (given by the API at registration) and the key version (the API's counter, which the key rotation proof
 * is bound to; 1 at registration, +1 per rotation) live in the store's meta table (node_id, key_version).
 */

export interface CliIo {
  env?: Record<string, string | undefined>;
  out?: (text: string) => void;
  err?: (text: string) => void;
  fetch?: typeof fetch;
  /** `ar serve`: runs the node until it is stopped (main.ts supplies it; cli.ts does not import it) */
  serve?: (io: { env: Record<string, string | undefined>; out: (t: string) => void; err: (t: string) => void }) => Promise<number>;
}

const USAGE = `Agent Registry node

  ar init --network <name>
  ar keys create [--force]
  ar keys show
  ar keys rotate
  ar node register --role <resolver|watcher> --region <region> --code <AR-XXXX-XXXX-XXXX> --api <url> [--public-url <https url>]
  ar node join --hub <url> --token <arj_...> --endpoint <https url> --label <name>      (open testnet; JOIN_TOKEN or AR_JOIN_TOKEN, PUBLIC_URL, NODE_LABEL also work)
  ar node stake [--amount <tSGTX>] [--yes]       (open testnet only: OPERATOR_KEY or OPERATOR_KEY_FILE; prints the transactions, --yes sends them)
  ar stake status [--operator <0x address>] [--api <url>] [--json]     (SGTX networks; OPERATOR_ADDRESS and API_URL also work)
  ar earnings [--operator <0x address>] [--api <url>] [--json]
  ar payout status [--operator <0x address>] [--api <url>] [--json]
  ar agent add --name <name> --url <https url> [--description <text>] [--capabilities a,b,c]
  ar agent list [--json]
  ar agent update <id> [--name <name>] [--url <https url>] [--description <text>] [--capabilities a,b,c]
  ar agent rm <id>
  ar serve
  ar journal export [--out <file>]     (the node must be stopped)
  ar journal import --in <file>        (the node must be stopped)

Settings are read from the environment and /data/node.env. NODE_KEY_PASSPHRASE (at least 12 characters) encrypts the key files.
`;

class UsageError extends Error {}
class Failure extends Error {}

const SLUG = /^[a-z0-9-]{1,40}$/;
const CODE = /^AR-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const KEY_FILE_NAMES = [KEY_FILES.ed25519, KEY_FILES.signer, KEY_FILES.ed25519Pending, KEY_FILES.signerPending];
const REGISTER_PATH = "/api/node-agent/register";
const KEYS_PATH = "/api/v1/nodes/keys";
const HEARTBEAT_PATH = "/api/v1/nodes/heartbeat";

export async function runCli(argv: string[], io: CliIo = {}): Promise<number> {
  const out = io.out ?? ((s: string) => process.stdout.write(`${s}\n`));
  const err = io.err ?? ((s: string) => process.stderr.write(`${s}\n`));
  const rawEnv = io.env ?? process.env;
  try {
    const [cmd, ...rest] = argv;
    if (cmd === "--help" || cmd === "-h" || cmd === "help") {
      out(USAGE);
      return 0;
    }
    if (cmd === undefined || cmd === "serve") {
      if (cmd !== undefined) parse(rest, {}, 0);
      if (!io.serve) throw new Failure("this build cannot serve");
      return await io.serve({ env: rawEnv, out, err });
    }
    const env = withNodeEnv(rawEnv);
    const dir = dataDirOf(env);
    const ctx = { env, dir, out, err, fetch: io.fetch ?? fetch };
    switch (cmd) {
      case "init":
        return init(ctx, rest);
      case "keys": {
        const [sub, ...more] = rest;
        if (sub === "create") return keysCreate(ctx, more);
        if (sub === "show") return keysShow(ctx, more);
        if (sub === "rotate") return await keysRotate(ctx, more);
        throw new UsageError("usage: ar keys create|show|rotate");
      }
      case "node": {
        const [sub, ...more] = rest;
        if (sub === "register") return await nodeRegister(ctx, more);
        if (sub === "join") return await nodeJoin(ctx, more);
        if (sub === "stake") return await nodeStake(ctx, more);
        throw new UsageError("usage: ar node register --role --region --code --api [--public-url] | ar node join --hub --token --endpoint --label | ar node stake [--amount] [--yes]");
      }
      case "stake": {
        const [sub, ...more] = rest;
        if (sub === "status") return await economicsCommand(ctx, "stake", more);
        throw new UsageError("usage: ar stake status [--operator <0x address>] [--api <url>] [--json]");
      }
      case "earnings":
        return await economicsCommand(ctx, "earnings", rest);
      case "payout": {
        const [sub, ...more] = rest;
        if (sub === "status") return await economicsCommand(ctx, "payout", more);
        throw new UsageError("usage: ar payout status [--operator <0x address>] [--api <url>] [--json]");
      }
      case "agent":
        return await agentCommand(ctx, rest);
      case "journal": {
        const [sub, ...more] = rest;
        if (sub === "export") return journalExport(ctx, more);
        if (sub === "import") return journalImport(ctx, more);
        throw new UsageError("usage: ar journal export [--out <file>] | ar journal import --in <file>");
      }
      default:
        throw new UsageError(`unknown command ${JSON.stringify(cmd.slice(0, 40))}\n\n${USAGE}`);
    }
  } catch (e) {
    if (e instanceof UsageError) {
      err(e.message);
      return 2;
    }
    err(`error: ${redactUrls((e as Error).message)}`);
    return 1;
  }
}

interface Ctx {
  env: Record<string, string | undefined>;
  dir: string;
  out: (t: string) => void;
  err: (t: string) => void;
  fetch: typeof fetch;
}

function parse<T extends Record<string, { type: "string" | "boolean" }>>(args: string[], options: T, positionals: number) {
  try {
    const r = parseArgs({ args, options, allowPositionals: positionals > 0, strict: true });
    if (r.positionals.length > positionals) throw new Error(`unexpected argument ${JSON.stringify(r.positionals[positionals])}`);
    return r.values as unknown as Record<keyof T, string | boolean | undefined>;
  } catch (e) {
    throw new UsageError(redactUrls((e as Error).message));
  }
}

const passphraseOf = (env: Record<string, string | undefined>) => env.NODE_KEY_PASSPHRASE?.trim() || undefined;
const logTo = (ctx: Ctx): Logger => createLogger("info", (l) => ctx.err(l));
const isLocalChain = (env: Record<string, string | undefined>) => env.CHAIN_ID?.trim() === "31337";

/** Platform URLs must be https; http only on the local chain (config.ts rule). */
function platformUrl(env: Record<string, string | undefined>, url: string): string {
  if (!url.startsWith("https://") && !(isLocalChain(env) && url.startsWith("http://"))) throw new UsageError("the API address must be an https:// URL (http only on the local chain, CHAIN_ID 31337)");
  return url;
}

// ---------------------------------------------------------------- init

function init(ctx: Ctx, args: string[]): number {
  const v = parse(args, { network: { type: "string" } }, 0);
  const network = v.network;
  if (typeof network !== "string" || !SLUG.test(network)) throw new UsageError("usage: ar init --network <name> (lowercase letters, digits, dashes)");
  const fromEnv = ctx.env.NETWORK?.trim();
  if (fromEnv && fromEnv !== network) throw new Failure(`--network ${network} does not match NETWORK=${fromEnv} in the node's settings`);
  mkdirSync(ctx.dir, { recursive: true, mode: 0o700 });
  const store = openStore(ctx.dir);
  try {
    const have = store.getMeta("network");
    if (have !== null && have !== network) throw new Failure(`this data directory was initialised for network ${have}, not ${network}`);
    if (have === null) store.setMeta("network", network);
  } finally {
    store.close();
  }
  ctx.out(`initialised ${ctx.dir} for network ${network}`);
  return 0;
}

// ---------------------------------------------------------------- keys

function keysCreate(ctx: Ctx, args: string[]): number {
  const v = parse(args, { force: { type: "boolean" } }, 0);
  const passphrase = passphraseOf(ctx.env);
  const exists = KEY_FILE_NAMES.filter((f) => existsSync(join(ctx.dir, f)));
  const moved:{ from: string; to: string }[] = [];
  let archive: string | null = null;
  if (exists.length > 0) {
    if (v.force !== true) {
      throw new Failure(`node keys already exist in ${ctx.dir}: refusing to overwrite them. Use "ar keys rotate" to change the Ed25519 key, or "ar keys create --force" to archive these keys (never deleted) and make new ones.`);
    }
    archive = join(ctx.dir, `keys.old.${new Date().toISOString().replace(/[:.]/g, "-")}`);
    mkdirSync(archive, { mode: 0o700 });
    for (const f of exists) {
      renameSync(join(ctx.dir, f), join(archive, f));
      moved.push({ from: join(archive, f), to: join(ctx.dir, f) });
    }
  }
  let made;
  try {
    made = createKeys(ctx.dir, passphrase);
  } catch (e) {
    for (const m of moved) renameSync(m.from, m.to); // put the old keys back: a failed create leaves them in place
    throw e;
  }
  if (passphrase === undefined) ctx.err("warning: NODE_KEY_PASSPHRASE is not set: the key files are stored unencrypted (mode 0600). Set a passphrase of at least 12 characters to encrypt them.");
  ctx.out(`created node keys in ${ctx.dir}`);
  ctx.out(`signer address: ${made.signerAddress}`);
  ctx.out(`ed25519 public key: ${made.ed25519PublicKey}`);
  if (archive) {
    ctx.out(`the previous keys were moved to ${archive} (kept; the old signer account may still hold funds)`);
    ctx.out("the node's keys changed: register it again (ar node register) with a new setup code.");
  }
  return 0;
}

const ARCHIVED_SIGNER = /^signer\.(0x[0-9a-fA-F]{40})\.[0-9A-Za-z-]+\.json$/;

function keysShow(ctx: Ctx, args: string[]): number {
  parse(args, {}, 0);
  if (!existsSync(join(ctx.dir, KEY_FILES.ed25519)) || !existsSync(join(ctx.dir, KEY_FILES.signer))) throw new Failure(`no node keys in ${ctx.dir}: run "ar keys create" first`);
  const k = publicKeys(ctx.dir);
  // The installer takes the first standalone 0x+40-hex token of this output as the signer address: it comes first.
  ctx.out(`signer address: ${k.signerAddress}`);
  ctx.out(`ed25519 public key: ${k.ed25519PublicKey}`);
  ctx.out(`key files: ${k.encrypted ? "encrypted with NODE_KEY_PASSPHRASE" : "not encrypted"}`);
  if (k.pending.ed25519PublicKey) ctx.out(`pending ed25519 public key (rotation not confirmed): ${k.pending.ed25519PublicKey}`);
  if (k.pending.signerAddress) ctx.out(`pending signer address (rotation not confirmed): ${k.pending.signerAddress}`);
  const names = readdirSync(ctx.dir).sort();
  for (const name of names) {
    const m = ARCHIVED_SIGNER.exec(name);
    if (m) ctx.out(`archived signer ${m[1]} (file ${name}): sweep any funds or bonds it holds to the current signer`);
  }
  for (const name of names.filter((n) => n.startsWith("keys.old."))) {
    try {
      ctx.out(`archived signer ${publicKeys(join(ctx.dir, name)).signerAddress} (directory ${name}): sweep any funds or bonds it holds`);
    } catch {
      ctx.out(`archived keys in ${name} (could not be read)`);
    }
  }
  ctx.out("Private keys are never printed.");
  return 0;
}

/** Heartbeat body fields the node can always state truthfully. */
export function syncedEpochOf(store: NodeStore): number {
  const e = store.latestTreeEpoch();
  return e === null ? 0 : Number(e);
}

const rotationText = (nodeId: string, version: number) => `agentregistry node key rotation\n${nodeId}\n${version}`;
const rotationProof = (key: Ed25519Key, nodeId: string, version: number) => sign(null, Buffer.from(rotationText(nodeId, version), "utf8"), key.privateKey).toString("base64url");
const keyVersionOf = (store: NodeStore) => {
  const n = Number(store.getMeta("key_version") ?? "1");
  return Number.isSafeInteger(n) && n >= 1 ? n : 1;
};

export interface KeyOpts {
  dir: string;
  passphrase: string | undefined;
  apiUrl: string;
  nodeId: string;
  store: NodeStore;
  fetch?: typeof fetch;
  log: Logger;
}

/**
 * The node was left with a pending Ed25519 key (a rotation whose answer was lost: the API may hold the new key already).
 * Authenticates once with the pending key (a heartbeat carrying the node's real synced epoch); if the API accepts it, the
 * pending key is confirmed (it becomes current, the key version moves on) and returned. null when the API does not know it.
 */
export async function recoverPendingKey(o: KeyOpts, pending: Ed25519Key): Promise<Ed25519Key | null> {
  const api = createApiClient({ apiUrl: o.apiUrl, nodeId: o.nodeId, ed25519: pending.privateKey, ...(o.fetch ? { fetch: o.fetch } : {}) });
  try {
    await api.post(HEARTBEAT_PATH, { version: NODE_VERSION, syncedEpoch: syncedEpochOf(o.store) });
  } catch (e) {
    if (e instanceof ApiError && e.status === 401) return null;
    throw e;
  }
  confirmEd25519(o.dir, pending.publicKey, o.passphrase);
  o.store.setMeta("key_version", String(keyVersionOf(o.store) + 1));
  o.log.info({ publicKey: pending.publicKey }, "the API holds the pending Ed25519 key: confirmed it as the node's key");
  return pending;
}

/**
 * Rotates the Ed25519 key: a new key is made as the pending key (an unconfirmed pending key is reused, never replaced),
 * POST /api/v1/nodes/keys sends it with its proof (signed by the NEW key over the node id and the current key version,
 * authenticated by the CURRENT key), and on success the pending key is confirmed.
 *  - The API answers 401 to the current key: an earlier rotation reached the API but its answer was lost. The pending key
 *    is tried (recoverPendingKey) and confirmed when the API accepts it.
 *  - The version is the node's own count (1 at registration, +1 per rotation). A 400 invalid_proof tries the next two
 *    versions (the count can lag after a recovery on another path) before giving up.
 *  - No answer at all (timeout, reset): the outcome is unknown; the pending key is kept and the error says to run it again.
 */
export async function rotateApiKey(o: KeyOpts): Promise<{ publicKey: string; keyVersion: number }> {
  const keys = loadKeys(o.dir, o.passphrase, o.log);
  rotateEd25519(o.dir, o.passphrase); // creates the pending key, or returns the one already there
  const pending = loadKeys(o.dir, o.passphrase).pending.ed25519;
  if (!pending) throw new Error("the pending Ed25519 key could not be read back");
  const base = keyVersionOf(o.store);
  const api = createApiClient({ apiUrl: o.apiUrl, nodeId: o.nodeId, ed25519: keys.ed25519.privateKey, ...(o.fetch ? { fetch: o.fetch } : {}) });
  for (let version = base; version <= base + 2; version++) {
    try {
      const r = await api.post<{ keyVersion: number }>(KEYS_PATH, { publicKey: pending.publicKey, newKeyProof: rotationProof(pending, o.nodeId, version) });
      confirmEd25519(o.dir, pending.publicKey, o.passphrase);
      const keyVersion = Number.isSafeInteger(r?.keyVersion) ? r.keyVersion : version + 1;
      o.store.setMeta("key_version", String(keyVersion));
      return { publicKey: pending.publicKey, keyVersion };
    } catch (e) {
      if (!(e instanceof ApiError)) throw e;
      if (e.status === 401) {
        const got = await recoverPendingKey(o, pending);
        if (got) return { publicKey: got.publicKey, keyVersion: keyVersionOf(o.store) };
        throw new Failure("the API refuses both the node's current and its pending Ed25519 key. Is this node registered with this API? Register it again (ar node register) with a new setup code.");
      }
      if (e.status === 400 && e.code === "invalid_proof" && version < base + 2) continue;
      if (e.status === 0) throw new Failure(`the API's answer was not received (${e.code}). The new key is kept as pending: run "ar keys rotate" again to finish.`);
      throw e;
    }
  }
  throw new Failure("the API did not accept the rotation proof for any key version");
}

async function keysRotate(ctx: Ctx, args: string[]): Promise<number> {
  parse(args, {}, 0);
  const cfg = loadConfig(ctx.env);
  const store = openStore(ctx.dir);
  try {
    const nodeId = store.getMeta("node_id");
    if (!nodeId) throw new Failure('this node is not registered yet: run "ar node register" first');
    const r = await rotateApiKey({
      dir: ctx.dir, passphrase: cfg.NODE_KEY_PASSPHRASE, apiUrl: cfg.API_URL, nodeId, store, fetch: ctx.fetch, log: logTo(ctx),
    });
    ctx.out(`rotated the Ed25519 key: ${r.publicKey} (key version ${r.keyVersion})`);
    ctx.out('A node that is running keeps the old key in memory: restart it ("docker restart ar-node") so it signs with the new key.');
    return 0;
  } finally {
    store.close();
  }
}

// ---------------------------------------------------------------- journal (Task 15B)

/** a journal file is at most this large (about two million entries) */
const MAX_JOURNAL_BYTES = 512 * 1024 * 1024;

function journalLock(ctx: Ctx, what: string): DataDirLock {
  try {
    return acquireDataDirLock(ctx.dir, { instanceId: newInstanceId() });
  } catch (e) {
    if (e instanceof DataDirLockedError) throw new Failure(`${e.message} Stop the node before "ar journal ${what}".`);
    throw e;
  }
}
function journalSigner(ctx: Ctx) {
  try {
    return publicKeys(ctx.dir).signerAddress;
  } catch {
    throw new Failure(`no node keys in ${ctx.dir}: the journal belongs to the node's signer (copy the node's key files here first)`);
  }
}
function journalNetwork(ctx: Ctx): JournalNetwork | null {
  const d = localDeployment(ctx.dir, ctx.env.DEPLOYMENT_FILE?.trim() || undefined);
  return d ? { chainId: d.chainId, faultVerifier: d.contracts.FaultVerifier } : null;
}

function journalExport(ctx: Ctx, args: string[]): number {
  const v = parse(args, { out: { type: "string" } }, 0);
  const lock = journalLock(ctx, "export");
  try {
    const signer = journalSigner(ctx);
    const net = journalNetwork(ctx);
    if (!net) throw new Failure(`no deployment for this node (DEPLOYMENT_FILE, or deployment.json in ${ctx.dir}, written when the node first starts): the journal's network is unknown`);
    const store = openStore(ctx.dir);
    let text: string;
    let count: number;
    let floor: string;
    try {
      const recorded = store.getMeta(JOURNAL_NETWORK_META);
      if (recorded !== null && recorded !== networkId(net)) throw new Failure("the journal here was imported for another network than this node's deployment");
      const file = exportJournal(store, signer, net);
      text = `${JSON.stringify(file, null, 2)}\n`;
      count = file.entries.length;
      floor = file.metadata.floorEpoch;
    } finally {
      store.close();
    }
    if (typeof v.out !== "string") {
      ctx.out(text.trimEnd());
      return 0;
    }
    let fd: number;
    try {
      fd = openSync(v.out, "wx", 0o600);
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code === "EEXIST") throw new Failure(`${v.out} exists: refusing to overwrite it`);
      throw e;
    }
    try {
      writeSync(fd, text);
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    ctx.out(`exported the signing journal of ${signer}: ${count} entries, floor epoch ${floor}, to ${v.out}`);
    return 0;
  } finally {
    lock.release();
  }
}

function journalImport(ctx: Ctx, args: string[]): number {
  const v = parse(args, { in: { type: "string" } }, 0);
  if (typeof v.in !== "string" || v.in.trim() === "") throw new UsageError("usage: ar journal import --in <file>");
  if (statSync(v.in).size > MAX_JOURNAL_BYTES) throw new Failure(`${v.in} is larger than ${MAX_JOURNAL_BYTES} bytes`);
  let raw: unknown;
  try {
    raw = JSON.parse(readFileSync(v.in, "utf8"));
  } catch {
    throw new Failure(`${v.in} is not a JSON journal file`);
  }
  const lock = journalLock(ctx, "import");
  try {
    const signer = journalSigner(ctx);
    const network = journalNetwork(ctx);
    const store = openStore(ctx.dir);
    try {
      const r = importJournal(store, raw, { signer, network });
      ctx.out(`imported the signing journal of ${signer}: ${r.added} entries added, ${r.same} already present`);
      const nodeId = store.getMeta("node_id");
      if (r.node === "restored") ctx.out(`restored node id ${nodeId} (key version ${store.getMeta("key_version")}): this data dir now runs as that node; never start the old host again`);
      if (r.node === "other") ctx.err(`warning: the file is from another node id than this data dir's (${nodeId}); the node id here was kept`);
      if (r.node === "none" && nodeId === null) ctx.err('warning: the file holds no node id and this data dir has none: run "ar node register" (or export again with a newer node) before starting');
    } finally {
      store.close();
    }
    return 0;
  } finally {
    lock.release();
  }
}

// ---------------------------------------------------------------- node register

/** The text both node keys sign at registration (apps/api network/nodes.ts nodeSignerMessage; fixed by the protocol). */
export const registrationMessage = (code: string, publicKey: string) => `agentregistry node signer\ncode:${createHash("sha256").update(code).digest("hex")}\ned25519:${publicKey}`;

async function nodeRegister(ctx: Ctx, args: string[]): Promise<number> {
  const v = parse(args, { role: { type: "string" }, region: { type: "string" }, code: { type: "string" }, api: { type: "string" }, "public-url": { type: "string" } }, 0);
  const str = (x: unknown) => (typeof x === "string" && x.trim() !== "" ? x.trim() : undefined);
  const role = str(v.role) ?? ctx.env.ROLE?.trim() ?? ctx.env.MODE?.trim();
  const region = str(v.region) ?? ctx.env.REGION?.trim();
  const code = str(v.code);
  const api = str(v.api) ?? ctx.env.API?.trim() ?? ctx.env.API_URL?.trim();
  const publicUrl = str(v["public-url"]) ?? ctx.env.PUBLIC_URL?.trim();
  if (role !== "resolver" && role !== "watcher") throw new UsageError("--role must be resolver or watcher");
  if (!region || !SLUG.test(region)) throw new UsageError("--region is required (lowercase letters, digits, dashes)");
  if (!code || !CODE.test(code)) throw new UsageError("--code must look like AR-XXXX-XXXX-XXXX");
  if (!api) throw new UsageError("--api is required (the API's address)");
  platformUrl(ctx.env, api);
  const log = logTo(ctx);
  const keys = loadKeys(ctx.dir, passphraseOf(ctx.env), log);

  // Both keys prove possession by signing the same bytes, bound to this registration's code (by its hash) and to the Ed25519 key.
  const message = registrationMessage(code, keys.ed25519.publicKey);
  const body = {
    code,
    publicKey: keys.ed25519.publicKey,
    version: NODE_VERSION,
    signerAddress: keys.signer.address,
    signerProof: await keys.signer.account.signMessage({ message }),
    ed25519Proof: sign(null, Buffer.from(message, "utf8"), keys.ed25519.privateKey).toString("base64url"),
    ...(publicUrl ? { publicUrl } : {}),
  };

  let res: Response;
  try {
    res = await ctx.fetch(requestTarget(api, REGISTER_PATH).url, {
      method: "POST", headers: { "content-type": "application/json", accept: "application/json" }, body: JSON.stringify(body), redirect: "manual", signal: AbortSignal.timeout(30_000),
    });
  } catch {
    throw new Failure("the API could not be reached; check --api and the network");
  }
  let json: { nodeId?: unknown; kind?: unknown; region?: unknown; error?: unknown; message?: unknown } = {};
  try {
    json = JSON.parse(new TextDecoder().decode(await readCapped(res, 1024 * 1024))) ?? {};
  } catch {
    /* not JSON */
  }
  if (res.status >= 300 && res.status < 400) throw new Failure("the API answered with a redirect; check --api");
  if (!res.ok) {
    const reason = typeof json.error === "string" ? json.error : `http_${res.status}`;
    throw new Failure(`registration refused (${reason}): ${typeof json.message === "string" ? json.message : `the API answered ${res.status}`}`);
  }
  if (typeof json.nodeId !== "string" || !UUID.test(json.nodeId)) throw new Failure("the API's answer holds no node id");

  const store = openStore(ctx.dir);
  try {
    if (store.getMeta("node_id") !== json.nodeId) store.setMeta("key_version", "1");
    store.setMeta("node_id", json.nodeId);
  } finally {
    store.close();
  }
  ctx.out(`registered node ${json.nodeId} (${String(json.kind)}, ${String(json.region)})`);
  ctx.out(`signer address: ${keys.signer.address}`);
  if (json.kind !== role) ctx.err(`warning: the setup code is for a ${String(json.kind)}, not a ${role}`);
  return 0;
}

// ---------------------------------------------------------------- node join (MVP open testnet)

async function nodeJoin(ctx: Ctx, args: string[]): Promise<number> {
  const v = parse(args, { hub: { type: "string" }, token: { type: "string" }, endpoint: { type: "string" }, label: { type: "string" } }, 0);
  const str = (x: unknown) => (typeof x === "string" && x.trim() !== "" ? x.trim() : undefined);
  const hub = str(v.hub) ?? ctx.env.API?.trim() ?? ctx.env.API_URL?.trim();
  let envToken: string | undefined;
  try { envToken = joinTokenFromEnv(ctx.env); } catch (e) { throw new UsageError((e as Error).message); }
  const token = str(v.token) ?? envToken;
  const endpoint = str(v.endpoint) ?? ctx.env.PUBLIC_URL?.trim();
  const label = str(v.label) ?? ctx.env.NODE_LABEL?.trim();
  if (!hub) throw new UsageError("--hub is required (the hub's address)");
  if (!token || !JOIN_TOKEN.test(token)) throw new UsageError("--token must be a join token from the console (arj_ followed by 43 characters)");
  if (!endpoint) throw new UsageError("--endpoint is required (the public https address clients reach this node at)");
  if (!label) throw new UsageError("--label is required (a short name for this node)");
  platformUrl(ctx.env, hub);
  let r;
  try {
    r = await joinHub({ dir: ctx.dir, passphrase: passphraseOf(ctx.env), hub, token, endpoint, label, imageVersion: nodeImageVersion(ctx.env), fetch: ctx.fetch, log: logTo(ctx) });
  } catch (e) {
    if (e instanceof JoinError) throw new Failure(e.message.split(token).join("<token>"));
    throw e;
  }
  if (r.already) {
    ctx.out(`already joined as node ${r.nodeId} (this data directory has a node id: nothing sent)`);
    return 0;
  }
  ctx.out(`joined node ${r.nodeId}${r.label ? ` (${r.label})` : ""}`);
  if (r.signerAddress) ctx.out(`signer address: ${r.signerAddress}`);
  ctx.out('start the node with "ar serve": it sends a heartbeat every minute and shows up online in the public list.');
  return 0;
}

// ---------------------------------------------------------------- stake (MVP A5: testnet only)

async function nodeStake(ctx: Ctx, args: string[]): Promise<number> {
  const v = parse(args, { amount: { type: "string" }, yes: { type: "boolean" } }, 0);
  const rawChain = ctx.env.CHAIN_ID?.trim();
  const chainId = rawChain && /^[0-9]{1,15}$/.test(rawChain) ? Number(rawChain) : undefined;
  // the chain is refused before the RPC or the key is touched
  const why = stakeChainError(chainId);
  if (why) throw new Failure(why);
  const rpcUrl = ctx.env.CHAIN_RPC_URL?.trim() || ctx.env.RPC_URL?.trim();
  if (!rpcUrl) throw new UsageError("CHAIN_RPC_URL is required (the chain's JSON-RPC address)");
  platformUrl(ctx.env, rpcUrl);
  const d = localDeployment(ctx.dir, ctx.env.DEPLOYMENT_FILE?.trim() || undefined);
  if (!d) throw new Failure(`no deployment for this node (DEPLOYMENT_FILE, or deployment.json in ${ctx.dir}, written when the node first starts)`);
  if (d.chainId !== chainId) throw new Failure(`the node's deployment is for chain ${d.chainId}, CHAIN_ID is ${chainId}`);
  // P7: on a real-SGTX deployment the token is transfer-gated until the TGE: Synergetics' Community Safe posts the operator's
  // stake (stakeFor) after KYC and sanctions clearance; the operator wallet cannot buy or receive SGTX to stake itself
  if (d.contracts.SGTX) throw new Failure("this network stakes the real SGTX: before the TGE your stake is sponsored by Synergetics after KYC (the Community Safe posts it), so there is nothing to stake from this node. ar node stake stakes the open testnet's test SGTX only");
  try {
    const key = operatorKey(ctx.env);
    const client = stakeClient(rpcUrl, chainId!);
    // the node's signer, bound to the operator after the stake; none when DATA_DIR holds no node keys (run it on the node)
    let signer: Address | undefined;
    try { signer = publicKeys(ctx.dir).signerAddress; } catch { signer = undefined; }
    const plan = await planStake({ client, chainId: chainId!, staking: d.contracts.OperatorStaking, testToken: d.contracts.TestSGTX, key, signer, amount: typeof v.amount === "string" ? v.amount : undefined });
    const fmt = (x: bigint) => `${(Number(x) / 10 ** plan.decimals).toLocaleString("en-US", { maximumFractionDigits: 6 })} tSGTX`;
    ctx.out(`operator wallet ${plan.operator} on chain ${plan.chainId}: staked ${fmt(plan.staked)}, minimum ${fmt(plan.minimum)}, balance ${fmt(plan.balance)}`);
    if (plan.signer) ctx.out(`node signer ${plan.signer.address}: ${plan.signer.bound ? "bound to this wallet" : "not bound yet"}`);
    else ctx.out(`no node keys in ${ctx.dir}: run this on the node (docker compose exec node ar node stake) to also bind its signer`);
    if (plan.txs.length === 0) {
      ctx.out(`already staked at least the minimum${plan.signer ? " and the node's signer is bound" : ""}: nothing to send. Link this wallet to the node in the console so it shows as staked.`);
      return 0;
    }
    for (const [i, tx] of plan.txs.entries()) ctx.out(`tx ${i + 1}: ${tx.description}
  from ${plan.operator}
  to   ${tx.to}
  data ${tx.data}`);
    if (v.yes !== true) {
      ctx.out("dry run: nothing was sent. Run again with --yes to send these transactions.");
      return 0;
    }
    const hashes = await sendStake({ client, rpcUrl, key, plan });
    for (const h of hashes) ctx.out(`sent ${h}`);
    ctx.out(`${plan.amount > 0n ? "staked" : "stake unchanged"}${plan.signer && !plan.signer.bound ? ", and the node's signer is bound" : ""}. The node shows as staked once the hub indexes the stake (a few minutes), and active while it is online. Link this wallet to the node in the console if you have not.`);
    return 0;
  } catch (e) {
    if (e instanceof StakeError) throw new Failure(e.message);
    throw e;
  }
}

// ---------------------------------------------------------------- stake status, earnings, payout status (P7b-10)

/** The API's operator economics view (GET /api/v1/economics/operators/:address; amounts in base units or micro-USD). */
export interface OperatorEconomicsView {
  operator: string;
  kind: string;
  stake: {
    own: string; unbondingOwn: string; unbondingOwnEndsAt: number; earned: string; unbondingEarned: string; unbondingEarnedEndsAt: number;
    unvested: string; vested: string; vestEnd: number; credit: string; lent: string; delegated: string;
    value: string; required: string; requiredUsd6: string; stakePrice8: string; stakePriceSetAt: number; price8: string | null; active: boolean; inPriceGrace: boolean;
  };
  earnings: {
    paidThisMonthUsd6: string; filledStake: string;
    vesting: { unvested: string; vested: string; vestEnd: number };
    periods: { seq: string; period: string | null; from: number; to: number; status: string; amount: string }[];
    held: { reason: string; amount: string; fromSeq: string }[];
  };
  payout: { address: string; status: string; onchain: { holder: boolean; cleared: boolean }; sanctionsCheckedAt: string | null; decidedAt: string | null };
}

const OPERATOR = /^0x[0-9a-fA-F]{40}$/;
const sgtx = (base: string) => `${formatTokenAmount(BigInt(base))} SGTX`;
const usd = (usd6: string | bigint) => `$${formatUsd6(BigInt(usd6))}`;
const price = (price8: string) => `$${(Number(price8) / 1e8).toFixed(4)}`;
const day = (unix: number) => (unix > 0 ? new Date(unix * 1000).toISOString().slice(0, 10) : "-");
const HELD_REASON: Record<string, string> = { uncleared: "waiting for payout clearance", cap: "over the 30-day earnings-to-stake limit" };

/**
 * `ar stake status`, `ar earnings` and `ar payout status`: read the operator's public economics view from the API (no key
 * needed). The operator is --operator, else OPERATOR_ADDRESS (the operator wallet linked to the node, not its signer).
 */
async function economicsCommand(ctx: Ctx, what: "stake" | "earnings" | "payout", args: string[]): Promise<number> {
  const v = parse(args, { operator: { type: "string" }, api: { type: "string" }, json: { type: "boolean" } }, 0);
  const operator = (typeof v.operator === "string" ? v.operator : ctx.env.OPERATOR_ADDRESS ?? "").trim();
  if (!OPERATOR.test(operator)) throw new UsageError("--operator <0x address> is required (or OPERATOR_ADDRESS): the operator wallet linked to this node");
  const api = (typeof v.api === "string" ? v.api : ctx.env.API_URL ?? ctx.env.API ?? "").trim();
  if (!api) throw new UsageError("--api is required (or API_URL): the API's address");
  platformUrl(ctx.env, api);
  let e: OperatorEconomicsView;
  try {
    e = await getPublic<OperatorEconomicsView>(api, `/api/v1/economics/operators/${operator.toLowerCase()}`, { fetch: ctx.fetch });
  } catch (err) {
    if (err instanceof ApiError) {
      if (err.code === "economics_unavailable") throw new Failure("this network has no SGTX economics (the open testnet's test SGTX: use ar node stake)");
      throw new Failure(`the API refused (${err.code}): ${err.message}`);
    }
    throw err;
  }
  if (v.json === true) {
    ctx.out(JSON.stringify(what === "stake" ? { operator: e.operator, kind: e.kind, stake: e.stake } : what === "earnings" ? { operator: e.operator, earnings: e.earnings } : e.payout, null, 2));
    return 0;
  }
  const s = e.stake;
  if (what === "stake") {
    ctx.out(`operator ${e.operator} (${e.kind}): ${s.active ? "active" : "not active"}`);
    ctx.out(`  stake value      ${sgtx(s.value)}`);
    ctx.out(`  required         ${sgtx(s.required)} (${usd(s.requiredUsd6)} at the stake price ${price(s.stakePrice8)}, set ${day(s.stakePriceSetAt)})`);
    if (BigInt(s.value) < BigInt(s.required)) {
      const short = BigInt(s.required) - BigInt(s.value);
      ctx.out(`  short by         ${sgtx(short.toString())}${s.inPriceGrace ? " (still active: the stake price changed recently, price grace; top up before it ends)" : ""}`);
    }
    if (s.price8) ctx.out(`  30-day price     ${price(s.price8)}`);
    ctx.out("  components");
    ctx.out(`    own            ${sgtx(s.own)}`);
    ctx.out(`    earned         ${sgtx(s.earned)}`);
    ctx.out(`    vesting        ${sgtx(s.unvested)} (until ${day(s.vestEnd)}; ${sgtx(s.vested)} vested, claimable)`);
    if (BigInt(s.credit) > 0n) ctx.out(`    trial credit   ${sgtx(s.credit)}`);
    if (BigInt(s.lent) > 0n) ctx.out(`    Stake Assist   ${sgtx(s.lent)}`);
    if (BigInt(s.delegated) > 0n) ctx.out(`    delegated      ${sgtx(s.delegated)}`);
    if (BigInt(s.unbondingOwn) > 0n) ctx.out(`    unbonding own  ${sgtx(s.unbondingOwn)} (until ${day(s.unbondingOwnEndsAt)})`);
    if (BigInt(s.unbondingEarned) > 0n) ctx.out(`    unbonding earned ${sgtx(s.unbondingEarned)} (until ${day(s.unbondingEarnedEndsAt)})`);
    return 0;
  }
  if (what === "earnings") {
    const r = e.earnings;
    ctx.out(`operator ${e.operator} earnings`);
    ctx.out(`  paid this month  ${usd(r.paidThisMonthUsd6)} (the running-cost slice; the rest fills the stake)`);
    ctx.out(`  filled stake     ${sgtx(r.filledStake)}`);
    ctx.out(`  vesting          ${sgtx(r.vesting.unvested)} until ${day(r.vesting.vestEnd)}; vested ${sgtx(r.vesting.vested)}`);
    if (r.held.length) {
      ctx.out("  held");
      for (const h of r.held) ctx.out(`    ${sgtx(h.amount)} from period ${h.fromSeq}: ${HELD_REASON[h.reason] ?? h.reason}`);
    }
    if (!r.periods.length) ctx.out("  no Work Pool periods yet");
    else {
      ctx.out("  periods");
      for (const p of r.periods) ctx.out(`    #${p.seq}  ${day(p.from)} to ${day(p.to)}  ${sgtx(p.amount)}  ${p.status}`);
    }
    return 0;
  }
  const p = e.payout;
  ctx.out(`payout address ${p.address}: ${p.status}`);
  ctx.out(`  on chain: ${p.onchain.cleared ? "cleared" : "not cleared"}${p.onchain.holder ? ", allowed to hold SGTX" : ""}`);
  if (p.sanctionsCheckedAt) ctx.out(`  sanctions screened ${p.sanctionsCheckedAt.slice(0, 10)}`);
  if (p.decidedAt) ctx.out(`  decided ${p.decidedAt.slice(0, 10)}`);
  if (p.status !== "cleared") ctx.out("  Work Pool earnings are held until the address is cleared, then paid in the first period after it.");
  return 0;
}

// ---------------------------------------------------------------- agent (MVP A3: the agents this node hosts)

const ID = /^[a-z0-9-]{1,60}$/;

/**
 * Agents are stored in the node's own store (works with the node running or stopped) and signed with the node key; each change
 * is pushed to the hub at once when the hub is reachable, otherwise it stays `pending` and the running node pushes it (retrying
 * with backoff). The exit code is 0 when the agent was saved, even if the push failed: the status line says what happened.
 */
async function agentCommand(ctx: Ctx, args: string[]): Promise<number> {
  const [sub, ...more] = args;
  const USAGE_AGENT = "usage: ar agent add --name <name> --url <https url> [--description <text>] [--capabilities a,b] | ar agent list [--json] | ar agent update <id> [...] | ar agent rm <id>";
  if (sub !== "add" && sub !== "list" && sub !== "update" && sub !== "rm") throw new UsageError(USAGE_AGENT);
  const v = parse(more, { name: { type: "string" }, url: { type: "string" }, description: { type: "string" }, capabilities: { type: "string" }, json: { type: "boolean" } }, sub === "update" || sub === "rm" ? 1 : 0);
  const str = (x: unknown) => (typeof x === "string" ? x : undefined);
  const store = openStore(ctx.dir);
  try {
    const nodeId = store.getMeta("node_id");
    if (!nodeId) throw new Failure('this node has not joined a hub yet: run "ar node join" first');
    const hub = ctx.env.API_URL?.trim() || ctx.env.API?.trim() || undefined;
    if (hub) platformUrl(ctx.env, hub);
    const show = (a: AgentView) => `${a.id}  ${a.status}  ${a.name}  ${a.url}${a.error ? `
    ${a.error}` : ""}`;
    if (sub === "list") {
      const list = createHostedService({ store, creds: () => null, key: () => { throw new Failure("no key"); }, allowHttp: false }).list();
      if (v.json === true) ctx.out(JSON.stringify({ agents: list }, null, 2));
      else if (!list.length) ctx.out('no agents yet: add one with "ar agent add --name <name> --url <https url>"');
      else for (const a of list) ctx.out(show(a));
      return 0;
    }
    const id = (more.find((x) => !x.startsWith("-")) ?? "").trim();
    if ((sub === "update" || sub === "rm") && !ID.test(id)) throw new UsageError(USAGE_AGENT);
    const keys = loadKeys(ctx.dir, passphraseOf(ctx.env), logTo(ctx));
    let creds: RegistryCreds | null = loadRegistry(ctx.dir);
    const refresh = async (): Promise<RegistryCreds> => {
      if (!hub) throw new Failure("the hub's address is not set (API_URL): cannot fetch the registry credentials");
      return (creds = await fetchRegistry({ dir: ctx.dir, apiUrl: hub, nodeId, ed25519: keys.ed25519.privateKey, fetch: ctx.fetch }));
    };
    if (!creds && sub !== "rm") {
      try { await refresh(); } catch (e) { throw new Failure(`this node's registry credentials could not be fetched from the hub: ${redactUrls((e as Error).message)}`); }
    }
    const service = createHostedService({ store, creds: () => creds, key: () => keys.ed25519.privateKey, allowHttp: ctx.env.NODE_ALLOW_HTTP?.trim() === "true" });
    let agent: AgentView;
    try {
      if (sub === "add") agent = await service.add({ name: str(v.name), url: str(v.url), description: str(v.description), capabilities: str(v.capabilities) });
      else if (sub === "update") agent = await service.update(id, { name: str(v.name), url: str(v.url), description: str(v.description), capabilities: str(v.capabilities) });
      else agent = service.remove(id);
    } catch (e) {
      if (e instanceof HostedError) throw new Failure(`${e.message}${e.fields ? ` (${Object.keys(e.fields).join(", ")})` : ""}`);
      throw e;
    }
    // push now (the running node would within seconds); a failure leaves the agent saved and pending
    let note = "";
    if (hub && creds) {
      const r = await syncHosted({ store, creds, apiUrl: hub, fetch: ctx.fetch, force: true, refreshCreds: refresh });
      if (r.status === "failed") note = `saved here, not on the hub yet: ${r.error}. The running node retries; "ar agent list" shows the status.`;
    } else if (!hub) note = "saved here; set API_URL (or run the node) to push it to the hub.";
    if (sub === "rm") ctx.out(`removed ${agent.id}${note ? ` (${note})` : ""}`);
    else {
      const now = service.get(agent.id) ?? agent;
      ctx.out(`${sub === "add" ? "added" : "updated"} ${show(now)}`);
      ctx.out(`did: ${now.did}`);
      if (note) ctx.err(note);
    }
    return 0;
  } finally {
    store.close();
  }
}
