import { realpathSync } from "node:fs";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { fileURLToPath } from "node:url";
import { createPublicClient, createWalletClient, getAddress, http, type Address, type Hex, type PrivateKeyAccount, type PublicClient } from "viem";
import { safeFetch, type SafeFetch } from "@ar/api/safe-fetch";
import { FaultVerifierAbi, OperatorStakingAbi, createChainClients, parsePrivateKeySafe } from "@ar/chain";
import { ApiError, createApiClient, type ApiClient } from "./api-client.js";
import { recoverPendingKey, runCli, syncedEpochOf } from "./cli.js";
import { loadConfig, type NodeConfig } from "./config.js";
import { pinDeployment, type PinnedDeployment } from "./deployment.js";
import { createHeartbeatBackoff } from "./heartbeat-pause.js";
import { createHostedService, fetchRegistry, loadRegistry, registryExists, syncHosted, type HostedService, type RegistryCreds, type SyncReport } from "./hosted.js";
import { JoinError, joinHub, joinTokenFromEnv } from "./join.js";
import { LOCAL_API_DEFAULT_PORT, localApiToken, startLocalApi, type LocalApi } from "./local-api.js";
import { loadKeys, type NodeKeys } from "./keys.js";
import { createSigningGate, newInstanceId, type SigningGate } from "./instance.js";
import { acquireDataDirLock } from "./lock.js";
import { createLogger, redactUrls, type Logger } from "./log.js";
import { dataDirOf, withNodeEnv } from "./node-env.js";
import { createOperatorLookup } from "./operator.js";
import { openStore, type NodeStore } from "./store.js";
import { createAnswerSigner, type AnswerSigner } from "./resolver/answer.js";
import { JOURNAL_NETWORK_META, createSigningJournal, networkId, type SigningJournal } from "./resolver/journal.js";
import { indexOf, statsOf, type IndexStats } from "./resolver/search.js";
import { createLookupHandler } from "./resolver/lookup.js";
import { createResolverHandler } from "./resolver/server.js";
import { SyncPausedError, createSyncContext, dropEpoch, recheckInvalidation, syncOnce, type SyncResult } from "./sync/sync.js";
import { installFastKeccak, type VerifiedState } from "./sync/trees.js";
import { UPGRADE_COMMAND, createUpdateWatch, readUpdate, type UpdateNotice } from "./update-notice.js";
import { NODE_PROTOCOL_VERSION, NODE_VERSION, nodeImageVersion } from "./version.js";
import { createWatcher, type Watcher } from "./watcher/watcher.js";

/**
 * The node process (P4 Task 9B): `startNode` loads the settings and keys, opens the store, pins and checks the deployment on
 * chain, serves GET /health and GET /metrics, and posts a signed heartbeat every minute. It installs hash-wasm's keccak for
 * its trees and runs the verified sync (Task 10, sync/sync.ts) at start and every minute; `verified()` is the epoch it
 * serves. In resolver mode (Task 11) it serves GET /v1/resolve and GET /v1/search (resolver/server.ts) and signs answers only
 * through the guard sequence of resolver/answer.ts; every 30 s it re-reads RootAnchor.isInvalidated of the served epoch and
 * drops an invalidated epoch at once (sync.ts recheckInvalidation, any mode). In watcher mode (Task 15) it samples the
 * resolver set, challenges provable faults on FaultVerifier and reports samples (watcher/watcher.ts); the challenger is
 * CHALLENGER_KEY (optional, parsed with parsePrivateKeySafe: an error names the variable only, never the value) or else the
 * watcher's signer. Fault credit (P4-R30) needs the challenger to be the watcher's operator or its signer: another key
 * is warned about at start. More watcher work (Task 16) plugs in through the hooks returned here: `state` (epoch, root,
 * refused epochs, chain status), `metrics` (answers, refusals, build time), `verified`, `addHandler` (more HTTP routes)
 * and `store`.
 *
 * Double-sign protection (Task 15B, ruling P4-R-DS): the process holds DATA_DIR/node.lock (lock.ts: two processes never
 * share a data dir), draws a random instance id that every heartbeat carries, and signs answers only through the signing
 * gate (instance.ts: the doppelganger wait at start, DOPPELGANGER_WAIT_INTERVALS; stop at once when the API reports another
 * live instance) and the signing journal (resolver/journal.ts: journalled durably before the signature, a conflicting
 * answer refused). After every sync the journal is pruned below served epoch − FaultVerifier.maxFaultAge. A journal
 * imported for another network (meta journal_network) stops the start. On stop the node sends a last heartbeat with
 * `stopping: true` (the API forgets this instance at once) and releases the lock.
 *
 * /health: { mode, version, epoch, root, syncedAt, chainOk, operator, signer, refusedEpochs, signing, journal }
 *   epoch and each refused epoch are decimal strings (uint256-lossless), null until the sync has produced one;
 *   root is the verified root of that epoch; syncedAt an ISO time; chainOk whether the last chain probe (every heartbeat,
 *   and the operator lookup) succeeded; signer the node's EVM signer (EIP-55); operator the address OperatorStaking binds
 *   to that signer, or "unbound" while registerSigner has not been called for it. signing: { state (holding | signing |
 *   duplicate), held, duplicateInstance, otherInstance (the other instance's short id or null), instance (this process's
 *   short id) }; journal: { entries, refusedConflicts, floorEpoch (decimal string) }.
 *   update (a newer node version is out: update-notice.ts, or null; upgradeRequired: the hub refuses this version, or null).
 * /metrics: Prometheus text: ar_sync_epoch, ar_sync_lag_seconds, ar_answers_total{result}, ar_refused_total{reason},
 *   ar_build_seconds, ar_journal_entries, ar_sign_refused_conflict_total, ar_duplicate_instance (0/1), ar_signing_held (0/1),
 *   and (resolver mode) ar_search_index_tokens, ar_search_index_entries, ar_search_overflow_leaves.
 *   Unknown values (not synced or indexed yet) print as NaN.
 * Heartbeat: POST /api/v1/nodes/heartbeat {version, syncedEpoch, publicUrl?, instanceId} signed by the Ed25519 key; the
 * answer's duplicateInstance / otherInstance feed the signing gate. syncedEpoch is the
 * verified epoch the node holds (0 before the first sync, and 0 after the served epoch was dropped as invalidated until the
 * next one is accepted). A certified node must not change its URL: the API answers 409
 * recertification_required, which is logged as an error (the node keeps running and beating). A 401 with a pending Ed25519
 * key (a rotation whose answer was lost) makes the node try the pending key and confirm it. A 403 only the operator or
 * support can lift (suspended: e.g. its operator was rejected or revoked) pauses the heartbeat for 15 minutes, as it
 * pauses sync (heartbeat-pause.ts): one warning when the pause begins, debug lines while it is on, nothing sent meanwhile.
 */

export { NODE_VERSION };

const MAX_REFUSED = 100;
const LABEL_VALUE = /^[a-z0-9_.:-]{1,64}$/;
const MAX_LABEL_VALUES = 64;
const HEARTBEAT_MS = 60_000;
/** the upgrade notice is logged at most this often (and again when the hub's minimum changes) */
const UPGRADE_LOG_EVERY_MS = 10 * 60_000;
/** the hub's 426 NODE_UPGRADE_REQUIRED answer to a heartbeat */
export interface UpgradeNotice { minVersion: string; current: string; upgradeCommand: string }
const INVALIDATION_CHECK_MS = 30_000;

/** The node's sync and health state. Tasks 10 and 11 fill it; /health and the heartbeat read it. */
export class NodeState {
  epoch: bigint | null = null;
  root: Hex | null = null;
  syncedAt: Date | null = null;
  chainOk = false;
  lastHeartbeat: { at: Date; ok: boolean; error?: string } | null = null;
  /** Launch L4b: the hub answered 426 NODE_UPGRADE_REQUIRED to the last heartbeat (null: it did not) */
  upgradeRequired: UpgradeNotice | null = null;
  /** a newer node version is out, as the hub's last answer said (update-notice.ts); null: this node is current. Kept while the hub does not answer. */
  update: UpdateNotice | null = null;
  /** the served epoch was dropped and no epoch has been accepted since (the heartbeat then reports 0) */
  dropped = false;
  private refused: string[] = [];

  /** the verified epoch the node now holds */
  setSynced(o: { epoch: bigint; root: Hex; at?: Date }): void {
    this.epoch = o.epoch;
    this.root = o.root;
    this.syncedAt = o.at ?? new Date();
    this.dropped = false;
  }
  /** the served epoch was dropped (invalidated on chain): no verified epoch is held until the next one is accepted */
  dropSynced(epoch: bigint): void {
    if (this.epoch !== epoch) return;
    this.epoch = null;
    this.root = null;
    this.dropped = true;
  }
  setChainOk(ok: boolean): void {
    this.chainOk = ok;
  }
  /** an epoch the node refused to accept (failed verification); the last MAX_REFUSED are kept */
  refuseEpoch(epoch: bigint | string): void {
    const e = epoch.toString();
    this.refused = [...this.refused.filter((x) => x !== e), e].slice(-MAX_REFUSED);
  }
  /** the epoch verified after all (a later attempt) */
  unrefuseEpoch(epoch: bigint | string): void {
    const e = epoch.toString();
    this.refused = this.refused.filter((x) => x !== e);
  }
  snapshot() {
    return { epoch: this.epoch, root: this.root, syncedAt: this.syncedAt, chainOk: this.chainOk, refusedEpochs: [...this.refused], lastHeartbeat: this.lastHeartbeat, upgradeRequired: this.upgradeRequired, update: this.update };
  }
}

/** Labelled counters and gauges for /metrics. Label values are validated (else "other") and capped, so no input grows it unboundedly. */
export class NodeMetrics {
  private answers = new Map<string, number>();
  private refusals = new Map<string, number>();
  private build: number | null = null;
  private index: IndexStats | null = null;
  private signing: (() => SigningStats) | null = null;

  private static bump(m: Map<string, number>, raw: string): void {
    let v = LABEL_VALUE.test(raw) ? raw : "other";
    if (!m.has(v) && m.size >= MAX_LABEL_VALUES) v = "other";
    m.set(v, (m.get(v) ?? 0) + 1);
  }
  /** one answer given; `result` is a short slug ("ok", "stale", …) */
  answered(result: string): void {
    NodeMetrics.bump(this.answers, result);
  }
  /** one request refused; `reason` is a short slug */
  refused(reason: string): void {
    NodeMetrics.bump(this.refusals, reason);
  }
  /** how long the last tree build took */
  buildSeconds(seconds: number): void {
    if (Number.isFinite(seconds) && seconds >= 0) this.build = seconds;
  }
  /** the sizes of the served epoch's search index (resolver mode) */
  searchIndex(stats: IndexStats): void {
    this.index = { ...stats };
  }
  /** Task 15B: where the journal and signing-gate figures come from (read at every render) */
  attachSigning(source: () => SigningStats): void {
    this.signing = source;
  }

  render(state: NodeState, now = Date.now()): string {
    const lines: string[] = [];
    const metric = (name: string, type: "gauge" | "counter", help: string, samples: string[]) => {
      lines.push(`# HELP ${name} ${help}`, `# TYPE ${name} ${type}`, ...samples);
    };
    const lag = state.syncedAt ? Math.max(0, (now - state.syncedAt.getTime()) / 1000) : null;
    metric("ar_sync_epoch", "gauge", "Newest verified epoch the node holds (NaN before the first sync).", [`ar_sync_epoch ${state.epoch === null ? "NaN" : state.epoch.toString()}`]);
    metric("ar_sync_lag_seconds", "gauge", "Seconds since the node last verified an epoch (NaN before the first sync).", [`ar_sync_lag_seconds ${lag === null ? "NaN" : lag.toFixed(3)}`]);
    metric("ar_answers_total", "counter", "Answers given, by result.", [...this.answers].map(([k, n]) => `ar_answers_total{result="${k}"} ${n}`));
    metric("ar_refused_total", "counter", "Requests refused, by reason.", [...this.refusals].map(([k, n]) => `ar_refused_total{reason="${k}"} ${n}`));
    metric("ar_build_seconds", "gauge", "Duration of the last tree build in seconds (NaN before the first build).", [`ar_build_seconds ${this.build === null ? "NaN" : this.build}`]);
    const sg = this.signing?.() ?? null;
    const num = (v: number | boolean | undefined) => (v === undefined ? "NaN" : String(Number(v)));
    metric("ar_journal_entries", "gauge", "Answers in the signing journal of the node's signer.", [`ar_journal_entries ${num(sg?.journalEntries)}`]);
    metric("ar_sign_refused_conflict_total", "counter", "Answers refused because they conflict with the signing journal (SIGN REFUSED CONFLICT).", [`ar_sign_refused_conflict_total ${num(sg?.conflicts)}`]);
    metric("ar_duplicate_instance", "gauge", "1 while another live instance of this node (same keys) is reported, else 0.", [`ar_duplicate_instance ${num(sg?.duplicate)}`]);
    metric("ar_signing_held", "gauge", "1 while the node signs nothing (doppelganger wait, unconfirmed, duplicate), else 0.", [`ar_signing_held ${num(sg?.held)}`]);
    const ix = (k: keyof IndexStats) => (this.index === null ? "NaN" : String(this.index[k]));
    metric("ar_search_index_tokens", "gauge", "Distinct tokens in the search index of the last indexed epoch (NaN before the first index).", [`ar_search_index_tokens ${ix("tokens")}`]);
    metric("ar_search_index_entries", "gauge", "Token and trigram entries in the search index of the last indexed epoch (NaN before the first index).", [`ar_search_index_entries ${ix("entries")}`]);
    metric("ar_search_overflow_leaves", "gauge", "Searchable leaves matched by scanning instead of the index, last indexed epoch (NaN before the first index).", [`ar_search_overflow_leaves ${ix("overflow")}`]);
    return `${lines.join("\n")}\n`;
  }
}

export type RouteHandler = (req: IncomingMessage, res: ServerResponse) => boolean | Promise<boolean>;

/** the journal and signing-gate figures of /metrics (Task 15B) */
export interface SigningStats { journalEntries: number; conflicts: number; duplicate: boolean; held: boolean }

export interface StartNodeOptions {
  /** overrides MODE / ROLE */
  mode?: "resolver" | "watcher";
  /** overrides DATA_DIR */
  dataDir?: string;
  /** settings (default process.env); DATA_DIR/node.env fills in underneath */
  env?: Record<string, string | undefined>;
  /** listening port (default PORT; 0 = any free port) and interface (default 0.0.0.0) */
  port?: number;
  host?: string;
  /** milliseconds between heartbeats (default 60 000) */
  heartbeatMs?: number;
  /** how long the operator lookup is cached for /health (default 5 000 ms; 0 = every request reads the chain) */
  operatorCacheMs?: number;
  /** milliseconds between sync runs (default 60 000; 0 = no timer, only sync() runs it) */
  syncMs?: number;
  /** milliseconds between invalidation re-checks of the served epoch (default 30 000; 0 = no timer, only recheckInvalidation()) */
  invalidationCheckMs?: number;
  /** resolver: chain reads of the answer guards are cached per epoch at most this long (default 30 000 ms) */
  chainCacheMs?: number;
  /** resolver: requests per client per minute on /v1/resolve and /v1/search (default 600) */
  rateLimitPerMin?: number;
  /** resolver: overrides TRUSTED_PROXIES (the proxies whose X-Forwarded-For names the client; default none) */
  trustedProxies?: string[];
  /** MVP A3: ms between full re-pushes of the hosted agents to the hub (default 300 000) and between checks for changes still to push (default 10 000); 0 = no timer */
  hostedResyncMs?: number;
  hostedPollMs?: number;
  /** MVP A3: overrides LOCAL_API_PORT (0 = any free port) */
  localApiPort?: number;
  /** fetch for the signed API client (tests) */
  fetch?: typeof fetch;
  /** watcher: the safeFetch used for resolver endpoints (default @ar/api/safe-fetch; tests pass one with fixture hooks) */
  resolverFetch?: SafeFetch;
  /** watcher: ms between samples (default 60 000) and between evidence / retry / report runs (default 60 000); 0 = no timer */
  watcherSampleMs?: number;
  watcherReportMs?: number;
  /** watcher: ms between probe rounds (default 60 000); 0 = no timer */
  watcherProbeMs?: number;
  /** watcher: uniform randomness in [0, 1) for the sampler's picks (tests) */
  random?: () => number;
  /** watcher: receipt polling of the challenger's sender (default 1 000 ms) */
  receiptPollMs?: number;
  /** how long sync and the heartbeat pause after a 403 only the operator or support can lift (default 15 min; tests) */
  pauseMs?: number;
  log?: Logger;
}

export interface RunningNode {
  url: string;
  port: number;
  version: string;
  config: NodeConfig;
  nodeId: string;
  signer: Address;
  state: NodeState;
  metrics: NodeMetrics;
  store: NodeStore;
  deployment: PinnedDeployment;
  publicClient: PublicClient;
  /** runs one sync step now (never throws: a failure is logged and gives null); the timer does this every interval */
  sync(): Promise<SyncResult | null>;
  /** the verified epoch the node serves from (null before the first accepted epoch) */
  verified(): VerifiedState | null;
  /** resolver mode: the guarded answer signer behind /v1/resolve and /v1/search (null for a watcher) */
  resolver: AnswerSigner | null;
  /** watcher mode: sampling, fault challenges and reports (null for a resolver) */
  watcher: Watcher | null;
  /** Task 15B: this process's signing gate (instance id, doppelganger wait, duplicate state) */
  signing: SigningGate;
  /** Task 15B: the signing journal of the node's signer */
  journal: SigningJournal;
  /** re-reads RootAnchor.isInvalidated(served epoch) now and drops the epoch if so (true); the timer does this every 30 s */
  recheckInvalidation(): Promise<boolean>;
  /** posts one heartbeat now (never throws; sends nothing while a heartbeat pause is on); the running timer does this every interval */
  beat(): Promise<void>;
  /** adds a route handler, tried before the built-in routes; return true when the request was handled */
  addHandler(h: RouteHandler): void;
  /** MVP A3: the agents this node hosts in its hub registry (null for a node with no registry: not joined with a token) */
  hosted: HostedHandle | null;
  stop(): Promise<void>;
}

/** MVP A3: the hosted agents (hosted.ts): the service behind the local API, one push now, and the local API's address (null when it is off) */
export interface HostedHandle {
  service: HostedService;
  /** pushes every live agent and the pending tombstones now (never throws); `force` ignores a running backoff */
  sync(force?: boolean): Promise<SyncReport>;
  localApi: LocalApi | null;
}

const send = (res: ServerResponse, status: number, type: string, body: string, head = false) => {
  res.writeHead(status, { "content-type": type, "cache-control": "no-store", "content-length": Buffer.byteLength(body), "x-content-type-options": "nosniff" });
  res.end(head ? undefined : body);
};

export async function startNode(o: StartNodeOptions = {}): Promise<RunningNode> {
  const env = withNodeEnv({
    ...(o.env ?? process.env),
    ...(o.mode ? { MODE: o.mode, ROLE: undefined } : {}),
    ...(o.dataDir ? { DATA_DIR: o.dataDir } : {}),
  });
  const config = loadConfig(env);
  // MAIN-S1: parsed before anything else is read or dialled; the error names CHALLENGER_KEY only, never the value
  const rawChallenger = env.CHALLENGER_KEY?.trim();
  const challengerAccount: PrivateKeyAccount | null = rawChallenger ? parsePrivateKeySafe("CHALLENGER_KEY", rawChallenger) : null;
  const log = o.log ?? createLogger(config.LOG_LEVEL);
  if (challengerAccount && config.MODE !== "watcher") log.warn({}, "CHALLENGER_KEY is set but this node is a resolver: it is not used");
  // P4-R1: hash-wasm keccak for the trees (checked against @noble/hashes by setKeccakBackend); else the slower default
  if (!(await installFastKeccak())) log.warn({}, "hash-wasm keccak could not be installed: trees are built with the slower default keccak");
  const dir = dataDirOf({ DATA_DIR: config.DATA_DIR });
  const heartbeatMs = o.heartbeatMs ?? HEARTBEAT_MS;
  const operatorCacheMs = o.operatorCacheMs ?? 5_000;

  // Task 15B: one process per data dir, one instance id per process, nothing signed before the doppelganger wait
  const gate = createSigningGate({ instanceId: newInstanceId(), heartbeatMs, waitIntervals: config.DOPPELGANGER_WAIT_INTERVALS, log });
  const lock = acquireDataDirLock(dir, { instanceId: gate.instanceId, onLost: () => gate.lockLost() });
  let keys: NodeKeys;
  let store: NodeStore;
  try {
    // MVP A2: JOIN_TOKEN joins the hub at the first start (keys are made if missing); a data dir that has a node id never joins again
    const joinToken = joinTokenFromEnv(env); // JOIN_TOKEN, or its alias AR_JOIN_TOKEN
    if (joinToken) {
      if (!config.PUBLIC_URL) throw new Error("JOIN_TOKEN needs PUBLIC_URL (the https address clients reach this node at)");
      try {
        const j = await joinHub({ dir, passphrase: config.NODE_KEY_PASSPHRASE, hub: config.API_URL, token: joinToken, endpoint: config.PUBLIC_URL, label: env.NODE_LABEL?.trim() || config.REGION || "node", imageVersion: nodeImageVersion(env), ...(o.fetch ? { fetch: o.fetch } : {}), log });
        log.info({ nodeId: j.nodeId, already: j.already }, j.already ? "join: this node already has its id, not joining again" : "join: joined the hub with the join token");
      } catch (e) {
        if (e instanceof JoinError) throw new Error(e.message.split(joinToken).join("<token>"));
        throw e;
      }
    }
    keys = loadKeys(dir, config.NODE_KEY_PASSPHRASE, log);
    store = openStore(dir);
  } catch (e) {
    lock.release();
    throw e;
  }
  try {
    const nodeId = store.getMeta("node_id");
    if (!nodeId) throw new Error('this node is not registered: run "ar node register" (the installer does this) or "ar node join" (open testnet, or set JOIN_TOKEN) first');

    const chainId = config.CHAIN_ID ?? (await createPublicClient({ transport: http(config.CHAIN_RPC_URL) }).getChainId());
    const publicClient = createChainClients({ rpcUrl: config.CHAIN_RPC_URL, chainId }).public;
    const deployment = await pinDeployment(dir, config.API_URL, publicClient, { deploymentFile: config.DEPLOYMENT_FILE });
    const journalNet = store.getMeta(JOURNAL_NETWORK_META);
    if (journalNet !== null && journalNet !== networkId({ chainId: deployment.chainId, faultVerifier: deployment.contracts.FaultVerifier })) {
      throw new Error("the signing journal in DATA_DIR was imported for another network (chain id / FaultVerifier) than this node's deployment: refusing to start");
    }

    const state = new NodeState();
    const metrics = new NodeMetrics();
    const signer = keys.signer.address;
    const journal = createSigningJournal({ store, signer, log });
    metrics.attachSigning(() => {
      const g = gate.snapshot();
      return { journalEntries: journal.size(), conflicts: journal.conflicts(), duplicate: g.duplicateInstance, held: g.held };
    });
    const clientFor = (key: NodeKeys["ed25519"]): ApiClient => createApiClient({ apiUrl: config.API_URL, nodeId, ed25519: key.privateKey, ...(o.fetch ? { fetch: o.fetch } : {}) });
    let api = clientFor(keys.ed25519);
    const keyOpts = { dir, passphrase: config.NODE_KEY_PASSPHRASE, apiUrl: config.API_URL, nodeId, store, ...(o.fetch ? { fetch: o.fetch } : {}), log };

    // ---------------------------------------------------------------- chain
    // fails closed: an RPC error is "unbound" (no answers), never the last binding seen (operator.ts)
    const operator = createOperatorLookup({
      read: async () => (await publicClient.readContract({ address: deployment.contracts.OperatorStaking, abi: OperatorStakingAbi, functionName: "operatorOfSigner", args: [signer] })) as string,
      cacheMs: operatorCacheMs,
      onChainOk: (ok) => state.setChainOk(ok),
    });
    async function probeChain(): Promise<void> {
      try {
        state.setChainOk((await publicClient.getChainId()) === deployment.chainId);
      } catch {
        state.setChainOk(false);
      }
    }
    await probeChain();

    // ---------------------------------------------------------------- sync
    const handlers: RouteHandler[] = [];
    const syncCtx = createSyncContext({
      api: { get: (path) => api.get(path) }, // the current client (a key rotation replaces it)
      publicClient, deployment, store, log, confirmations: config.CONFIRMATIONS, state, metrics,
      ...(o.pauseMs !== undefined ? { pauseMs: o.pauseMs } : {}),
    });
    // the journal keeps what is still challengeable: epochs >= served epoch − FaultVerifier.maxFaultAge (an unreadable
    // maxFaultAge prunes nothing)
    const pruneJournal = async (): Promise<void> => {
      const served = syncCtx.current?.epoch;
      if (served === undefined || config.MODE !== "resolver") return; // only a resolver signs answers
      try {
        const age = BigInt((await publicClient.readContract({ address: deployment.contracts.FaultVerifier, abi: FaultVerifierAbi, functionName: "maxFaultAge", args: [] } as never)) as bigint);
        if (served > age) journal.prune(served - age);
      } catch (e) {
        log.warn({ err: e as Error }, "signing journal not pruned: FaultVerifier.maxFaultAge could not be read; trying again after the next sync");
      }
    };
    const sync = async (): Promise<SyncResult | null> => {
      try {
        const r = await syncOnce(syncCtx);
        await pruneJournal();
        // resolver: the accepted epoch's search index is built now (chunked), not on the first request (P4-R22 I2)
        const cur = syncCtx.current;
        if (config.MODE === "resolver" && cur) {
          void indexOf(cur).then(
            (ix) => metrics.searchIndex(statsOf(ix)),
            (e: unknown) => log.warn({ err: e as Error }, "search index build failed; it is built on the next search"),
          );
        }
        return r;
      } catch (e) {
        // a pause (the hub refused this node until its operator acts, or asked it to wait) was logged once when it began
        if (e instanceof SyncPausedError) {
          log.debug({ code: e.code, until: new Date(e.until).toISOString() }, "sync paused");
          return null;
        }
        if (!syncCtx.stopped) log.warn({ err: e as Error }, "sync failed; trying again next interval");
        return null;
      }
    };

    // ---------------------------------------------------------------- invalidation and the resolver
    let resolver: AnswerSigner | null = null;
    // only the epoch the node serves is dropped and recorded as refused (P4-R22 I3): an epoch it never served is not
    // touched (the signer still refuses it for good through markInvalidated)
    const dropInvalidated = (epoch: bigint) => {
      if (syncCtx.current?.epoch === epoch && dropEpoch(syncCtx, epoch, "invalidated", "RootAnchor.isInvalidated(epoch) is true")) log.error({ epoch }, "the served epoch was invalidated on chain: dropped, nothing is answered for it");
      resolver?.markInvalidated(epoch);
    };
    const recheck = async (): Promise<boolean> => {
      const epoch = syncCtx.current?.epoch;
      const dropped = await recheckInvalidation(syncCtx);
      if (dropped && epoch !== undefined) dropInvalidated(epoch);
      return dropped;
    };
    if (config.MODE === "resolver") {
      resolver = createAnswerSigner({
        publicClient, deployment, account: keys.signer.account, ...(o.chainCacheMs !== undefined ? { cacheMs: o.chainCacheMs } : {}),
        onInvalidated: dropInvalidated, journal, gate,
      });
      const bound = await operator();
      if (bound === "unbound") log.warn({ signer }, "this node's signer is not bound to an operator on chain (OperatorStaking.registerSigner): it serves no answers until it is");
      handlers.push(createResolverHandler({
        current: () => syncCtx.current, refusal: (e) => syncCtx.refused.get(e.toString()), operator, signer, answers: resolver, metrics, log,
        ...(o.rateLimitPerMin !== undefined ? { rateLimitPerMin: o.rateLimitPerMin } : {}),
        trustedProxies: o.trustedProxies ?? config.TRUSTED_PROXIES,
      }));
      // MVP A4: the unsigned proof lookup (no operator binding needed: the caller checks the proof against the chain)
      handlers.push(createLookupHandler({
        current: () => syncCtx.current, answers: resolver, log,
        ...(o.rateLimitPerMin !== undefined ? { rateLimitPerMin: o.rateLimitPerMin } : {}),
        trustedProxies: o.trustedProxies ?? config.TRUSTED_PROXIES,
      }));
    }

    // ---------------------------------------------------------------- watcher
    let watcher: Watcher | null = null;
    if (config.MODE === "watcher") {
      const account = challengerAccount ?? keys.signer.account;
      watcher = createWatcher({
        publicClient, walletClient: createWalletClient({ account, transport: http(config.CHAIN_RPC_URL) }), account, signer: keys.signer.account, deployment, store,
        verified: () => syncCtx.current,
        api: { get: (path) => api.get(path), post: (path, body) => api.post(path, body) }, // the current client (a key rotation replaces it)
        fetch: o.resolverFetch ?? safeFetch,
        allowHttp: deployment.chainId === 31337, // resolver endpoints are https everywhere but the local chain
        log, self: operator, maxFeePerGasWei: config.MAX_FEE_PER_GAS_WEI, maxPostCostWei: config.MAX_POST_COST_WEI,
        ...(o.random ? { random: o.random } : {}), ...(o.receiptPollMs !== undefined ? { receiptPollMs: o.receiptPollMs } : {}),
        ...(o.watcherSampleMs !== undefined ? { sampleMs: o.watcherSampleMs } : {}), ...(o.watcherReportMs !== undefined ? { reportMs: o.watcherReportMs } : {}), ...(o.watcherProbeMs !== undefined ? { probeMs: o.watcherProbeMs } : {}),
      });
      if (challengerAccount && getAddress(challengerAccount.address) !== getAddress(signer)) {
        // P4-R30: the API credits a proven fault only to a challenger that is the watcher's operator or its signer
        const bound = await operator();
        if (bound === "unbound" || bound !== getAddress(challengerAccount.address)) {
          log.warn({ challenger: challengerAccount.address, signer, operator: bound }, "CHALLENGER_KEY is neither this watcher's signer nor its operator: its challenges earn no fault credit");
        }
      }
    }

    // ---------------------------------------------------------------- heartbeat
    // syncedEpoch: the served epoch; else the stored one, unless it was dropped or the sync refused it (an invalidated epoch
    // is never reported as current: 0 until the next epoch is accepted; P4-R22 m1)
    const heartbeatEpoch = (): number => {
      if (state.epoch !== null) return Number(state.epoch);
      if (state.dropped) return 0;
      const stored = syncedEpochOf(store);
      return stored > 0 && syncCtx.refused.has(String(stored)) ? 0 : stored;
    };
    const beatBody = () => ({ version: NODE_VERSION, protocolVersion: NODE_PROTOCOL_VERSION, imageVersion: nodeImageVersion(env), syncedEpoch: heartbeatEpoch(), ...(config.PUBLIC_URL ? { publicUrl: config.PUBLIC_URL } : {}), instanceId: gate.instanceId });
    const post = () => api.post(HEARTBEAT, beatBody());
    let inflight: Promise<void> | null = null;
    let upgradeLogged: { min: string; at: number } | null = null;
    const updates = createUpdateWatch({ log });
    // owner decision 2026-12-16: a refusal only the operator or support can lift pauses the heartbeat (heartbeat-pause.ts)
    const backoff = createHeartbeatBackoff({ log, ...(o.pauseMs !== undefined ? { pauseMs: o.pauseMs } : {}) });
    const beat = (): Promise<void> => {
      inflight ??= (async () => {
        try {
          await probeChain();
          const paused = backoff.current();
          if (paused) {
            // nothing is sent: no confirmed heartbeat, so a signing node holds once the silence limit passes (instance.ts)
            gate.failed();
            log.debug({ code: paused.code, retryAt: new Date(paused.until).toISOString() }, "heartbeat paused");
            return;
          }
          let answer: unknown;
          try {
            answer = await post();
          } catch (e) {
            // a lost key-rotation answer: the API may already hold the pending key
            if (!(e instanceof ApiError && e.status === 401)) throw e;
            const inUse = keys.ed25519.publicKey;
            keys = loadKeys(dir, config.NODE_KEY_PASSPHRASE);
            if (keys.ed25519.publicKey !== inUse) {
              // `ar keys rotate` confirmed a new key on disk while this node ran: switch to it
              log.info({ publicKey: keys.ed25519.publicKey }, "the node's Ed25519 key was rotated on disk: using the new key");
            } else {
              const pending = keys.pending.ed25519;
              const got = pending ? await recoverPendingKey(keyOpts, pending) : null;
              if (!got) throw e;
              keys = loadKeys(dir, config.NODE_KEY_PASSPHRASE);
            }
            api = clientFor(keys.ed25519);
            answer = await post();
          }
          gate.observe(answer);
          backoff.answered();
          state.upgradeRequired = null;
          state.update = updates.observe((answer as { update?: unknown } | null)?.update);
          state.lastHeartbeat = { at: new Date(), ok: true };
        } catch (e) {
          gate.failed();
          const err = e as Error;
          state.lastHeartbeat = { at: new Date(), ok: false, error: redactUrls(err.message) };
          if (e instanceof ApiError && e.status === 426 && e.code === "NODE_UPGRADE_REQUIRED") {
            // Launch L4b: not a crash and not a loop: the node stays up (it cannot sign: the gate holds), says what to do, and /health shows it
            const str = (k: string, d: string) => (typeof e.details[k] === "string" ? (e.details[k] as string).slice(0, 200) : d);
            const notice: UpgradeNotice = { minVersion: str("minVersion", "unknown"), current: str("current", NODE_VERSION), upgradeCommand: str("upgradeCommand", UPGRADE_COMMAND) };
            state.upgradeRequired = notice;
            state.update = readUpdate(e.details.update) ?? state.update; // which version to install (update.sh asks /health); the error below is its log line
            const now = Date.now();
            if (upgradeLogged === null || upgradeLogged.min !== notice.minVersion || now - upgradeLogged.at >= UPGRADE_LOG_EVERY_MS) {
              upgradeLogged = { min: notice.minVersion, at: now };
              log.error({ status: 426, code: e.code, ...notice }, `the hub requires a newer node (NODE_UPGRADE_REQUIRED): ${e.message}`);
            }
          } else if (e instanceof ApiError && e.code === "recertification_required") {
            log.error({ status: e.status, code: e.code }, "heartbeat refused: this node is certified at its registered public URL and PUBLIC_URL differs. Keep the certified URL, or register the node again to be certified at the new one (recertification_required)");
          } else if (backoff.refused(e)) {
            // a pause began (403 suspended): its one line is logged there
          } else if (e instanceof ApiError) {
            log.warn({ status: e.status, code: e.code }, `heartbeat failed: ${e.message}`);
          } else {
            log.warn({ err }, "heartbeat failed");
          }
        } finally {
          inflight = null;
        }
      })();
      return inflight;
    };

    // ---------------------------------------------------------------- http
    const server: Server = createServer((req, res) => {
      void (async () => {
        try {
          for (const h of handlers) if (await h(req, res)) return;
          const path = new URL(req.url ?? "/", "http://node").pathname;
          if (path !== "/health" && path !== "/metrics") return send(res, 404, "application/json", '{"error":"not_found"}');
          if (req.method !== "GET" && req.method !== "HEAD") {
            res.setHeader("allow", "GET, HEAD");
            return send(res, 405, "application/json", '{"error":"method_not_allowed"}');
          }
          const head = req.method === "HEAD";
          if (path === "/metrics") return send(res, 200, "text/plain; version=0.0.4; charset=utf-8", metrics.render(state), head);
          const s = state.snapshot();
          const body = {
            mode: config.MODE,
            version: NODE_VERSION,
            protocolVersion: NODE_PROTOCOL_VERSION,
            imageVersion: nodeImageVersion(env),
            upgradeRequired: s.upgradeRequired,
            update: s.update,
            epoch: s.epoch === null ? null : s.epoch.toString(),
            root: s.root,
            syncedAt: s.syncedAt ? s.syncedAt.toISOString() : null,
            chainOk: s.chainOk,
            operator: await operator(),
            signer,
            refusedEpochs: s.refusedEpochs,
            signing: gate.snapshot(),
            journal: { entries: journal.size(), refusedConflicts: journal.conflicts(), floorEpoch: journal.floor().toString() },
          };
          // chainOk is read after the operator lookup, which refreshes it
          body.chainOk = state.chainOk;
          return send(res, 200, "application/json", JSON.stringify(body), head);
        } catch (e) {
          log.error({ err: e as Error }, "request failed");
          if (!res.headersSent) send(res, 500, "application/json", '{"error":"internal"}');
          else res.destroy();
        }
      })();
    });
    server.requestTimeout = 30_000;
    server.headersTimeout = 15_000;
    server.keepAliveTimeout = 5_000;
    await new Promise<void>((resolve, reject) => {
      server.once("error", reject);
      server.listen(o.port ?? config.PORT, o.host ?? "0.0.0.0", () => {
        server.off("error", reject);
        resolve();
      });
    });
    const port = (server.address() as AddressInfo).port;
    const host = o.host && o.host !== "0.0.0.0" && o.host !== "::" ? o.host : "127.0.0.1";

    await beat();
    const timer = setInterval(() => void beat(), heartbeatMs);
    timer.unref();
    const syncMs = o.syncMs ?? HEARTBEAT_MS;
    const syncTimer = syncMs > 0 ? setInterval(() => void sync(), syncMs) : null;
    syncTimer?.unref();
    if (syncTimer) void sync();
    const invalidationMs = o.invalidationCheckMs ?? INVALIDATION_CHECK_MS;
    const invalidationTimer = invalidationMs > 0 ? setInterval(() => void recheck().catch((e: unknown) => log.warn({ err: e as Error }, "invalidation re-check failed; trying again next interval")), invalidationMs) : null;
    invalidationTimer?.unref();
    watcher?.start();

    // ---------------------------------------------------------------- hosted agents (MVP A3)
    const hostedTimers: NodeJS.Timeout[] = [];
    let hosted: HostedHandle | null = null;
    const joinedViaToken = store.getMeta("joined_via") === "token";
    if (joinedViaToken || registryExists(dir) || config.LOCAL_API_PORT !== undefined || o.localApiPort !== undefined) {
      let creds: RegistryCreds | null = loadRegistry(dir);
      const refresh = async (): Promise<RegistryCreds> => (creds = await fetchRegistry({ dir, apiUrl: config.API_URL, nodeId, ed25519: keys.ed25519.privateKey, ...(o.fetch ? { fetch: o.fetch } : {}) }));
      let running: Promise<SyncReport> | null = null;
      let again = false;
      const pass = async (force: boolean): Promise<SyncReport> => {
        try {
          if (!creds) await refresh();
          return await syncHosted({ store, creds: creds!, apiUrl: config.API_URL, force, refreshCreds: refresh, log, ...(o.fetch ? { fetch: o.fetch } : {}) });
        } catch (e) {
          log.debug({ err: e as Error }, "hosted agents: the registry credentials could not be fetched yet");
          return { status: "failed", pushed: 0, removed: 0, error: "the registry credentials could not be fetched from the hub", code: "no_credentials" };
        }
      };
      // one push at a time; a change that arrives during one is pushed right after it
      const runSync = (force = false): Promise<SyncReport> => {
        if (running) { if (force) again = true; return running; }
        running = (async () => {
          try {
            let r = await pass(force);
            while (again && !syncCtx.stopped) { again = false; r = await pass(true); }
            return r;
          } finally { running = null; }
        })();
        return running;
      };
      const service = createHostedService({ store, creds: () => creds, key: () => keys.ed25519.privateKey, allowHttp: config.NODE_ALLOW_HTTP, onChange: () => void runSync(true) });
      let localApi: LocalApi | null = null;
      const apiPort = o.localApiPort ?? config.LOCAL_API_PORT ?? (joinedViaToken ? LOCAL_API_DEFAULT_PORT : undefined);
      if (apiPort !== undefined) {
        try {
          localApi = await startLocalApi({ host: config.LOCAL_API_HOST, port: apiPort, token: localApiToken(dir, config.LOCAL_API_TOKEN), agents: service, log });
          log.info({ url: localApi.url }, "local API for hosted agents is listening (bearer token: LOCAL_API_TOKEN or DATA_DIR/local-api.token)");
        } catch (e) {
          log.warn({ err: e as Error, port: apiPort }, "the local API for hosted agents could not start; hosted agents still sync, use `ar agent` on this machine");
        }
      }
      hosted = { service, sync: runSync, localApi };
      void runSync(true); // at start: every agent is pushed again after a restart
      const resyncMs = o.hostedResyncMs ?? 300_000;
      const pollMs = o.hostedPollMs ?? 10_000;
      if (resyncMs > 0) hostedTimers.push(setInterval(() => void runSync(true), resyncMs));
      // changes made by `ar agent` while the node runs, and retries after a failure, as the backoff allows
      if (pollMs > 0) hostedTimers.push(setInterval(() => { if (service.list().some((a) => a.status !== "synced") || store.db.prepare("SELECT 1 FROM hosted_agents WHERE removed = 1 LIMIT 1").get()) void runSync(false); }, pollMs));
      for (const t of hostedTimers) t.unref();
    }

    log.info({ mode: config.MODE, port, signer, nodeId, version: NODE_VERSION, ...(watcher ? { challenger: watcher.ctx.challenger } : {}) }, "node started");

    let stopped = false;
    return {
      url: `http://${host.includes(":") ? `[${host}]` : host}:${port}`,
      port,
      version: NODE_VERSION,
      config,
      nodeId,
      signer,
      state,
      metrics,
      store,
      deployment,
      publicClient,
      beat,
      sync,
      verified: () => syncCtx.current,
      resolver,
      watcher,
      signing: gate,
      journal,
      recheckInvalidation: recheck,
      addHandler: (h) => void handlers.push(h),
      hosted,
      async stop() {
        if (stopped) return;
        stopped = true;
        clearInterval(timer);
        for (const t of hostedTimers) clearInterval(t);
        await hosted?.localApi?.close();
        if (syncTimer) clearInterval(syncTimer);
        if (invalidationTimer) clearInterval(invalidationTimer);
        syncCtx.stopped = true;
        await watcher?.stop();
        await new Promise<void>((resolve) => {
          server.close(() => resolve());
          server.closeAllConnections();
        });
        await inflight?.catch(() => undefined);
        await syncCtx.running?.catch(() => undefined);
        // the last heartbeat says this instance stops: the API forgets it at once, so a restart only waits the doppelganger wait
        try {
          await createApiClient({ apiUrl: config.API_URL, nodeId, ed25519: keys.ed25519.privateKey, timeoutMs: 3_000, ...(o.fetch ? { fetch: o.fetch } : {}) })
            .post(HEARTBEAT, { ...beatBody(), stopping: true });
        } catch (e) {
          log.debug({ err: e as Error }, "the stopping heartbeat failed: the API forgets this instance after its window");
        }
        store.close();
        lock.release();
      },
    };
  } catch (e) {
    store.close();
    lock.release();
    throw e;
  }
}

const HEARTBEAT = "/api/v1/nodes/heartbeat";

/** `ar serve`: runs the node until SIGTERM / SIGINT. */
export async function serve(io: { env: Record<string, string | undefined>; err: (t: string) => void }): Promise<number> {
  let node: RunningNode;
  try {
    node = await startNode({ env: io.env });
  } catch (e) {
    io.err(`error: ${redactUrls((e as Error).message)}`);
    return 1;
  }
  await new Promise<void>((resolve) => {
    for (const sig of ["SIGTERM", "SIGINT"] as const) process.once(sig, () => resolve());
  });
  await node.stop();
  return 0;
}

const isMain = (() => {
  try {
    return process.argv[1] !== undefined && realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
})();

if (isMain) {
  runCli(process.argv.slice(2), { serve }).then(
    (code) => process.exit(code),
    (e: unknown) => {
      process.stderr.write(`error: ${redactUrls((e as Error).message)}\n`);
      process.exit(1);
    },
  );
}
