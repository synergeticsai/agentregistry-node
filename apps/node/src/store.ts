import { mkdirSync } from "node:fs";
import { join } from "node:path";
import { DatabaseSync, type StatementSync } from "node:sqlite";
import type { Address, Hex } from "viem";
import type { TxRecord, TxStore } from "@ar/chain";

/**
 * The node's local store (P4 Task 9A): one node:sqlite database, DATA_DIR/node.db. Synchronous (DatabaseSync); WAL
 * journal with synchronous=FULL, so a committed write is durable when the call returns (the TxStore contract: the
 * sender broadcasts only after `save` resolves).
 *
 * Tables (schema version 2, created on open; a database from a newer node version is refused):
 *   meta     (key, value)                                    small settings and cursors (text)
 *   leaves   (registry_id, key, value_hash, data)            the verified leaves the node serves (data: JSON text, Task 10)
 *   trees    (epoch, registry_id, root, leaf_count, snapshot) persisted tree snapshots per epoch (Task 10: last KEEP_EPOCHS)
 *   txs      (key, nonce, hash, max_fee_per_gas, max_priority_fee_per_gas, sent_at, pending_hash, status, payload_hash)
 *            the @ar/chain TxStore (Task 3) of the node's own sender (watcher challenges); bigints as decimal text
 *            (lossless for uint256), sent_at as epoch milliseconds
 *   samples  (id, kind, at, data)                            watcher samples and probe results (data: JSON text, Tasks 15/16)
 *   challenges (signer, digest, operator, epoch, request_id, data, status, reason, hash, at, attempt, tries, next_at)
 *            the watcher's FaultVerifier.challenge calls (Task 15): one row per signed answer, keyed (signer, EIP-712
 *            digest) as FaultVerifier keys `processed`, its exact calldata, and where it stands; added to schema version 1
 *            (a new table, created on open: an older node ignores it). A `challenges` table of the first Task 15 build
 *            (keyed by digest alone, never released) is renamed to challenges_r0 on open and left alone.
 *   sign_journal (signer, epoch, registry_id, key, present, value_hash, root, at)
 *            the resolver's signing journal (Task 15B, resolver/journal.ts): every answer the signer signed, one row per
 *            (signer, epoch, registry_id, key); a different answer for a journalled slot is never signed. Schema version 2:
 *            a node from before the journal refuses this database (it would sign without the journal).
 *   hosted_agents (id, name, url, description, capabilities, did, card, card_hash, synced_hash, removed, rejected, error, updated_at, synced_at)
 *            MVP A3, hosted.ts: the agents this node hosts in its hub registry. `card` is the card signed with the node key
 *            (JSON text); `synced_hash` the card hash the hub last accepted; `removed` a tombstone not yet acknowledged by the
 *            hub; `rejected` a card the hub refused for good (kept locally, left out of pushes until it is changed). A new table,
 *            created on open (an older node ignores it).
 * Epochs are SQLite INTEGERs bound and read as bigint (lossless up to 2^63 − 1).
 *
 * node:sqlite: Node 24.19 (this repo's runtime) loads it without an ExperimentalWarning, so nothing is suppressed. If a
 * runtime prints one, suppress only that warning in the entry point (Task 9B), never all warnings.
 */

export const STORE_FILE = "node.db";
const SCHEMA_VERSION = 2;

export interface LeafRow { registryId: Hex; key: Hex; valueHash: Hex; data: string }
export interface TreeRow { epoch: bigint; registryId: Hex; root: Hex; leafCount: number; snapshot: Uint8Array }
export interface Sample { id: number; kind: string; at: Date; data: unknown }
/**
 * One watcher challenge (Task 15). status:
 *   queued   judged a fault, not sent yet (reason: "unfunded" — no ETH or bond —, "allowance_pending", "send_failed")
 *   sent     handed to the tx sender under key "challenge:<digest>" (in flight, or the outcome is not recorded yet)
 *   mined    the challenge transaction succeeded (hash)
 *   reverted the challenge transaction reverted (hash; final, never re-sent)
 *   refused  the simulation did not return true, or the answer is no longer admissible ("inadmissible:<why>"), or the
 *            calldata is unusable (reason): nothing was sent and nothing ever is for it
 * attempt: the tx sender key's attempt number (a key whose nonce another transaction took is given up for the next one);
 * tries: consecutive transient failures (backoff); nextAt: when the retry takes it up next (least recently tried first).
 */
export type ChallengeStatus = "queued" | "sent" | "mined" | "reverted" | "refused";
/** signer and operator: 20-byte addresses, stored lowercased */
export interface ChallengeRow {
  digest: Hex; signer: Address; operator: Address; epoch: bigint; requestId: Hex; data: Hex; status: ChallengeStatus; reason: string | null; hash: Hex | null; at: Date;
  attempt: number; tries: number; nextAt: Date;
}

export interface NodeStore {
  /** the underlying database (for later tasks' queries; tests) */
  readonly db: DatabaseSync;
  /** @ar/chain TxStore over the txs table */
  readonly txs: TxStore;
  getMeta(key: string): string | null;
  setMeta(key: string, value: string): void;
  putLeaf(l: LeafRow): void;
  getLeaf(registryId: Hex, key: Hex): LeafRow | null;
  leavesOf(registryId: Hex): LeafRow[];
  deleteLeaf(registryId: Hex, key: Hex): boolean;
  /** deletes every leaf (a full snapshot replaces them); returns the number of rows removed */
  clearLeaves(): number;
  /** the number of leaves stored */
  leafCount(): number;
  /** the `offset`-th leaf in (registry_id, key) order, or null past the end (the watcher's random pick) */
  leafAt(offset: number): LeafRow | null;
  putTree(t: TreeRow): void;
  getTree(epoch: bigint, registryId: Hex): TreeRow | null;
  treesAt(epoch: bigint): TreeRow[];
  latestTreeEpoch(): bigint | null;
  /** the epochs that have trees, newest first */
  treeEpochs(): bigint[];
  /** deletes the trees of every epoch below `keepFrom`; returns the number of rows removed */
  pruneTrees(keepFrom: bigint): number;
  /** deletes the trees of one epoch; returns the number of rows removed */
  deleteTreesAt(epoch: bigint): number;
  addSample(kind: string, data: unknown, at?: Date): void;
  samples(kind: string, o?: { since?: Date; limit?: number }): Sample[];
  pruneSamples(before: Date): number;
  /** the samples of `kind` with an id above `afterId`, oldest (lowest id) first, at most `limit` */
  samplesAfter(kind: string, afterId: number, limit: number): Sample[];
  /** deletes one sample; false when there was none */
  deleteSample(id: number): boolean;
  putChallenge(c: ChallengeRow): void;
  getChallenge(signer: Address, digest: Hex): ChallengeRow | null;
  /** the challenges in one of `statuses`, least recently tried (next_at) first, at most `limit` */
  challengesIn(statuses: ChallengeStatus[], limit: number): ChallengeRow[];
  /** as challengesIn, only those due at `now` (next_at <= now) */
  challengesDue(statuses: ChallengeStatus[], now: Date, limit: number): ChallengeRow[];
  /** runs `fn` in one write transaction (BEGIN IMMEDIATE … COMMIT; ROLLBACK when it throws) */
  transaction<T>(fn: () => T): T;
  close(): void;
}

const DDL = `
CREATE TABLE IF NOT EXISTS meta (
  key   TEXT PRIMARY KEY NOT NULL,
  value TEXT NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS leaves (
  registry_id TEXT NOT NULL,
  key         TEXT NOT NULL,
  value_hash  TEXT NOT NULL,
  data        TEXT NOT NULL,
  PRIMARY KEY (registry_id, key)
) STRICT;
CREATE TABLE IF NOT EXISTS trees (
  epoch       INTEGER NOT NULL,
  registry_id TEXT NOT NULL,
  root        TEXT NOT NULL,
  leaf_count  INTEGER NOT NULL,
  snapshot    BLOB NOT NULL,
  PRIMARY KEY (epoch, registry_id)
) STRICT;
CREATE TABLE IF NOT EXISTS txs (
  key                      TEXT PRIMARY KEY NOT NULL,
  nonce                    TEXT,
  hash                     TEXT,
  max_fee_per_gas          TEXT,
  max_priority_fee_per_gas TEXT,
  sent_at                  INTEGER,
  pending_hash             TEXT,
  status                   TEXT NOT NULL,
  payload_hash             TEXT
) STRICT;
CREATE TABLE IF NOT EXISTS samples (
  id   INTEGER PRIMARY KEY AUTOINCREMENT,
  kind TEXT NOT NULL,
  at   INTEGER NOT NULL,
  data TEXT NOT NULL
) STRICT;
CREATE INDEX IF NOT EXISTS samples_kind_at ON samples (kind, at);
CREATE TABLE IF NOT EXISTS challenges (
  signer     TEXT NOT NULL,
  digest     TEXT NOT NULL,
  operator   TEXT NOT NULL,
  epoch      INTEGER NOT NULL,
  request_id TEXT NOT NULL,
  data       TEXT NOT NULL,
  status     TEXT NOT NULL,
  reason     TEXT,
  hash       TEXT,
  at         INTEGER NOT NULL,
  attempt    INTEGER NOT NULL,
  tries      INTEGER NOT NULL,
  next_at    INTEGER NOT NULL,
  PRIMARY KEY (signer, digest)
) STRICT;
CREATE INDEX IF NOT EXISTS challenges_status_next ON challenges (status, next_at);
CREATE TABLE IF NOT EXISTS sign_journal (
  signer      TEXT NOT NULL,
  epoch       INTEGER NOT NULL,
  registry_id TEXT NOT NULL,
  key         TEXT NOT NULL,
  present     INTEGER NOT NULL CHECK (present IN (0, 1)),
  value_hash  TEXT NOT NULL,
  root        TEXT NOT NULL,
  at          INTEGER NOT NULL,
  PRIMARY KEY (signer, epoch, registry_id, key)
) STRICT;
CREATE TABLE IF NOT EXISTS hosted_agents (
  id           TEXT PRIMARY KEY NOT NULL,
  name         TEXT NOT NULL,
  url          TEXT NOT NULL,
  description  TEXT NOT NULL,
  capabilities TEXT NOT NULL,
  did          TEXT NOT NULL,
  card         TEXT NOT NULL,
  card_hash    TEXT NOT NULL,
  synced_hash  TEXT,
  removed      INTEGER NOT NULL DEFAULT 0 CHECK (removed IN (0, 1)),
  rejected     INTEGER NOT NULL DEFAULT 0 CHECK (rejected IN (0, 1)),
  error        TEXT,
  updated_at   INTEGER NOT NULL,
  synced_at    INTEGER
) STRICT;
`;

const DEC = /^(0|[1-9][0-9]{0,77})$/;
const HASH = /^0x[0-9a-fA-F]{64}$/;
const STATUSES = new Set<TxRecord["status"]>(["pending", "mined", "failed"]);

type Row = Record<string, unknown>;

/** Opens (creating when missing) DATA_DIR/node.db. */
export function openStore(dir: string): NodeStore {
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const db = new DatabaseSync(join(dir, STORE_FILE));
  try {
    db.exec("PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;");
    // the first Task 15 build's challenges table (digest-only key; never released): set aside, not reused
    const cols = (db.prepare("SELECT name FROM pragma_table_info('challenges')").all() as { name: string }[]).map((r) => r.name);
    if (cols.length && !cols.includes("next_at")) db.exec("DROP INDEX IF EXISTS challenges_status_at; ALTER TABLE challenges RENAME TO challenges_r0;");
    db.exec(DDL);
    const v = db.prepare("SELECT value FROM meta WHERE key = 'schema_version'").get() as { value: string } | undefined;
    if (v !== undefined && Number(v.value) > SCHEMA_VERSION) throw new Error(`${STORE_FILE} has schema version ${v.value}, newer than this node (${SCHEMA_VERSION}): upgrade the node`);
    // version 1 -> 2 adds sign_journal only (created above): the version moves on so an older node refuses the database
    if (v === undefined || Number(v.value) < SCHEMA_VERSION) db.prepare("INSERT INTO meta (key, value) VALUES ('schema_version', ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value").run(String(SCHEMA_VERSION));
  } catch (err) {
    db.close();
    throw err;
  }

  const big = (s: StatementSync) => {
    s.setReadBigInts(true);
    return s;
  };
  const q = {
    getMeta: db.prepare("SELECT value FROM meta WHERE key = ?"),
    setMeta: db.prepare("INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value"),
    putLeaf: db.prepare(`INSERT INTO leaves (registry_id, key, value_hash, data) VALUES (?, ?, ?, ?)
      ON CONFLICT (registry_id, key) DO UPDATE SET value_hash = excluded.value_hash, data = excluded.data`),
    getLeaf: db.prepare("SELECT registry_id, key, value_hash, data FROM leaves WHERE registry_id = ? AND key = ?"),
    leavesOf: db.prepare("SELECT registry_id, key, value_hash, data FROM leaves WHERE registry_id = ? ORDER BY key"),
    deleteLeaf: db.prepare("DELETE FROM leaves WHERE registry_id = ? AND key = ?"),
    clearLeaves: db.prepare("DELETE FROM leaves"),
    leafCount: db.prepare("SELECT count(*) AS n FROM leaves"),
    leafAt: db.prepare("SELECT registry_id, key, value_hash, data FROM leaves ORDER BY registry_id, key LIMIT 1 OFFSET ?"),
    treeEpochs: big(db.prepare("SELECT DISTINCT epoch FROM trees ORDER BY epoch DESC")),
    putTree: db.prepare(`INSERT INTO trees (epoch, registry_id, root, leaf_count, snapshot) VALUES (?, ?, ?, ?, ?)
      ON CONFLICT (epoch, registry_id) DO UPDATE SET root = excluded.root, leaf_count = excluded.leaf_count, snapshot = excluded.snapshot`),
    getTree: big(db.prepare("SELECT epoch, registry_id, root, leaf_count, snapshot FROM trees WHERE epoch = ? AND registry_id = ?")),
    treesAt: big(db.prepare("SELECT epoch, registry_id, root, leaf_count, snapshot FROM trees WHERE epoch = ? ORDER BY registry_id")),
    latestTree: big(db.prepare("SELECT max(epoch) AS epoch FROM trees")),
    pruneTrees: db.prepare("DELETE FROM trees WHERE epoch < ?"),
    deleteTreesAt: db.prepare("DELETE FROM trees WHERE epoch = ?"),
    loadTx: db.prepare("SELECT * FROM txs WHERE key = ?"),
    saveTx: db.prepare(`INSERT INTO txs (key, nonce, hash, max_fee_per_gas, max_priority_fee_per_gas, sent_at, pending_hash, status, payload_hash)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT (key) DO UPDATE SET nonce = excluded.nonce, hash = excluded.hash, max_fee_per_gas = excluded.max_fee_per_gas,
        max_priority_fee_per_gas = excluded.max_priority_fee_per_gas, sent_at = excluded.sent_at, pending_hash = excluded.pending_hash,
        status = excluded.status, payload_hash = excluded.payload_hash`),
    addSample: db.prepare("INSERT INTO samples (kind, at, data) VALUES (?, ?, ?)"),
    samples: db.prepare("SELECT id, kind, at, data FROM samples WHERE kind = ? AND at >= ? ORDER BY at, id LIMIT ?"),
    pruneSamples: db.prepare("DELETE FROM samples WHERE at < ?"),
    samplesAfter: db.prepare("SELECT id, kind, at, data FROM samples WHERE kind = ? AND id > ? ORDER BY id LIMIT ?"),
    deleteSample: db.prepare("DELETE FROM samples WHERE id = ?"),
    putChallenge: db.prepare(`INSERT INTO challenges (signer, digest, operator, epoch, request_id, data, status, reason, hash, at, attempt, tries, next_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT (signer, digest) DO UPDATE SET operator = excluded.operator, epoch = excluded.epoch, request_id = excluded.request_id,
        data = excluded.data, status = excluded.status, reason = excluded.reason, hash = excluded.hash, at = excluded.at, attempt = excluded.attempt,
        tries = excluded.tries, next_at = excluded.next_at`),
    getChallenge: big(db.prepare("SELECT * FROM challenges WHERE signer = ? AND digest = ?")),
  };

  const CHALLENGE_STATUSES = new Set<ChallengeStatus>(["queued", "sent", "mined", "reverted", "refused"]);
  const challengeOf = (r: Row): ChallengeRow => {
    const status = r.status as ChallengeStatus;
    if (!CHALLENGE_STATUSES.has(status)) throw new Error(`challenges row ${String(r.digest)} is corrupt (status)`);
    return {
      digest: r.digest as Hex, signer: r.signer as Address, operator: r.operator as Address, epoch: r.epoch as bigint, requestId: r.request_id as Hex, data: r.data as Hex,
      status, reason: (r.reason as string | null) ?? null, hash: (r.hash as Hex | null) ?? null, at: new Date(Number(r.at as bigint)),
      attempt: Number(r.attempt as bigint), tries: Number(r.tries as bigint), nextAt: new Date(Number(r.next_at as bigint)),
    };
  };
  const statusList = (statuses: ChallengeStatus[]) => {
    for (const s of statuses) if (!CHALLENGE_STATUSES.has(s)) throw new Error(`challenges: unknown status ${String(s)}`);
    return statuses.map(() => "?").join(", ");
  };
  const sampleOf = (r: Row): Sample => ({ id: Number(r.id), kind: r.kind as string, at: new Date(r.at as number), data: JSON.parse(r.data as string) as unknown });
  const leafOf = (r: Row): LeafRow => ({ registryId: r.registry_id as Hex, key: r.key as Hex, valueHash: r.value_hash as Hex, data: r.data as string });
  const treeOf = (r: Row): TreeRow => ({
    epoch: r.epoch as bigint, registryId: r.registry_id as Hex, root: r.root as Hex, leafCount: Number(r.leaf_count as bigint),
    snapshot: new Uint8Array(r.snapshot as Uint8Array),
  });

  // ---- TxStore: strict both ways; a row that does not parse is corrupt and refused (never coerced)
  const corrupt = (key: string, field: string) => new Error(`txs row ${key} is corrupt (${field})`);
  const decOut = (v: bigint | null) => (v === null ? null : v.toString());
  const decIn = (key: string, field: string, v: unknown): bigint | null => {
    if (v === null) return null;
    if (typeof v !== "string" || !DEC.test(v)) throw corrupt(key, field);
    return BigInt(v);
  };
  const hashIn = (key: string, field: string, v: unknown): Hex | null => {
    if (v === null) return null;
    if (typeof v !== "string" || !HASH.test(v)) throw corrupt(key, field);
    return v as Hex;
  };
  const txs: TxStore = {
    async load(key) {
      const r = q.loadTx.get(key) as Row | undefined;
      if (!r) return null;
      if (typeof r.status !== "string" || !STATUSES.has(r.status as TxRecord["status"])) throw corrupt(key, "status");
      if (r.sent_at !== null && (typeof r.sent_at !== "number" || !Number.isSafeInteger(r.sent_at))) throw corrupt(key, "sent_at");
      return {
        key,
        nonce: decIn(key, "nonce", r.nonce),
        hash: hashIn(key, "hash", r.hash),
        maxFeePerGas: decIn(key, "max_fee_per_gas", r.max_fee_per_gas),
        maxPriorityFeePerGas: decIn(key, "max_priority_fee_per_gas", r.max_priority_fee_per_gas),
        sentAt: r.sent_at === null ? null : new Date(r.sent_at as number),
        pendingHash: hashIn(key, "pending_hash", r.pending_hash),
        status: r.status as TxRecord["status"],
        payloadHash: hashIn(key, "payload_hash", r.payload_hash),
      };
    },
    async save(t) {
      if (!STATUSES.has(t.status)) throw new Error(`txs: unknown status ${String(t.status)}`);
      for (const v of [t.nonce, t.maxFeePerGas, t.maxPriorityFeePerGas]) if (v !== null && v < 0n) throw new Error("txs: negative amount");
      for (const h of [t.hash, t.pendingHash, t.payloadHash]) if (h !== null && !HASH.test(h)) throw new Error("txs: a hash is not 32 bytes of hex");
      const sentAt = t.sentAt === null ? null : t.sentAt.getTime();
      if (sentAt !== null && !Number.isSafeInteger(sentAt)) throw new Error("txs: invalid sentAt");
      q.saveTx.run(t.key, decOut(t.nonce), t.hash, decOut(t.maxFeePerGas), decOut(t.maxPriorityFeePerGas), sentAt, t.pendingHash, t.status, t.payloadHash);
    },
  };

  let depth = 0;
  return {
    db,
    txs,
    getMeta: (key) => (q.getMeta.get(key) as { value: string } | undefined)?.value ?? null,
    setMeta: (key, value) => void q.setMeta.run(key, value),
    putLeaf: (l) => void q.putLeaf.run(l.registryId, l.key, l.valueHash, l.data),
    getLeaf: (registryId, key) => {
      const r = q.getLeaf.get(registryId, key) as Row | undefined;
      return r ? leafOf(r) : null;
    },
    leavesOf: (registryId) => (q.leavesOf.all(registryId) as Row[]).map(leafOf),
    deleteLeaf: (registryId, key) => Number(q.deleteLeaf.run(registryId, key).changes) > 0,
    clearLeaves: () => Number(q.clearLeaves.run().changes),
    leafCount: () => Number((q.leafCount.get() as { n: number | bigint }).n),
    leafAt: (offset) => {
      if (!Number.isSafeInteger(offset) || offset < 0) return null;
      const r = q.leafAt.get(offset) as Row | undefined;
      return r ? leafOf(r) : null;
    },
    treeEpochs: () => (q.treeEpochs.all() as { epoch: bigint }[]).map((r) => r.epoch),
    putTree: (t) => void q.putTree.run(t.epoch, t.registryId, t.root, t.leafCount, t.snapshot),
    getTree: (epoch, registryId) => {
      const r = q.getTree.get(epoch, registryId) as Row | undefined;
      return r ? treeOf(r) : null;
    },
    treesAt: (epoch) => (q.treesAt.all(epoch) as Row[]).map(treeOf),
    latestTreeEpoch: () => ((q.latestTree.get() as { epoch: bigint | null } | undefined)?.epoch ?? null),
    pruneTrees: (keepFrom) => Number(q.pruneTrees.run(keepFrom).changes),
    deleteTreesAt: (epoch) => Number(q.deleteTreesAt.run(epoch).changes),
    addSample: (kind, data, at = new Date()) => void q.addSample.run(kind, at.getTime(), JSON.stringify(data)),
    samples: (kind, o = {}) => (q.samples.all(kind, o.since?.getTime() ?? 0, o.limit ?? 10_000) as Row[]).map(sampleOf),
    pruneSamples: (before) => Number(q.pruneSamples.run(before.getTime()).changes),
    samplesAfter: (kind, afterId, limit) => (q.samplesAfter.all(kind, afterId, limit) as Row[]).map(sampleOf),
    deleteSample: (id) => Number(q.deleteSample.run(id).changes) > 0,
    putChallenge: (c) => {
      if (!CHALLENGE_STATUSES.has(c.status)) throw new Error(`challenges: unknown status ${String(c.status)}`);
      for (const h of [c.digest, c.requestId]) if (!HASH.test(h)) throw new Error("challenges: digest and requestId must be 32 bytes of hex");
      if (c.hash !== null && !HASH.test(c.hash)) throw new Error("challenges: hash must be 32 bytes of hex");
      for (const a of [c.signer, c.operator]) if (!/^0x[0-9a-fA-F]{40}$/.test(a)) throw new Error("challenges: signer and operator must be 20-byte addresses");
      if (!/^0x([0-9a-fA-F]{2})*$/.test(c.data)) throw new Error("challenges: data must be hex bytes");
      for (const n of [c.attempt, c.tries]) if (!Number.isSafeInteger(n) || n < 0) throw new Error("challenges: attempt and tries must be non-negative integers");
      q.putChallenge.run(c.signer.toLowerCase(), c.digest.toLowerCase(), c.operator.toLowerCase(), c.epoch, c.requestId.toLowerCase(), c.data, c.status, c.reason, c.hash, c.at.getTime(),
        c.attempt, c.tries, c.nextAt.getTime());
    },
    getChallenge: (signer, digest) => {
      const r = q.getChallenge.get(signer.toLowerCase(), digest.toLowerCase()) as Row | undefined;
      return r ? challengeOf(r) : null;
    },
    challengesIn: (statuses, limit) => {
      if (!statuses.length) return [];
      const st = big(db.prepare(`SELECT * FROM challenges WHERE status IN (${statusList(statuses)}) ORDER BY next_at, at, signer, digest LIMIT ?`));
      return (st.all(...statuses, limit) as Row[]).map(challengeOf);
    },
    challengesDue: (statuses, now, limit) => {
      if (!statuses.length) return [];
      const st = big(db.prepare(`SELECT * FROM challenges WHERE status IN (${statusList(statuses)}) AND next_at <= ? ORDER BY next_at, at, signer, digest LIMIT ?`));
      return (st.all(...statuses, now.getTime(), limit) as Row[]).map(challengeOf);
    },
    transaction<T>(fn: () => T): T {
      if (depth > 0) return fn(); // nested: part of the outer transaction
      db.exec("BEGIN IMMEDIATE");
      depth++;
      try {
        const out = fn();
        db.exec("COMMIT");
        return out;
      } catch (err) {
        db.exec("ROLLBACK");
        throw err;
      } finally {
        depth--;
      }
    },
    close: () => db.close(),
  };
}
