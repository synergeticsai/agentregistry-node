import { getAddress, type Address } from "viem";
import type { Hex } from "@ar/merkle";
import type { Logger } from "../log.js";
import type { NodeStore } from "../store.js";

/**
 * The resolver's signing journal (P4 Task 15B, SECURITY-CRITICAL, ruling P4-R-DS). Under the token paper two different
 * signed answers for the same state are a double sign: 100 % slash and a ban. So before the signer signs an `Answer`
 * (resolver/answer.ts step 7) the answer is journalled here, in the node store (table sign_journal, store.ts), and the
 * write is committed (WAL, synchronous=FULL: durable when record() returns) BEFORE the signature exists. Nothing is
 * signed when the write fails: record() throws and signFor never reaches the signature (fail closed).
 *
 * Slots. One row per (signer, epoch, registryId, key) holds the answer signed for it: present, valueHash and root. The
 * brief's slot also names `present`; it is part of the stored answer here instead, so a present:true and a present:false
 * answer for one agent in one epoch are a conflict too (strictly more protective). Besides, the first root signed for an
 * epoch pins that epoch: an answer for ANY key of that epoch with another root is a conflict (two signed roots for one
 * epoch are an equivocation on the state even for different agents; the realistic way there is a reorg or a re-anchored
 * epoch). A different answer for a journalled slot, or another root for a pinned epoch, is REFUSED: logged as
 * `SIGN REFUSED CONFLICT` (error) and counted (ar_sign_refused_conflict_total). The same answer again (another request,
 * another drand round: another EIP-712 digest of the same statement) is allowed.
 *
 * Pruning. Answers older than FaultVerifier.maxFaultAge epochs can no longer be challenged, so prune(keepFrom) deletes
 * the epochs below keepFrom (main.ts: served epoch − maxFaultAge, after every sync) and raises the journal's FLOOR to
 * keepFrom (stored per signer, never lowered). An answer for an epoch below the floor is refused ("below_floor"): a
 * pruned slot can never be signed differently.
 *
 * Interchange format (EIP-3076 style), for moving a node between hosts (`ar journal export|import`, cli.ts):
 *   {
 *     "format": "agent-registry-signing-journal",
 *     "version": 1,
 *     "metadata": {
 *       "signer": "0x…",          the node's EVM signer (EIP-55); only a node with this signer imports the file
 *       "chainId": 8453,          the network: chain id and FaultVerifier proxy, i.e. the EIP-712 domain of the answers
 *       "faultVerifier": "0x…",   (the analogue of EIP-3076's genesis_validators_root)
 *       "floorEpoch": "120",      the journal floor (decimal string): nothing below it is ever signed
 *       "exportedAt": "2026-11-11T10:00:00.000Z",
 *       "nodeId": "6b1f…",        optional: the node's id at the API (store meta node_id; absent when not registered)
 *       "keyVersion": 1           optional: the node's Ed25519 key version (store meta key_version; with nodeId)
 *     },
 *     "entries": [ { "epoch": "125", "registryId": "0x…32 bytes", "key": "0x…32 bytes", "present": true,
 *                    "valueHash": "0x…32 bytes", "root": "0x…32 bytes" } ]
 *   }
 * Epochs are decimal strings (uint64); hex is lowercase 0x + 64 digits. Import merges CONSERVATIVELY: every imported
 * entry is checked against the local journal and the rest of the file (same slot or same epoch with another answer or
 * root = conflict); one conflict refuses the whole import (nothing is written); no local entry is ever dropped or
 * replaced; the floor becomes the higher of the two. A file of another signer or another network is refused.
 * The node's identity (fix r1 M6): a data dir with no node id yet takes the file's nodeId and keyVersion, so the new host
 * starts as the same node without registering again; one registered as the same node keeps the higher key version; one
 * registered as another node keeps its identity (the journal still merges; `ar journal import` warns).
 */

export const JOURNAL_FORMAT = "agent-registry-signing-journal";
export const JOURNAL_VERSION = 1;
/** the largest epoch SQLite stores as INTEGER (the store binds epochs as int64) */
const MAX_EPOCH = (1n << 63n) - 1n;
const HEX32 = /^0x[0-9a-f]{64}$/;
const ADDRESS = /^0x[0-9a-fA-F]{40}$/;
const DECIMAL = /^(0|[1-9][0-9]{0,18})$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
/** where the node's identity lives in the store (cli.ts node register / keys rotate write them) */
const NODE_ID_META = "node_id";
const KEY_VERSION_META = "key_version";
/** what an import did to the node's identity: none in the file, restored (none here), same node, another node here */
export type ImportedIdentity = "none" | "restored" | "same" | "other";
function keyVersionIn(store: NodeStore): number | null {
  const v = store.getMeta(KEY_VERSION_META);
  const n = v === null ? NaN : Number(v);
  return Number.isSafeInteger(n) && n >= 1 ? n : null;
}

export interface JournalEntry {
  epoch: bigint;
  registryId: Hex;
  key: Hex;
  present: boolean;
  valueHash: Hex;
  root: Hex;
}
/** ok: journalled (or already journalled with the same answer): it may be signed. Anything else: never sign it. */
export type RecordResult = "ok" | "conflict" | "below_floor";
/** the answers' network: the EIP-712 domain (chain id, FaultVerifier proxy) */
export interface JournalNetwork {
  chainId: number;
  faultVerifier: Address;
}
export interface JournalFileEntry {
  epoch: string;
  registryId: Hex;
  key: Hex;
  present: boolean;
  valueHash: Hex;
  root: Hex;
}
export interface JournalFile {
  format: typeof JOURNAL_FORMAT;
  version: typeof JOURNAL_VERSION;
  metadata: { signer: Address; chainId: number; faultVerifier: Address; floorEpoch: string; exportedAt: string; nodeId?: string; keyVersion?: number };
  entries: JournalFileEntry[];
}

export class JournalImportError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "JournalImportError";
  }
}

export interface SigningJournal {
  readonly signer: Address;
  /** journals `e` (durably) unless it conflicts with the journal; see RecordResult. Throws when it cannot be written. */
  record(e: JournalEntry): RecordResult;
  /** this signer's journal entries */
  size(): number;
  /** conflicting answers refused since this journal was created */
  conflicts(): number;
  /** nothing below this epoch is ever signed (0 until the first prune) */
  floor(): bigint;
  /** deletes the epochs below `keepFrom` and raises the floor to it; returns the number of entries removed */
  prune(keepFrom: bigint): number;
}

type Row = { present: number | bigint; value_hash: string; root: string };
const lower = (h: string) => h.toLowerCase() as Hex;
const floorKey = (signer: Address) => `journal_floor:${signer.toLowerCase()}`;
/** where the network an imported journal belongs to is kept until the node pins its deployment (main.ts checks it) */
export const JOURNAL_NETWORK_META = "journal_network";
export const networkId = (n: JournalNetwork) => `${n.chainId}:${n.faultVerifier.toLowerCase()}`;

function checkEntry(e: JournalEntry): void {
  if (typeof e.epoch !== "bigint" || e.epoch < 0n || e.epoch > MAX_EPOCH) throw new Error("journal: epoch must be a non-negative int64");
  for (const h of [e.registryId, e.key, e.valueHash, e.root]) if (typeof h !== "string" || !HEX32.test(h.toLowerCase())) throw new Error("journal: registryId, key, valueHash and root must be 32-byte hex");
  if (typeof e.present !== "boolean") throw new Error("journal: present must be a boolean");
}

function statements(store: NodeStore) {
  const big = <T extends { setReadBigInts(b: boolean): void }>(s: T) => {
    s.setReadBigInts(true);
    return s;
  };
  const db = store.db;
  return {
    slot: db.prepare("SELECT present, value_hash, root FROM sign_journal WHERE signer = ? AND epoch = ? AND registry_id = ? AND key = ?"),
    // every row of a (signer, epoch) holds the same root (verdict() is the only way in: record and importJournal), so ONE
    // row names the epoch's pinned root: a primary-key probe, O(log n), never a scan of the epoch (fix r1 I1: a scan made
    // each new slot cost O(rows in the epoch) on the event loop, an unauthenticated DoS through /resolve of random DIDs)
    epochRoot: db.prepare("SELECT root FROM sign_journal WHERE signer = ? AND epoch = ? LIMIT 1"),
    insert: db.prepare("INSERT INTO sign_journal (signer, epoch, registry_id, key, present, value_hash, root, at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)"),
    count: db.prepare("SELECT count(*) AS n FROM sign_journal WHERE signer = ?"),
    prune: db.prepare("DELETE FROM sign_journal WHERE signer = ? AND epoch < ?"),
    all: big(db.prepare("SELECT epoch, registry_id, key, present, value_hash, root FROM sign_journal WHERE signer = ? ORDER BY epoch, registry_id, key")),
  };
}

function readFloor(store: NodeStore, signer: Address): bigint {
  const v = store.getMeta(floorKey(signer));
  if (v === null) return 0n;
  if (!DECIMAL.test(v)) throw new Error("journal: the stored floor is corrupt");
  return BigInt(v);
}
function raiseFloor(store: NodeStore, signer: Address, to: bigint): void {
  if (to > readFloor(store, signer)) store.setMeta(floorKey(signer), to.toString());
}

/** why `e` cannot be journalled next to what `store` holds for `signer` (null: it can; "same": it is already there) */
function verdict(q: ReturnType<typeof statements>, signer: string, e: JournalEntry): "same" | "conflict" | null {
  const row = q.slot.get(signer, e.epoch, lower(e.registryId), lower(e.key)) as Row | undefined;
  if (row) return Number(row.present) === (e.present ? 1 : 0) && row.value_hash === lower(e.valueHash) && row.root === lower(e.root) ? "same" : "conflict";
  const pinned = q.epochRoot.get(signer, e.epoch) as { root: string } | undefined;
  return pinned && pinned.root !== lower(e.root) ? "conflict" : null;
}

export function createSigningJournal(o: { store: NodeStore; signer: Address; log?: Logger; now?: () => number }): SigningJournal {
  const signer = getAddress(o.signer);
  const s = signer.toLowerCase();
  const now = o.now ?? Date.now;
  const q = statements(o.store);
  let conflicts = 0;
  // the entry count, read once and kept up to date (a /metrics scrape must not count a large table): an import runs only
  // while the node is stopped (it takes the data-dir lock), so nothing else changes this signer's rows meanwhile
  let count = Number((q.count.get(s) as { n: number | bigint }).n);

  function record(e: JournalEntry): RecordResult {
    checkEntry(e);
    // one write transaction: the check and the insert see the same journal (BEGIN IMMEDIATE), the commit is durable
    const r = o.store.transaction((): RecordResult | "same" => {
      if (e.epoch < readFloor(o.store, signer)) return "below_floor";
      const v = verdict(q, s, e);
      if (v) return v;
      q.insert.run(s, e.epoch, lower(e.registryId), lower(e.key), e.present ? 1 : 0, lower(e.valueHash), lower(e.root), now());
      return "ok";
    });
    if (r === "ok") count++;
    if (r === "conflict") {
      conflicts++;
      const had = q.slot.get(s, e.epoch, lower(e.registryId), lower(e.key)) as Row | undefined;
      o.log?.error({
        signer, epoch: e.epoch, registryId: lower(e.registryId), key: lower(e.key),
        journalled: had ? { present: Number(had.present) === 1, valueHash: had.value_hash, root: had.root } : { root: (q.epochRoot.get(s, e.epoch) as { root: string }).root },
        refused: { present: e.present, valueHash: lower(e.valueHash), root: lower(e.root) },
      }, "SIGN REFUSED CONFLICT: this answer differs from one this signer already signed for the same epoch (a double sign is slashed in full); nothing was signed");
    }
    return r === "same" ? "ok" : r;
  }

  return {
    signer,
    record,
    size: () => count,
    conflicts: () => conflicts,
    floor: () => readFloor(o.store, signer),
    prune(keepFrom) {
      if (typeof keepFrom !== "bigint" || keepFrom <= 0n) return 0;
      const to = keepFrom > MAX_EPOCH ? MAX_EPOCH : keepFrom;
      const removed = o.store.transaction(() => {
        raiseFloor(o.store, signer, to);
        return Number(q.prune.run(s, to).changes);
      });
      count -= removed;
      return removed;
    },
  };
}

/** The journal of `signer` in the interchange format (see the module comment). */
export function exportJournal(store: NodeStore, signer: Address, network: JournalNetwork, now = new Date()): JournalFile {
  const s = getAddress(signer);
  const q = statements(store);
  const rows = q.all.all(s.toLowerCase()) as { epoch: bigint; registry_id: string; key: string; present: bigint; value_hash: string; root: string }[];
  const nodeId = store.getMeta(NODE_ID_META);
  const keyVersion = keyVersionIn(store);
  const identity = nodeId !== null && UUID.test(nodeId) ? { nodeId, ...(keyVersion !== null ? { keyVersion } : {}) } : {};
  return {
    format: JOURNAL_FORMAT,
    version: JOURNAL_VERSION,
    metadata: { signer: s, chainId: network.chainId, faultVerifier: getAddress(network.faultVerifier), floorEpoch: readFloor(store, s).toString(), exportedAt: now.toISOString(), ...identity },
    entries: rows.map((r) => ({ epoch: r.epoch.toString(), registryId: r.registry_id as Hex, key: r.key as Hex, present: r.present === 1n, valueHash: r.value_hash as Hex, root: r.root as Hex })),
  };
}

const fail = (why: string) => new JournalImportError(`journal import refused: ${why}`);

function parseFile(raw: unknown): { signer: Address; network: JournalNetwork; floor: bigint; entries: JournalEntry[]; nodeId: string | null; keyVersion: number | null } {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) throw fail("not a journal file (a JSON object is expected)");
  const f = raw as Record<string, unknown>;
  if (f.format !== JOURNAL_FORMAT) throw fail(`format must be "${JOURNAL_FORMAT}"`);
  if (f.version !== JOURNAL_VERSION) throw fail(`version ${JSON.stringify(f.version)} is not supported (this node reads version ${JOURNAL_VERSION})`);
  const m = f.metadata as Record<string, unknown> | undefined;
  if (!m || typeof m !== "object") throw fail("metadata is missing");
  if (typeof m.signer !== "string" || !ADDRESS.test(m.signer)) throw fail("metadata.signer must be an address");
  if (typeof m.chainId !== "number" || !Number.isSafeInteger(m.chainId) || m.chainId <= 0) throw fail("metadata.chainId must be a chain id");
  if (typeof m.faultVerifier !== "string" || !ADDRESS.test(m.faultVerifier)) throw fail("metadata.faultVerifier must be an address");
  if (typeof m.floorEpoch !== "string" || !DECIMAL.test(m.floorEpoch) || BigInt(m.floorEpoch) > MAX_EPOCH) throw fail("metadata.floorEpoch must be a decimal epoch");
  if (m.nodeId !== undefined && (typeof m.nodeId !== "string" || !UUID.test(m.nodeId))) throw fail("metadata.nodeId must be a node id (a lowercase UUID)");
  if (m.keyVersion !== undefined && (typeof m.keyVersion !== "number" || !Number.isSafeInteger(m.keyVersion) || m.keyVersion < 1)) throw fail("metadata.keyVersion must be a positive integer");
  if (!Array.isArray(f.entries)) throw fail("entries must be an array");
  const entries = f.entries.map((x: unknown, i): JournalEntry => {
    const e = x as Record<string, unknown>;
    const bad = (field: string) => fail(`entries[${i}].${field} is malformed`);
    if (!e || typeof e !== "object") throw fail(`entries[${i}] is not an object`);
    if (typeof e.epoch !== "string" || !DECIMAL.test(e.epoch) || BigInt(e.epoch) > MAX_EPOCH) throw bad("epoch");
    for (const k of ["registryId", "key", "valueHash", "root"] as const) if (typeof e[k] !== "string" || !HEX32.test(e[k] as string)) throw bad(k);
    if (typeof e.present !== "boolean") throw bad("present");
    return { epoch: BigInt(e.epoch), registryId: e.registryId as Hex, key: e.key as Hex, present: e.present, valueHash: e.valueHash as Hex, root: e.root as Hex };
  });
  return {
    signer: getAddress(m.signer), network: { chainId: m.chainId, faultVerifier: getAddress(m.faultVerifier) }, floor: BigInt(m.floorEpoch), entries,
    nodeId: (m.nodeId as string | undefined) ?? null, keyVersion: (m.keyVersion as number | undefined) ?? null,
  };
}

/** the node identity part of an import (see the module comment); runs inside the import's transaction */
function restoreIdentity(store: NodeStore, nodeId: string | null, keyVersion: number | null): ImportedIdentity {
  if (nodeId === null) return "none";
  const here = store.getMeta(NODE_ID_META);
  if (here !== null && here !== nodeId) return "other";
  const local = keyVersionIn(store);
  const version = Math.max(local ?? 1, keyVersion ?? 1);
  if (here === null) store.setMeta(NODE_ID_META, nodeId);
  if (version !== local) store.setMeta(KEY_VERSION_META, String(version));
  return here === null ? "restored" : "same";
}

/**
 * Merges a journal file into the local journal (conservatively: see the module comment). `expect.signer` is this node's
 * signer; `expect.network` its pinned deployment, or null when it has none yet: the file's network is then recorded
 * (meta journal_network) and the node refuses to start on another one. Throws JournalImportError and writes nothing
 * when anything is wrong.
 */
export function importJournal(store: NodeStore, raw: unknown, expect: { signer: Address; network: JournalNetwork | null }): { added: number; same: number; node: ImportedIdentity } {
  const file = parseFile(raw);
  if (file.signer !== getAddress(expect.signer)) throw fail(`the file is the journal of signer ${file.signer}, not of this node's signer ${getAddress(expect.signer)}`);
  const fileNet = networkId(file.network);
  if (expect.network && networkId(expect.network) !== fileNet) throw fail(`the file belongs to another network (chain ${file.network.chainId}, FaultVerifier ${file.network.faultVerifier}) than this node's deployment`);
  const recorded = store.getMeta(JOURNAL_NETWORK_META);
  if (recorded !== null && recorded !== fileNet) throw fail("the file belongs to another network than the journal already imported here");
  const s = file.signer.toLowerCase();
  const q = statements(store);
  return store.transaction(() => {
    let added = 0;
    let same = 0;
    for (const [i, e] of file.entries.entries()) {
      const v = verdict(q, s, e);
      if (v === "conflict") throw fail(`entries[${i}] (epoch ${e.epoch}) conflicts with an answer this journal (or this file) already holds for that epoch: the import is refused, nothing was written`);
      if (v === "same") {
        same++;
        continue;
      }
      q.insert.run(s, e.epoch, lower(e.registryId), lower(e.key), e.present ? 1 : 0, lower(e.valueHash), lower(e.root), Date.now());
      added++;
    }
    raiseFloor(store, file.signer, file.floor);
    if (recorded === null && !expect.network) store.setMeta(JOURNAL_NETWORK_META, fileNet);
    return { added, same, node: restoreIdentity(store, file.nodeId, file.keyVersion) };
  });
}
