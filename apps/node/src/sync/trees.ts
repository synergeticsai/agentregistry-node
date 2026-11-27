import { createKeccak } from "hash-wasm";
import { SparseMerkleTree, ZERO, branchValueHash, setKeccakBackend, verifyProof, type Hex, type SmtProof } from "@ar/merkle";
import type { SyncLeaf } from "@ar/shared";
import type { AbsenceProof, AgentProof, WireProof } from "@ar/verify/internal";
import type { LeafRow, NodeStore, TreeRow } from "../store.js";

/**
 * The node's verified trees (P4 Task 10, SECURITY-CRITICAL): one branch tree per registry and the root tree of ONE
 * accepted epoch, held in memory, persisted to the store's `trees` table (toSnapshot, the last KEEP_EPOCHS epochs) and
 * served from by the resolver (Task 11) and the watcher (Tasks 15/16). An epoch only becomes a VerifiedState after
 * sync.ts rebuilt it from verified leaves and its root equalled RootAnchor.rootAt(epoch) at a confirmed block.
 *
 * Encodings are @ar/merkle's (spec §8.12): branch leaf = agentValueHash, root-tree leaf (key = registry id) =
 * branchValueHash(branchRoot, leafCount, epoch) for EVERY registry of the epoch.
 *
 * Store layout:
 *   trees  (epoch, registry_id, root, leaf_count, snapshot): every registry's branch of an accepted epoch, plus the root
 *          tree under ROOT_TREE_ID; only the KEEP_EPOCHS newest epochs are kept.
 *   leaves (registry_id, key, value_hash, data): the verified leaves of the CURRENT epoch (data = the SyncLeaf JSON);
 *          replaced in the same transaction that stores the epoch's trees.
 *   meta   sync_state = {"epoch","root","txHash"} of the current epoch (same transaction).
 */

/** Epochs whose trees the store keeps. */
export const KEEP_EPOCHS = 3;
/** The `trees.registry_id` of an epoch's root tree. No registry has id zero (RegistryDirectory refuses it). */
export const ROOT_TREE_ID: Hex = ZERO;
export const SYNC_STATE_META = "sync_state";

let installing: Promise<boolean> | null = null;

/**
 * Installs hash-wasm's keccak-256 as @ar/merkle's backend (P4-R1: noble alone needs ~217 s for a 100k-leaf cold build).
 * Call once at start, before any tree is built. setKeccakBackend checks the backend against @noble/hashes (32-byte fresh
 * digests, known answers) and refuses it otherwise; then (and if the WASM cannot be loaded) the default backend stays and
 * this resolves false, so the node is slower but never wrong.
 */
export function installFastKeccak(): Promise<boolean> {
  installing ??= (async () => {
    try {
      const h = await createKeccak(256);
      // one hasher, used synchronously (the trees never interleave two digests); digest("binary") is a new Uint8Array
      setKeccakBackend((data) => {
        h.init();
        h.update(data);
        return h.digest("binary");
      });
      return true;
    } catch {
      return false;
    }
  })();
  return installing;
}

/** prove() was asked for a leaf the node holds without its card or inputs: it is counted in the tree, never answered. */
export class OpaqueLeafError extends Error {
  constructor(readonly registryId: Hex, readonly key: Hex) {
    super(`leaf ${key} of registry ${registryId} is opaque (no verified card): it is never answered`);
    this.name = "OpaqueLeafError";
  }
}

/** The node's own trees disagree with themselves (never expected: a proof it built does not verify). */
export class TreeIntegrityError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "TreeIntegrityError";
  }
}

export interface AnchorInfo {
  chainId: number;
  /** the RootAnchor proxy of the pinned deployment */
  contract: `0x${string}`;
  /** the postRoot transaction (as the API reported it; informational) */
  txHash: Hex | null;
}

const wire = (p: SmtProof): WireProof => ({ bitmap: p.bitmap.toString(), siblings: p.siblings });
const lower = (h: string) => h.toLowerCase() as Hex;

/**
 * One accepted epoch. Immutable: sync.ts builds the next epoch's trees as copies and swaps the whole state, so a reader
 * holding this object keeps a consistent epoch. Leaves are read from the store (the current epoch's `leaves` rows): a
 * row whose value no longer equals this state's branch value (a newer epoch was stored meanwhile) is not returned.
 */
export class VerifiedState {
  readonly #branches: ReadonlyMap<Hex, SparseMerkleTree>;

  constructor(
    readonly epoch: bigint,
    /** the root tree's root == RootAnchor.rootAt(epoch), checked when the epoch was accepted */
    readonly root: Hex,
    readonly rootTree: SparseMerkleTree,
    branches: ReadonlyMap<Hex, SparseMerkleTree>,
    readonly anchor: AnchorInfo,
    readonly store: Pick<NodeStore, "getLeaf">,
  ) {
    this.#branches = branches;
  }

  /** the registries of the epoch (the root tree's keys), ascending */
  get registries(): Hex[] {
    return [...this.rootTree.entries()].map(([k]) => k);
  }

  /** the registry's branch tree (an empty tree for a registry that is not in the epoch). Read-only: never mutate it. */
  branch(registryId: Hex): SparseMerkleTree {
    return this.#branches.get(lower(registryId)) ?? new SparseMerkleTree();
  }

  /**
   * The verified leaf under `key`, or null when the epoch has none. A leaf with `card: null` is OPAQUE: counted in the
   * tree, never answered (prove throws OpaqueLeafError for it).
   */
  leaf(registryId: Hex, key: Hex): SyncLeaf | null {
    const reg = lower(registryId);
    const k = lower(key);
    const value = this.#branches.get(reg)?.get(k);
    if (value === undefined) return null;
    const row = this.store.getLeaf(reg, k);
    if (!row || row.valueHash !== value) return null;
    const l = JSON.parse(row.data) as SyncLeaf;
    return l.valueHash === value && l.registryId === reg && l.key === k ? l : null;
  }

  /**
   * The proof of `key` in `registryId` at this epoch, in @ar/verify's wire shape: an inclusion proof (AgentProof) for an
   * answerable leaf, a non-inclusion proof (valueHash ZERO, `leaf: null`) for an absent key or an absent registry. Every
   * proof is checked against this state's root (== rootAt(epoch)) before it is returned. Throws OpaqueLeafError for an
   * opaque leaf and TreeIntegrityError if the node's own trees disagree.
   */
  prove(registryId: Hex, key: Hex): AgentProof | AbsenceProof {
    const reg = lower(registryId);
    const k = lower(key);
    const rootProof = this.rootTree.prove(reg);
    const branch = this.#branches.get(reg);
    const common = { epoch: this.epoch.toString(), root: this.root, registryId: reg, key: k, anchor: this.anchor };
    if (!branch) {
      if (!verifyProof(this.root, reg, ZERO, rootProof)) throw new TreeIntegrityError(`registry ${reg} is absent but the root-tree proof does not show it`);
      return { ...common, valueHash: ZERO, branchProof: { bitmap: "0", siblings: [] }, branchRoot: ZERO, leafCount: "0", rootProof: wire(rootProof), leaf: null };
    }
    const value = branch.get(k) ?? ZERO;
    const branchProof = branch.prove(k);
    const branchRoot = branch.root;
    const leafCount = BigInt(branch.size);
    if (!verifyProof(branchRoot, k, value, branchProof)) throw new TreeIntegrityError(`branch proof of ${k} in ${reg} does not verify`);
    if (!verifyProof(this.root, reg, branchValueHash(branchRoot, leafCount, this.epoch), rootProof)) throw new TreeIntegrityError(`root-tree proof of ${reg} does not verify against the anchored root`);
    const proof = { ...common, valueHash: value, branchProof: wire(branchProof), branchRoot, leafCount: leafCount.toString(), rootProof: wire(rootProof) };
    if (value === ZERO) return { ...proof, leaf: null };
    const l = this.leaf(reg, k);
    if (!l || l.card === null || l.status === null || l.kyaCredHash === null || l.updatedEpoch === null) throw new OpaqueLeafError(reg, k);
    return { ...proof, leaf: { status: l.status === 1 ? "listed" : "suspended", kyaCredHash: l.kyaCredHash as Hex, updatedEpoch: l.updatedEpoch } };
  }
}

/** The trees of an epoch as sync.ts built them (before they become a VerifiedState). */
export interface EpochTrees {
  epoch: bigint;
  root: Hex;
  txHash: Hex | null;
  rootTree: SparseMerkleTree;
  branches: ReadonlyMap<Hex, SparseMerkleTree>;
}

/** Leaf changes stored with an epoch: `replace` deletes every stored leaf first (a full snapshot). */
export interface LeafChanges {
  replace: boolean;
  put: LeafRow[];
  remove: { registryId: Hex; key: Hex }[];
}

/**
 * Stores an accepted epoch in ONE transaction: every branch and the root tree (snapshots), the leaf changes and
 * sync_state; then drops trees beyond the KEEP_EPOCHS newest epochs. A crash leaves the previous epoch intact.
 */
export function persistEpoch(store: NodeStore, e: EpochTrees, leaves: LeafChanges): void {
  const rows: TreeRow[] = [...e.branches].map(([registryId, t]) => ({ epoch: e.epoch, registryId, root: t.root, leafCount: t.size, snapshot: t.toSnapshot() }));
  rows.push({ epoch: e.epoch, registryId: ROOT_TREE_ID, root: e.rootTree.root, leafCount: e.rootTree.size, snapshot: e.rootTree.toSnapshot() });
  store.transaction(() => {
    // rows of another version of this epoch, or of later epochs (a reorg, a store from another chain), never mix in
    for (const old of store.treeEpochs()) if (old >= e.epoch) store.deleteTreesAt(old);
    for (const r of rows) store.putTree(r);
    if (leaves.replace) store.clearLeaves();
    for (const r of leaves.remove) store.deleteLeaf(r.registryId, r.key);
    for (const l of leaves.put) store.putLeaf(l);
    store.setMeta(SYNC_STATE_META, JSON.stringify({ epoch: e.epoch.toString(), root: e.root, txHash: e.txHash }));
    const epochs = store.treeEpochs();
    if (epochs.length > KEEP_EPOCHS) store.pruneTrees(epochs[KEEP_EPOCHS - 1]!);
  });
}

/**
 * The newest stored epoch, rebuilt from the store and checked for internal consistency: sync_state names it, every
 * branch snapshot loads with its row's root and size, the root tree holds exactly branchValueHash(root, size, epoch) per
 * registry and its root is sync_state's root, and the leaves table holds exactly the branch values. Throws with the reason
 * otherwise. The caller still checks the root against RootAnchor.rootAt(epoch) on chain.
 */
export function loadStoredEpoch(store: NodeStore): EpochTrees | null {
  const raw = store.getMeta(SYNC_STATE_META);
  if (raw === null) return null;
  const meta = JSON.parse(raw) as { epoch: string; root: string; txHash: string | null };
  if (typeof meta.epoch !== "string" || !/^(0|[1-9][0-9]*)$/.test(meta.epoch)) throw new Error("sync_state: invalid epoch");
  const epoch = BigInt(meta.epoch);
  if (store.latestTreeEpoch() !== epoch) throw new Error(`sync_state names epoch ${epoch}, the newest stored trees are of epoch ${store.latestTreeEpoch()}`);
  const rows = store.treesAt(epoch);
  const rootRow = rows.find((r) => r.registryId === ROOT_TREE_ID);
  if (!rootRow) throw new Error(`no root tree stored for epoch ${epoch}`);
  const rootTree = SparseMerkleTree.fromSnapshot(rootRow.snapshot);
  if (rootTree.root !== rootRow.root || rootTree.root !== lower(meta.root)) throw new Error(`stored root tree of epoch ${epoch} does not match its row or sync_state`);
  const branches = new Map<Hex, SparseMerkleTree>();
  let leaves = 0;
  for (const r of rows) {
    if (r.registryId === ROOT_TREE_ID) continue;
    const t = SparseMerkleTree.fromSnapshot(r.snapshot);
    if (t.root !== r.root || t.size !== r.leafCount) throw new Error(`stored branch of ${r.registryId} at epoch ${epoch} does not match its row`);
    if (rootTree.get(r.registryId) !== branchValueHash(t.root, BigInt(t.size), epoch)) throw new Error(`stored branch of ${r.registryId} at epoch ${epoch} is not the root tree's leaf`);
    branches.set(r.registryId, t);
    leaves += t.size;
  }
  if (branches.size !== rootTree.size) throw new Error(`epoch ${epoch}: ${rootTree.size} registries in the root tree, ${branches.size} branches stored`);
  if (store.leafCount() !== leaves) throw new Error(`epoch ${epoch}: ${leaves} leaves in the trees, ${store.leafCount()} stored`);
  for (const [id, t] of branches) {
    const rows = store.leavesOf(id);
    if (rows.length !== t.size) throw new Error(`epoch ${epoch}: registry ${id} has ${t.size} leaves in its tree, ${rows.length} stored`);
    for (const l of rows) if (t.get(l.key) !== l.valueHash) throw new Error(`stored leaf ${l.key} of ${id} is not in the epoch's tree`);
  }
  return { epoch, root: rootTree.root, txHash: meta.txHash === null ? null : lower(meta.txHash), rootTree, branches };
}
