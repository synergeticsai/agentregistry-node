import { keccak_256 } from "@noble/hashes/sha3.js";
import { encodeAbiParameters, keccak256 } from "viem";
import type { Hex } from "./smt.ts";
import { U32_MAX, ZERO_BYTES, checkIncreasing, hex32, isHex32, isRight, separators, sumDepth, sumLeafHash, toHex, u256, word } from "./sum.ts";

// Positional, key-ordered Merkle tree (no sums), byte-for-byte with smartcontracts/contracts/lib/MerkleOrdered.sol
// (WorkSettlement's evidence trees, P7a-15 r2; the key of an item is its signed EIP-712 digest):
//   leaf node      keccak256(0x00 || contentHash)
//   internal node  keccak256(0x02 || leftHash || rightHash || u256(sep)), sep = the largest key of the left subtree's
//                  leaves (0 if it has none)
//   padding        hash ZERO (leaves padded to 2^depth, depth = ceil(log2(itemCount)))
// Keys strictly increase with the position, so a signed digest is provable at one position of a leaf at most.

/** One step of an ordered path (Solidity `OrderedNode { bytes32 hash; uint256 sep; }`). */
export interface OrderedNode {
  hash: Hex;
  sep: bigint;
}

/** An ordered-tree leaf: its leaf-node hash (already `sumLeafHash`-ed) and its key. */
export interface OrderedLeaf {
  hash: Hex;
  key: bigint;
}

function nodeBytes(l: Uint8Array, r: Uint8Array, sep: bigint): Uint8Array {
  const buf = new Uint8Array(97);
  buf[0] = 0x02;
  buf.set(l, 1);
  buf.set(r, 33);
  buf.set(word(sep), 65);
  return keccak_256(buf);
}

/** `keccak256(0x02 || l || r || uint256(sep))`: an internal node. */
export function orderedNodeHash(l: Hex, r: Hex, sep: bigint): Hex {
  return toHex(nodeBytes(hex32(l, "left"), hex32(r, "right"), u256(sep, "sep")));
}

/** Walks position `index`'s path from `leaf` with `key` (as `MerkleOrdered.computeRoot`); null on malformed input. */
export function computeOrderedRoot(leaf: Hex, key: bigint, index: number, siblings: OrderedNode[]): { root: Hex; ordered: boolean } | null {
  try {
    let h = hex32(leaf, "leaf");
    u256(key, "key");
    if (!Number.isInteger(index) || index < 0 || index > U32_MAX) return null;
    if (!Array.isArray(siblings)) return null;
    let ordered = true;
    for (let d = 0; d < siblings.length; d++) {
      const sh = hex32(siblings[d]!.hash, "sibling hash");
      const sep = u256(siblings[d]!.sep, "sibling sep");
      if (isRight(index, d)) {
        if (key <= sep) ordered = false;
        h = nodeBytes(sh, h, sep);
      } else {
        if (key > sep) ordered = false;
        h = nodeBytes(h, sh, sep);
      }
    }
    return { root: toHex(h), ordered };
  } catch {
    return null;
  }
}

/**
 * What `WorkSettlement.proveSample` accepts for an evidence item: exactly `ceil(log2(itemCount))` steps along the path
 * of `index < itemCount`, reaching `root`, with `key` (the item's signed digest) in order.
 */
export function verifyOrderedProof(root: Hex, itemCount: number, leaf: Hex, key: bigint, index: number, siblings: OrderedNode[]): boolean {
  if (!isHex32(root)) return false;
  if (!Number.isInteger(itemCount) || itemCount < 1 || itemCount > U32_MAX) return false;
  if (!Number.isInteger(index) || index < 0 || index >= itemCount) return false;
  if (!Array.isArray(siblings) || siblings.length !== sumDepth(itemCount)) return false;
  const r = computeOrderedRoot(leaf, key, index, siblings);
  return r !== null && r.ordered && r.root === root.toLowerCase();
}

/** An evidence tree: leaves in strictly increasing key order, padded with ZERO to 2^depth. */
export class MerkleOrderedTree {
  readonly leafCount: number;
  readonly depth: number;
  readonly #hashes: Uint8Array[][];
  readonly #seps: bigint[][];

  constructor(leaves: OrderedLeaf[]) {
    if (!Array.isArray(leaves) || leaves.length > U32_MAX) throw new Error("leaves must be an array of at most 2^32 - 1");
    this.leafCount = leaves.length;
    this.depth = sumDepth(leaves.length);
    const width = 2 ** this.depth;
    const keys = leaves.map((l, i) => u256(l.key, `leaves[${i}].key`));
    checkIncreasing(keys, "MerkleOrderedTree");
    const h0: Uint8Array[] = Array.from({ length: width }, (_, i) => (i < leaves.length ? hex32(leaves[i]!.hash, `leaves[${i}].hash`) : ZERO_BYTES));
    this.#seps = separators(keys, width);
    this.#hashes = [h0];
    for (let d = 0; d < this.depth; d++) {
      const ph = this.#hashes[d]!;
      const sp = this.#seps[d]!;
      const nh: Uint8Array[] = [];
      for (let i = 0; i < ph.length; i += 2) nh.push(nodeBytes(ph[i]!, ph[i + 1]!, sp[i / 2]!));
      this.#hashes.push(nh);
    }
  }

  /** Root hash (the leaf hash for one leaf; a leaf needs at least one item, so 0 leaves throws). */
  get root(): Hex {
    if (this.leafCount === 0) throw new Error("an evidence tree has at least one item");
    return toHex(this.#hashes[this.depth]![0]!);
  }

  /** The path of position `index` (`itemProof` of `WorkSettlement.proveSample`). */
  prove(index: number): OrderedNode[] {
    if (!Number.isInteger(index) || index < 0 || index >= this.leafCount) throw new Error(`no leaf at index ${index}`);
    const out: OrderedNode[] = [];
    let k = index;
    for (let d = 0; d < this.depth; d++) {
      out.push({ hash: toHex(this.#hashes[d]![k ^ 1]!), sep: this.#seps[d]![k >> 1]! });
      k >>= 1;
    }
    return out;
  }
}

/** FaultVerifier's `Answer` (resolver evidence, kind 1). */
export interface Answer {
  key: Hex;
  registryId: Hex;
  present: boolean;
  valueHash: Hex;
  epoch: bigint;
  root: Hex;
  drandRound: bigint;
  requestId: Hex;
}

/** P4's watcher `Measurement` (watcher evidence, kind 2). */
export interface Measurement {
  agentKey: Hex;
  epoch: bigint;
  observedAt: bigint;
  up: boolean;
  httpStatus: number;
  latencyMs: number;
  probeId: Hex;
}

/** WorkSettlement's `EvidenceItem` (17 static words; the member of the other kind is all zero). */
export interface EvidenceItem {
  index: number;
  kind: number;
  answer: Answer;
  measurement: Measurement;
}

const ITEM_ABI = [
  {
    type: "tuple",
    components: [
      { name: "index", type: "uint32" },
      { name: "kind", type: "uint8" },
      {
        name: "answer",
        type: "tuple",
        components: [
          { name: "key", type: "bytes32" },
          { name: "registryId", type: "bytes32" },
          { name: "present", type: "bool" },
          { name: "valueHash", type: "bytes32" },
          { name: "epoch", type: "uint64" },
          { name: "root", type: "bytes32" },
          { name: "drandRound", type: "uint64" },
          { name: "requestId", type: "bytes32" },
        ],
      },
      {
        name: "measurement",
        type: "tuple",
        components: [
          { name: "agentKey", type: "bytes32" },
          { name: "epoch", type: "uint64" },
          { name: "observedAt", type: "uint64" },
          { name: "up", type: "bool" },
          { name: "httpStatus", type: "uint16" },
          { name: "latencyMs", type: "uint32" },
          { name: "probeId", type: "bytes32" },
        ],
      },
    ],
  },
] as const;

/** `WorkSettlement.itemHash(item)` = `keccak256(0x00 || keccak256(abi.encode(item)))`. */
export function evidenceItemHash(item: EvidenceItem): Hex {
  return sumLeafHash(keccak256(encodeAbiParameters(ITEM_ABI, [item])));
}

/**
 * The evidence tree of one leaf: `entries` (each item with the EIP-712 digest its signature signs, see
 * `WorkSettlement.evidenceDigest`) sorted by digest, each item's `index` set to its position. Throws if two entries share
 * a digest: a signed item is evidence at one position only.
 */
export function evidenceTree(entries: { item: Omit<EvidenceItem, "index">; digest: Hex }[]): { tree: MerkleOrderedTree; items: EvidenceItem[]; digests: Hex[] } {
  const sorted = entries
    .map((e, i) => {
      if (!isHex32(e.digest)) throw new Error(`entries[${i}].digest must be 32-byte hex`);
      return { ...e, key: BigInt(e.digest) };
    })
    .sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
  checkIncreasing(sorted.map((e) => e.key), "evidenceTree (one position per signed digest)");
  const items = sorted.map((e, index) => ({ ...e.item, index }) as EvidenceItem);
  const tree = new MerkleOrderedTree(items.map((it, i) => ({ hash: evidenceItemHash(it), key: sorted[i]!.key })));
  return { tree, items, digests: sorted.map((e) => e.digest.toLowerCase() as Hex) };
}
