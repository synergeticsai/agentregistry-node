import { keccak_256 } from "@noble/hashes/sha3.js";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";
import { encodeAbiParameters, keccak256 } from "viem";
import { ZERO } from "./smt.ts";
import type { Hex } from "./smt.ts";

// Positional, key-ordered Merkle SUM tree, byte-for-byte with smartcontracts/contracts/lib/MerkleSum.sol
// (WorkSettlement's hour tree, P7a-15 and P7a-15 r2):
//   leaf node      keccak256(0x00 || contentHash)                                         sum = the leaf's weight
//   internal node  keccak256(0x01 || leftHash || u256(leftSum) || rightHash || u256(rightSum) || u256(sep))
//                  sum = left + right; sep = the largest key of the left subtree's leaves (0 if it has none)
//   padding        hash ZERO, sum 0 (leaves padded to 2^depth, depth = ceil(log2(leafCount)))
// A leaf's range is [start, start + weight), start = the sum of its left siblings: the ranges partition [0, rootSum).
// Leaf keys strictly increase with the position; a proof is `ordered` iff its key is <= sep wherever the path is a left
// child and > sep wherever it is a right child, so no key is provable at two positions.

/** One step of a sum-tree path (Solidity `SumNode { bytes32 hash; uint64 sum; uint256 sep; }`): the sibling's hash and
 * sum, and the separator of the parent node in which the path and the sibling meet. */
export interface SumNode {
  hash: Hex;
  sum: bigint;
  sep: bigint;
}

/** A leaf's position and path (Solidity `WorkSettlement.LeafProof`): `siblings[d]` is the step at height d. */
export interface SumProof {
  index: number;
  siblings: SumNode[];
}

/** A sum-tree leaf: its leaf-node hash (already `sumLeafHash`-ed), its weight and its order key. */
export interface SumLeaf {
  hash: Hex;
  weight: bigint;
  key: bigint;
}

const HEX32 = /^0x[0-9a-fA-F]{64}$/;
const U64_MAX = (1n << 64n) - 1n;
const U256_MAX = (1n << 256n) - 1n;
export const U32_MAX = 2 ** 32 - 1;
export const ZERO_BYTES = new Uint8Array(32);

export const toBytes = (h: string): Uint8Array => hexToBytes(h.slice(2));
export const toHex = (b: Uint8Array): Hex => `0x${bytesToHex(b)}`;

export function hex32(x: unknown, what: string): Uint8Array {
  if (typeof x !== "string" || !HEX32.test(x)) throw new Error(`${what} must be 32-byte hex`);
  return toBytes(x);
}

export const isHex32 = (x: unknown): x is Hex => typeof x === "string" && HEX32.test(x);

function u64(x: unknown, what: string): bigint {
  if (typeof x !== "bigint" || x < 0n || x > U64_MAX) throw new Error(`${what} must be a uint64 bigint`);
  return x;
}

export function u256(x: unknown, what: string): bigint {
  if (typeof x !== "bigint" || x < 0n || x > U256_MAX) throw new Error(`${what} must be a uint256 bigint`);
  return x;
}

export function word(v: bigint): Uint8Array {
  return hexToBytes(v.toString(16).padStart(64, "0"));
}

export function leafBytes(content: Uint8Array): Uint8Array {
  const buf = new Uint8Array(33);
  buf[0] = 0x00;
  buf.set(content, 1);
  return keccak_256(buf);
}

function nodeBytes(l: Uint8Array, ls: bigint, r: Uint8Array, rs: bigint, sep: bigint): Uint8Array {
  const buf = new Uint8Array(161);
  buf[0] = 0x01;
  buf.set(l, 1);
  buf.set(word(ls), 33);
  buf.set(r, 65);
  buf.set(word(rs), 97);
  buf.set(word(sep), 129);
  return keccak_256(buf);
}

/** Bit d of `index` (d < 32): the path node at height d is a right child. */
export const isRight = (index: number, d: number): boolean => d < 32 && Math.floor(index / 2 ** d) % 2 === 1;

/** Throws unless `keys` strictly increase (the order both trees require). */
export function checkIncreasing(keys: bigint[], what: string): void {
  for (let i = 1; i < keys.length; i++) {
    if (keys[i]! <= keys[i - 1]!) throw new Error(`${what}: keys must strictly increase (index ${i})`);
  }
}

/**
 * The separators of a tree of `width` (a power of two) positions whose first `keys.length` hold leaves with `keys`:
 * `out[d][i]` is the separator of node i at height d + 1, the largest key of its left subtree's leaves (0 if none).
 */
export function separators(keys: bigint[], width: number): bigint[][] {
  const out: bigint[][] = [];
  let mx = Array.from({ length: width }, (_, i) => (i < keys.length ? keys[i]! : 0n));
  let re = Array.from({ length: width }, (_, i) => i < keys.length);
  while (mx.length > 1) {
    const seps: bigint[] = [];
    const nmx: bigint[] = [];
    const nre: boolean[] = [];
    for (let i = 0; i < mx.length; i += 2) {
      seps.push(re[i] ? mx[i]! : 0n);
      nmx.push(re[i + 1] ? mx[i + 1]! : mx[i]!);
      nre.push(re[i]! || re[i + 1]!);
    }
    out.push(seps);
    mx = nmx;
    re = nre;
  }
  return out;
}

/** `keccak256(0x00 || contentHash)`: the leaf node of a content hash (both trees). */
export function sumLeafHash(contentHash: Hex): Hex {
  return toHex(leafBytes(hex32(contentHash, "contentHash")));
}

/** `keccak256(0x01 || l || uint256(ls) || r || uint256(rs) || uint256(sep))`: an internal node. */
export function sumNodeHash(l: Hex, ls: bigint, r: Hex, rs: bigint, sep: bigint): Hex {
  return toHex(nodeBytes(hex32(l, "left"), u256(ls, "left sum"), hex32(r, "right"), u256(rs, "right sum"), u256(sep, "sep")));
}

/** Proof length for `leafCount` leaves: `ceil(log2(leafCount))`, 0 for 0 or 1 leaf. */
export function sumDepth(leafCount: number): number {
  if (!Number.isInteger(leafCount) || leafCount < 0) throw new Error("leafCount must be a non-negative integer");
  let d = 0;
  while (2 ** d < leafCount) d++;
  return d;
}

/**
 * Walks leaf `index`'s path (bit d set: the node at height d is a right child) from `leaf` with `weight` and `key` (as
 * `MerkleSum.computeRoot`). Returns null on malformed input; never throws.
 */
export function computeSumRoot(
  leaf: Hex,
  weight: bigint,
  key: bigint,
  index: number,
  siblings: SumNode[],
): { root: Hex; sum: bigint; start: bigint; ordered: boolean } | null {
  try {
    let h = hex32(leaf, "leaf");
    let sum = u64(weight, "weight");
    u256(key, "key");
    if (!Number.isInteger(index) || index < 0 || index > U32_MAX) return null;
    if (!Array.isArray(siblings)) return null;
    let start = 0n;
    let ordered = true;
    for (let d = 0; d < siblings.length; d++) {
      const s = siblings[d]!;
      const sh = hex32(s.hash, "sibling hash");
      const ss = u64(s.sum, "sibling sum");
      const sep = u256(s.sep, "sibling sep");
      if (isRight(index, d)) {
        if (key <= sep) ordered = false;
        start += ss;
        h = nodeBytes(sh, ss, h, sum, sep);
      } else {
        if (key > sep) ordered = false;
        h = nodeBytes(h, sum, sh, ss, sep);
      }
      sum += ss;
    }
    return { root: toHex(h), sum, start, ordered };
  } catch {
    return null;
  }
}

/**
 * What `WorkSettlement.proveSample` accepts for a leaf: exactly `sumDepth(leafCount)` steps, an index below
 * `leafCount`, the committed root, a root sum equal to the committed total and an ordered path. Returns the leaf's
 * range, or null.
 */
export function verifySumProof(
  root: Hex,
  total: bigint,
  leafCount: number,
  leaf: Hex,
  weight: bigint,
  key: bigint,
  proof: SumProof,
): { start: bigint; end: bigint } | null {
  if (!isHex32(root)) return null;
  if (!Number.isInteger(leafCount) || leafCount < 1 || leafCount > U32_MAX) return null;
  if (proof === null || typeof proof !== "object" || !Array.isArray(proof.siblings)) return null;
  if (!Number.isInteger(proof.index) || proof.index < 0 || proof.index >= leafCount) return null;
  if (proof.siblings.length !== sumDepth(leafCount)) return null;
  const r = computeSumRoot(leaf, weight, key, proof.index, proof.siblings);
  if (r === null || r.root !== root.toLowerCase() || r.sum !== total || !r.ordered) return null;
  return { start: r.start, end: r.start + weight };
}

/**
 * The hour tree: leaves in strictly increasing key order, padded with (ZERO, 0) to 2^depth; the root sum must fit
 * uint64 (`totalWeighted`).
 */
export class MerkleSumTree {
  readonly leafCount: number;
  readonly depth: number;
  // levels[0] = padded leaves, levels[depth] = [root]; #seps[d] = separators of the height-(d + 1) nodes
  readonly #hashes: Uint8Array[][];
  readonly #sums: bigint[][];
  readonly #seps: bigint[][];
  readonly #starts: bigint[];

  constructor(leaves: SumLeaf[]) {
    if (!Array.isArray(leaves) || leaves.length > U32_MAX) throw new Error("leaves must be an array of at most 2^32 - 1");
    this.leafCount = leaves.length;
    this.depth = sumDepth(leaves.length);
    const width = 2 ** this.depth;
    const keys = leaves.map((l, i) => u256(l.key, `leaves[${i}].key`));
    checkIncreasing(keys, "MerkleSumTree");
    const h0: Uint8Array[] = new Array(width);
    const s0: bigint[] = new Array(width);
    this.#starts = [];
    let cum = 0n;
    for (let i = 0; i < width; i++) {
      if (i < leaves.length) {
        h0[i] = hex32(leaves[i]!.hash, `leaves[${i}].hash`);
        s0[i] = u64(leaves[i]!.weight, `leaves[${i}].weight`);
        this.#starts.push(cum);
        cum += s0[i]!;
      } else {
        h0[i] = ZERO_BYTES;
        s0[i] = 0n;
      }
    }
    if (cum > U64_MAX) throw new Error("the weights sum past uint64 (totalWeighted)");
    this.#seps = separators(keys, width);
    this.#hashes = [h0];
    this.#sums = [s0];
    for (let d = 0; d < this.depth; d++) {
      const ph = this.#hashes[d]!;
      const ps = this.#sums[d]!;
      const sp = this.#seps[d]!;
      const nh: Uint8Array[] = [];
      const ns: bigint[] = [];
      for (let i = 0; i < ph.length; i += 2) {
        nh.push(nodeBytes(ph[i]!, ps[i]!, ph[i + 1]!, ps[i + 1]!, sp[i / 2]!));
        ns.push(ps[i]! + ps[i + 1]!);
      }
      this.#hashes.push(nh);
      this.#sums.push(ns);
    }
  }

  /** Root hash (ZERO for no leaves, the leaf hash for one leaf). */
  get root(): Hex {
    return this.leafCount === 0 ? ZERO : toHex(this.#hashes[this.depth]![0]!);
  }

  /** Root sum = `totalWeighted` to commit. */
  get sum(): bigint {
    return this.leafCount === 0 ? 0n : this.#sums[this.depth]![0]!;
  }

  #check(index: number): void {
    if (!Number.isInteger(index) || index < 0 || index >= this.leafCount) throw new Error(`no leaf at index ${index}`);
  }

  /** The proof of leaf `index` for `WorkSettlement.proveSample` (`LeafProof`). */
  prove(index: number): SumProof {
    this.#check(index);
    const siblings: SumNode[] = [];
    let k = index;
    for (let d = 0; d < this.depth; d++) {
      siblings.push({ hash: toHex(this.#hashes[d]![k ^ 1]!), sum: this.#sums[d]![k ^ 1]!, sep: this.#seps[d]![k >> 1]! });
      k >>= 1;
    }
    return { index, siblings };
  }

  /** Leaf `index`'s range `[start, end)` in `[0, sum)`. */
  range(index: number): { start: bigint; end: bigint } {
    this.#check(index);
    const start = this.#starts[index]!;
    return { start, end: start + this.#sums[0]![index]! };
  }

  /** The leaf whose range covers `target` (`0 <= target < sum`); zero-weight leaves own nothing. */
  find(target: bigint): number {
    if (typeof target !== "bigint" || target < 0n || target >= this.sum) throw new Error("target out of range");
    let lo = 0;
    let hi = this.leafCount - 1;
    // last leaf with start <= target and a non-empty range
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if (this.#starts[mid]! <= target) lo = mid;
      else hi = mid - 1;
    }
    // never a zero-weight leaf: its successor would share its start, and a zero-weight last leaf starts at `sum`
    return lo;
  }
}

/** WorkSettlement's `WorkLeaf` (7 static words, field order). */
export interface WorkLeaf {
  hour: bigint;
  operator: Hex;
  role: number;
  units: bigint;
  weightedUnits: bigint;
  evidenceRoot: Hex;
  itemCount: number;
}

/** `keccak256(abi.encode(WorkLeaf))`: the content hash of a work leaf. */
export function workLeafContentHash(l: WorkLeaf): Hex {
  return keccak256(
    encodeAbiParameters(
      [
        { type: "uint64" },
        { type: "address" },
        { type: "uint8" },
        { type: "uint64" },
        { type: "uint64" },
        { type: "bytes32" },
        { type: "uint32" },
      ],
      [l.hour, l.operator, l.role, l.units, l.weightedUnits, l.evidenceRoot, l.itemCount],
    ),
  );
}

/** `WorkSettlement.leafHash(leaf)` = `sumLeafHash(workLeafContentHash(leaf))`. */
export function workLeafHash(l: WorkLeaf): Hex {
  return sumLeafHash(workLeafContentHash(l));
}

/** `WorkSettlement.leafKey(leaf)` = `uint256(uint160(operator)) << 8 | role`: one leaf per operator and role. */
export function workLeafKey(l: Pick<WorkLeaf, "operator" | "role">): bigint {
  if (typeof l.operator !== "string" || !/^0x[0-9a-fA-F]{40}$/.test(l.operator)) throw new Error("operator must be an address");
  if (!Number.isInteger(l.role) || l.role < 0 || l.role > 255) throw new Error("role must be a uint8");
  return (BigInt(l.operator) << 8n) | BigInt(l.role);
}

/** The leaves in hour-tree order (by `workLeafKey`); throws if two leaves share an operator and role. */
export function sortWorkLeaves(leaves: WorkLeaf[]): WorkLeaf[] {
  const sorted = [...leaves].sort((a, b) => {
    const [x, y] = [workLeafKey(a), workLeafKey(b)];
    return x < y ? -1 : x > y ? 1 : 0;
  });
  checkIncreasing(sorted.map(workLeafKey), "sortWorkLeaves (one leaf per operator and role)");
  return sorted;
}

/** The sum tree of an hour's work leaves (in `workLeafKey` order, see `sortWorkLeaves`; weight = `weightedUnits`). */
export function workLeafTree(leaves: WorkLeaf[]): MerkleSumTree {
  return new MerkleSumTree(leaves.map((l) => ({ hash: workLeafHash(l), weight: l.weightedUnits, key: workLeafKey(l) })));
}
