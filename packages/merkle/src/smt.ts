import { keccak_256 } from "@noble/hashes/sha3.js";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";

export type Hex = `0x${string}`;

export const ZERO: Hex = `0x${"00".repeat(32)}`;

const DEPTH = 256;
const HEX32 = /^0x[0-9a-fA-F]{64}$/;
const ZERO_BYTES: Uint8Array = new Uint8Array(32); // shared, never mutated
const BUF = new Uint8Array(65); // scratch for prefix || a || b

let keccak: (data: Uint8Array) => Uint8Array = keccak_256;

/** Inputs a backend is checked on: empty, the trees' 65-byte node input, and one longer than keccak's 136-byte rate. */
const PROBES: Uint8Array[] = [0, 65, 300].map((n) => Uint8Array.from({ length: n }, (_, i) => (i * 7 + n) & 0xff));

const sameBytes = (a: Uint8Array, b: Uint8Array): boolean => a.length === b.length && a.every((x, i) => x === b[i]);

/**
 * Replaces the keccak-256 implementation (e.g. with a faster one); the default is @noble/hashes. Set it once, before any
 * tree is built (trees cache hashes). The backend is checked first and refused (throws; the current one stays) unless it
 * returns a 32-byte Uint8Array equal to @noble/hashes' digest for every probe input, and an earlier result is left
 * untouched by later calls (trees keep the arrays it returns, so it must not hand out a view of reused memory).
 */
export function setKeccakBackend(fn: (data: Uint8Array) => Uint8Array): void {
  if (typeof fn !== "function") throw new Error("keccak backend must be a function");
  const want = PROBES.map((p) => keccak_256(p));
  const got = PROBES.map((p, i) => {
    const d = fn(p.slice());
    if (!(d instanceof Uint8Array) || d.length !== 32) throw new Error("keccak backend must return a 32-byte Uint8Array");
    if (!sameBytes(d, want[i]!)) throw new Error("keccak backend does not compute keccak-256");
    return d;
  });
  // every result still holds its own digest after the later calls (no shared output buffer)
  if (!got.every((d, i) => sameBytes(d, want[i]!))) throw new Error("keccak backend must return a new array for every call");
  keccak = fn;
}

export interface SmtProof {
  bitmap: bigint;
  siblings: Hex[];
}

function isHex32(x: unknown): x is string {
  return typeof x === "string" && HEX32.test(x);
}

function norm(x: string, what: string): Hex {
  if (!isHex32(x)) throw new Error(`${what} must be 32-byte hex`);
  return x.toLowerCase() as Hex;
}

const toBytes = (h: string): Uint8Array => hexToBytes(h.slice(2));
const toHex = (b: Uint8Array): Hex => `0x${bytesToHex(b)}`;

function isZero(b: Uint8Array): boolean {
  for (let i = 0; i < 32; i++) if (b[i] !== 0) return false;
  return true;
}

function hash65(prefix: number, a: Uint8Array, b: Uint8Array): Uint8Array {
  BUF[0] = prefix;
  BUF.set(a, 1);
  BUF.set(b, 33);
  return keccak(BUF);
}

/** Bit d (LSB-first: d = 0 is the least significant bit) of a 32-byte big-endian word. */
function bit(word: Uint8Array, d: number): number {
  return (word[31 - (d >> 3)]! >> (d & 7)) & 1;
}

/** Highest bit index at which a and b differ, -1 if equal. */
function highestDiffBit(a: Uint8Array, b: Uint8Array): number {
  for (let i = 0; i < 32; i++) {
    const x = a[i]! ^ b[i]!;
    if (x !== 0) return (31 - i) * 8 + (31 - Math.clz32(x));
  }
  return -1;
}

function leafBytes(key: Uint8Array, value: Uint8Array): Uint8Array {
  return isZero(value) ? ZERO_BYTES : hash65(0x00, key, value);
}

function nodeBytes(l: Uint8Array, r: Uint8Array): Uint8Array {
  return isZero(l) && isZero(r) ? ZERO_BYTES : hash65(0x01, l, r);
}

/** Hash of a non-empty subtree at height `from`, lifted to height `to` through empty siblings. */
function lift(h: Uint8Array, key: Uint8Array, from: number, to: number): Uint8Array {
  for (let d = from; d < to; d++) h = bit(key, d) ? hash65(0x01, ZERO_BYTES, h) : hash65(0x01, h, ZERO_BYTES);
  return h;
}

/** leafHash(key, v) = v == ZERO ? ZERO : keccak256(0x00 || key || v) */
export function leafHash(key: Hex, valueHash: Hex): Hex {
  const v = norm(valueHash, "valueHash");
  if (v === ZERO) return ZERO;
  return toHex(hash65(0x00, toBytes(norm(key, "key")), toBytes(v)));
}

function computeRootBytes(key: unknown, valueHash: unknown, proof: unknown): Uint8Array | null {
  if (!isHex32(key) || !isHex32(valueHash)) return null;
  if (proof === null || typeof proof !== "object") return null;
  const { bitmap, siblings } = proof as { bitmap: unknown; siblings: unknown };
  if (typeof bitmap !== "bigint" || bitmap < 0n || bitmap >> BigInt(DEPTH) !== 0n) return null;
  if (!Array.isArray(siblings)) return null;
  const bm = hexToBytes(bitmap.toString(16).padStart(64, "0"));
  const kb = toBytes(key);
  let h = leafBytes(kb, toBytes(valueHash));
  let j = 0;
  for (let d = 0; d < DEPTH; d++) {
    let s = ZERO_BYTES;
    if (bit(bm, d)) {
      if (j >= siblings.length) return null;
      const sx: unknown = siblings[j++];
      if (!isHex32(sx)) return null;
      s = toBytes(sx);
      if (isZero(s)) return null;
    }
    h = bit(kb, d) ? nodeBytes(s, h) : nodeBytes(h, s);
  }
  if (j !== siblings.length) return null;
  return h;
}

/** Returns null when the proof is non-canonical or any input is malformed; never throws. */
export function computeRoot(key: Hex, valueHash: Hex, proof: SmtProof): Hex | null {
  try {
    const r = computeRootBytes(key, valueHash, proof);
    return r === null ? null : toHex(r);
  } catch {
    return null;
  }
}

/** Returns false for a wrong, non-canonical or malformed proof; never throws. */
export function verifyProof(root: Hex, key: Hex, valueHash: Hex, proof: SmtProof): boolean {
  if (!isHex32(root)) return false;
  const r = computeRoot(key, valueHash, proof);
  return r !== null && r === root.toLowerCase();
}

// Compressed storage: only leaves and branching internal nodes (both children non-empty) are kept,
// plus a key -> leaf index. A branch at height h (1..256) splits its subtree on key bit h-1
// (bit clear -> left child). Every node caches `up`: its subtree hash lifted through empty siblings
// to just below its parent (height parent.h - 1), or to height 256 for the top node, so the tree
// root is top.up. A single-leaf subtree's hash is never stored per level; it is lifted on demand
// (<= 256 hashes). `up` is computed lazily: a mutation clears it (null) on the nodes it touches and
// on all their ancestors, and `root` / `prove` recompute only the cleared nodes. Invariant: a
// cleared node's ancestors are all cleared. A branch's `key` is any key that is or was in its
// subtree; only its bits >= h are read, and those are shared by the whole subtree.
interface Leaf {
  readonly kind: 0;
  readonly key: Uint8Array;
  value: Hex;
  up: Uint8Array | null;
}

interface Branch {
  readonly kind: 1;
  readonly h: number;
  readonly key: Uint8Array;
  left: TreeNode;
  right: TreeNode;
  up: Uint8Array | null;
}

type TreeNode = Leaf | Branch;

const heightOf = (n: TreeNode): number => (n.kind === 0 ? 0 : n.h);

/** Subtree hash at the node's own height (children must be up to date). */
function ownHash(n: TreeNode): Uint8Array {
  return n.kind === 0 ? leafBytes(n.key, toBytes(n.value)) : hash65(0x01, n.left.up!, n.right.up!);
}

/** Recompute cleared `up` values in n's subtree; `to` is n's lift target (parent.h - 1, or 256). */
function ensure(n: TreeNode, to: number): Uint8Array {
  if (n.up !== null) return n.up;
  if (n.kind === 1) {
    ensure(n.left, n.h - 1);
    ensure(n.right, n.h - 1);
  }
  n.up = lift(ownHash(n), n.key, heightOf(n), to);
  return n.up;
}

function clear(path: Branch[]): void {
  for (let i = path.length - 1; i >= 0 && path[i]!.up !== null; i--) path[i]!.up = null;
}

// Snapshot format "ARSMT1" (all integers big-endian). Stores the compressed tree with every node's cached
// `up` hash, so loading is a single O(n) pass with no keccak per node and `root` / `prove` work at once.
//   magic        6 bytes  "ARSMT1"
//   leafCount    u32
//   nodes        pre-order, absent when leafCount = 0:
//                  leaf   0x00 | key(32) | value(32) | up(32)              97 bytes
//                  branch 0x01 | h(u16, 1..256) | key(32) | up(32)         67 bytes, then left subtree, right subtree
//   checksum     keccak256 over everything before it (32 bytes; one bulk hash; detects accidental corruption only - integrity against a tampered row is enforced by the store's root check and proof verification)
// `up` is the node's hash lifted to just below its parent (to height 256 for the top node). A tree with leafCount
// leaves has leafCount - 1 branches, so the size is 6 + 4 + 97 L + 67 (L - 1) + 32 bytes.
const MAGIC = new TextEncoder().encode("ARSMT1");
const LEAF_BYTES = 97;
const BRANCH_BYTES = 67;

function writeNode(n: TreeNode, out: Uint8Array, at: number): number {
  if (n.kind === 0) {
    out[at] = 0;
    out.set(n.key, at + 1);
    out.set(toBytes(n.value), at + 33);
    out.set(n.up!, at + 65);
    return at + LEAF_BYTES;
  }
  out[at] = 1;
  out[at + 1] = n.h >> 8;
  out[at + 2] = n.h & 0xff;
  out.set(n.key, at + 3);
  out.set(n.up!, at + 35);
  return writeNode(n.right, out, writeNode(n.left, out, at + BRANCH_BYTES));
}

export class SparseMerkleTree {
  readonly #index = new Map<Hex, Leaf>();
  #top: TreeNode | null = null;

  /** Branches on the path from the top towards `kb`, top first. */
  #pathTo(kb: Uint8Array): Branch[] {
    const path: Branch[] = [];
    let n = this.#top;
    while (n !== null && n.kind === 1) {
      path.push(n);
      n = bit(kb, n.h - 1) ? n.right : n.left;
    }
    return path;
  }

  set(key: Hex, valueHash: Hex): void {
    const k = norm(key, "key");
    const v = norm(valueHash, "valueHash");
    if (v === ZERO) {
      this.#remove(k);
      return;
    }
    const existing = this.#index.get(k);
    if (existing !== undefined) {
      existing.value = v;
      existing.up = null;
      clear(this.#pathTo(existing.key));
      return;
    }
    const kb = toBytes(k);
    const leaf: Leaf = { kind: 0, key: kb, value: v, up: null };
    this.#index.set(k, leaf);
    if (this.#top === null) {
      this.#top = leaf;
      return;
    }
    // Descend while the new key shares the node's prefix (all bits >= the node's height).
    const path: Branch[] = [];
    let n: TreeNode = this.#top;
    let d = highestDiffBit(kb, n.key);
    while (n.kind === 1 && d < n.h) {
      path.push(n);
      n = bit(kb, n.h - 1) ? n.right : n.left;
      d = highestDiffBit(kb, n.key);
    }
    // n diverges from kb at bit d >= height(n): a new branch at height d+1 joins them.
    const b: Branch = bit(kb, d)
      ? { kind: 1, h: d + 1, key: kb, left: n, right: leaf, up: null }
      : { kind: 1, h: d + 1, key: kb, left: leaf, right: n, up: null };
    const parent = path.at(-1);
    if (parent === undefined) this.#top = b;
    else if (parent.left === n) parent.left = b;
    else parent.right = b;
    n.up = null; // its lift target changed
    clear(path);
  }

  delete(key: Hex): void {
    this.set(key, ZERO);
  }

  #remove(k: Hex): void {
    const leaf = this.#index.get(k);
    if (leaf === undefined) return;
    this.#index.delete(k);
    const path = this.#pathTo(leaf.key);
    const p = path.pop();
    if (p === undefined) {
      this.#top = null;
      return;
    }
    const sib = p.left === leaf ? p.right : p.left;
    const g = path.at(-1);
    if (g === undefined) this.#top = sib;
    else if (g.left === p) g.left = sib;
    else g.right = sib;
    sib.up = null; // its lift target changed
    clear(path);
  }

  get(key: Hex): Hex | undefined {
    return this.#index.get(norm(key, "key"))?.value;
  }

  get root(): Hex {
    return this.#top === null ? ZERO : toHex(ensure(this.#top, DEPTH));
  }

  get size(): number {
    return this.#index.size;
  }

  prove(key: Hex): SmtProof {
    const kb = toBytes(norm(key, "key"));
    if (this.#top !== null) ensure(this.#top, DEPTH);
    const found: { d: number; h: Uint8Array }[] = []; // descending height
    let n = this.#top;
    while (n !== null) {
      const d = highestDiffBit(kb, n.key);
      if (n.kind === 1 && d < n.h) {
        const right = bit(kb, n.h - 1) === 1;
        found.push({ d: n.h - 1, h: (right ? n.left : n.right).up! });
        n = right ? n.right : n.left;
        continue;
      }
      // kb leaves n's prefix at bit d: subtree n, lifted to height d, is the only sibling left.
      if (d >= 0) found.push({ d, h: lift(ownHash(n), n.key, heightOf(n), d) });
      break;
    }
    let bitmap = 0n;
    const siblings: Hex[] = [];
    for (let i = found.length - 1; i >= 0; i--) {
      bitmap |= 1n << BigInt(found[i]!.d);
      siblings.push(toHex(found[i]!.h));
    }
    return { bitmap, siblings };
  }

  /** Serialises the tree (format above). Brings all cached hashes up to date first. */
  toSnapshot(): Uint8Array {
    const l = this.#index.size;
    const body = l === 0 ? 10 : 10 + LEAF_BYTES * l + BRANCH_BYTES * (l - 1);
    const out = new Uint8Array(body + 32);
    out.set(MAGIC, 0);
    new DataView(out.buffer).setUint32(6, l);
    if (this.#top !== null) {
      ensure(this.#top, DEPTH);
      if (writeNode(this.#top, out, 10) !== body) throw new Error("snapshot size mismatch");
    }
    out.set(keccak(out.subarray(0, body)), body);
    return out;
  }

  /** Restores a tree from toSnapshot() output in O(n) without re-hashing nodes. Throws on any corruption. */
  static fromSnapshot(bytes: Uint8Array): SparseMerkleTree {
    if (!(bytes instanceof Uint8Array) || bytes.length < 42) throw new Error("snapshot: truncated");
    for (let i = 0; i < 6; i++) if (bytes[i] !== MAGIC[i]) throw new Error("snapshot: bad header or unsupported version");
    const body = bytes.length - 32;
    const sum = keccak(bytes.subarray(0, body));
    for (let i = 0; i < 32; i++) if (sum[i] !== bytes[body + i]) throw new Error("snapshot: checksum mismatch");
    const count = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getUint32(6);
    const t = new SparseMerkleTree();
    if (count === 0) {
      if (body !== 10) throw new Error("snapshot: trailing bytes");
      return t;
    }
    if (body !== 10 + LEAF_BYTES * count + BRANCH_BYTES * (count - 1)) throw new Error("snapshot: size does not match leaf count");
    let at = 10;
    const read = (h: Uint8Array, from: number): Uint8Array => h.slice(from, from + 32);
    // `parent` is the branch the node hangs under (null for the top); `right` says which side.
    const readNode = (parent: Branch | null, right: boolean): TreeNode => {
      if (at >= body) throw new Error("snapshot: truncated");
      const tag = bytes[at]!;
      let node: TreeNode;
      if (tag === 0) {
        if (at + LEAF_BYTES > body) throw new Error("snapshot: truncated");
        const value = toHex(bytes.subarray(at + 33, at + 65));
        if (value === ZERO) throw new Error("snapshot: zero-valued leaf");
        const leaf: Leaf = { kind: 0, key: read(bytes, at + 1), value, up: read(bytes, at + 65) };
        const k = toHex(leaf.key);
        if (t.#index.has(k)) throw new Error("snapshot: duplicate key");
        t.#index.set(k, leaf);
        at += LEAF_BYTES;
        node = leaf;
      } else if (tag === 1) {
        if (at + BRANCH_BYTES > body) throw new Error("snapshot: truncated");
        const h = (bytes[at + 1]! << 8) | bytes[at + 2]!;
        if (h < 1 || h > DEPTH || (parent !== null && h >= parent.h)) throw new Error("snapshot: bad branch height"); // before recursing: bounds depth
        const b = { kind: 1, h, key: read(bytes, at + 3), left: null as unknown as TreeNode, right: null as unknown as TreeNode, up: read(bytes, at + 35) } satisfies Branch;
        at += BRANCH_BYTES;
        b.left = readNode(b, false);
        b.right = readNode(b, true);
        node = b;
      } else {
        throw new Error("snapshot: bad node tag");
      }
      if (parent !== null) {
        // the child must lie inside the parent's prefix and on the side it hangs from
        if (heightOf(node) >= parent.h) throw new Error("snapshot: bad node height");
        if (highestDiffBit(node.key, parent.key) >= parent.h) throw new Error("snapshot: node outside its parent's prefix");
        if (bit(node.key, parent.h - 1) !== (right ? 1 : 0)) throw new Error("snapshot: node on the wrong side");
      }
      return node;
    };
    t.#top = readNode(null, false);
    if (at !== body) throw new Error("snapshot: trailing bytes");
    if (t.#index.size !== count) throw new Error("snapshot: leaf count mismatch");
    return t;
  }

  /** Every non-zero leaf once, ascending by key (uint256 order). Walks the tree in order; no hashing. */
  *entries(): IterableIterator<[Hex, Hex]> {
    // left child = key bit h-1 clear, so left-before-right is ascending
    const stack: TreeNode[] = [];
    if (this.#top !== null) stack.push(this.#top);
    while (stack.length > 0) {
      const n = stack.pop()!;
      if (n.kind === 0) yield [toHex(n.key), n.value];
      else stack.push(n.right, n.left);
    }
  }
}

/**
 * A read-only tree over toSnapshot() bytes, without building nodes: `root`, `size`, `get`, `prove` and `entries` give
 * exactly what SparseMerkleTree.fromSnapshot(bytes) would, but it keeps only the bytes plus a branch index (8 bytes per
 * branch), about 170 bytes per leaf instead of ~2 KB. `get` / `prove` walk one path (at most 256 nodes, usually ~20-40)
 * with no hashing except the final lift, so a proof costs microseconds. Loading checks the same things fromSnapshot
 * does (header, checksum, size, heights, prefixes, sides, no zero-valued leaf) and throws on any of them. The caller
 * must not change `bytes` afterwards (the tree reads them in place).
 */
export class SnapshotTree {
  readonly #b: Uint8Array;
  readonly #count: number;
  readonly #body: number;
  /** Offsets of the branches in pre-order (ascending), and the offset of each one's right child. */
  readonly #branchAt: Uint32Array;
  readonly #rightAt: Uint32Array;

  private constructor(b: Uint8Array, count: number, body: number, branchAt: Uint32Array, rightAt: Uint32Array) {
    this.#b = b;
    this.#count = count;
    this.#body = body;
    this.#branchAt = branchAt;
    this.#rightAt = rightAt;
  }

  static fromSnapshot(bytes: Uint8Array): SnapshotTree {
    if (!(bytes instanceof Uint8Array) || bytes.length < 42) throw new Error("snapshot: truncated");
    for (let i = 0; i < 6; i++) if (bytes[i] !== MAGIC[i]) throw new Error("snapshot: bad header or unsupported version");
    const body = bytes.length - 32;
    const sum = keccak(bytes.subarray(0, body));
    for (let i = 0; i < 32; i++) if (sum[i] !== bytes[body + i]) throw new Error("snapshot: checksum mismatch");
    const count = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getUint32(6);
    if (count === 0) {
      if (body !== 10) throw new Error("snapshot: trailing bytes");
      return new SnapshotTree(bytes, 0, body, new Uint32Array(0), new Uint32Array(0));
    }
    if (body !== 10 + LEAF_BYTES * count + BRANCH_BYTES * (count - 1)) throw new Error("snapshot: size does not match leaf count");
    const branchAt = new Uint32Array(count - 1);
    const rightAt = new Uint32Array(count - 1);
    let branches = 0;
    let leaves = 0;
    let at = 10;
    const key = (off: number): Uint8Array => bytes.subarray(off, off + 32);
    // parentAt: the offset of the branch the node hangs under (-1 for the top); recursion depth <= 256 (heights fall)
    const readNode = (parentAt: number, parentH: number, right: boolean): void => {
      if (at >= body) throw new Error("snapshot: truncated");
      const me = at;
      const tag = bytes[me]!;
      let h: number;
      let keyAt: number;
      if (tag === 0) {
        if (me + LEAF_BYTES > body) throw new Error("snapshot: truncated");
        if (isZero(bytes.subarray(me + 33, me + 65))) throw new Error("snapshot: zero-valued leaf");
        h = 0;
        keyAt = me + 1;
        at += LEAF_BYTES;
        leaves++;
      } else if (tag === 1) {
        if (me + BRANCH_BYTES > body) throw new Error("snapshot: truncated");
        h = (bytes[me + 1]! << 8) | bytes[me + 2]!;
        if (h < 1 || h > DEPTH || (parentAt >= 0 && h >= parentH)) throw new Error("snapshot: bad branch height"); // before recursing: bounds depth
        keyAt = me + 3;
        if (branches >= count - 1) throw new Error("snapshot: leaf count mismatch");
        const i = branches++;
        branchAt[i] = me;
        at += BRANCH_BYTES;
        readNode(me, h, false);
        rightAt[i] = at;
        readNode(me, h, true);
      } else {
        throw new Error("snapshot: bad node tag");
      }
      if (parentAt >= 0) {
        if (h >= parentH) throw new Error("snapshot: bad node height");
        if (highestDiffBit(key(keyAt), key(parentAt + 3)) >= parentH) throw new Error("snapshot: node outside its parent's prefix");
        if (bit(key(keyAt), parentH - 1) !== (right ? 1 : 0)) throw new Error("snapshot: node on the wrong side");
      }
    };
    readNode(-1, DEPTH + 1, false);
    if (at !== body) throw new Error("snapshot: trailing bytes");
    if (leaves !== count || branches !== count - 1) throw new Error("snapshot: leaf count mismatch");
    return new SnapshotTree(bytes, count, body, branchAt, rightAt);
  }

  get size(): number {
    return this.#count;
  }

  /** Bytes held: the snapshot plus the branch index (what a cache should count). */
  get byteSize(): number {
    return this.#b.byteLength + this.#branchAt.byteLength + this.#rightAt.byteLength;
  }

  get root(): Hex {
    return this.#count === 0 ? ZERO : toHex(this.#up(10));
  }

  #isLeaf(n: number): boolean {
    return this.#b[n] === 0;
  }

  #h(n: number): number {
    return this.#isLeaf(n) ? 0 : (this.#b[n + 1]! << 8) | this.#b[n + 2]!;
  }

  #key(n: number): Uint8Array {
    const k = this.#isLeaf(n) ? n + 1 : n + 3;
    return this.#b.subarray(k, k + 32);
  }

  #up(n: number): Uint8Array {
    const u = this.#isLeaf(n) ? n + 65 : n + 35;
    return this.#b.subarray(u, u + 32);
  }

  #left(n: number): number {
    return n + BRANCH_BYTES;
  }

  #right(n: number): number {
    let lo = 0;
    let hi = this.#branchAt.length - 1;
    while (lo <= hi) {
      const mid = (lo + hi) >> 1;
      const v = this.#branchAt[mid]!;
      if (v === n) return this.#rightAt[mid]!;
      if (v < n) lo = mid + 1;
      else hi = mid - 1;
    }
    throw new Error("snapshot: branch not indexed");
  }

  #ownHash(n: number): Uint8Array {
    if (this.#isLeaf(n)) return leafBytes(this.#key(n), this.#b.subarray(n + 33, n + 65));
    return hash65(0x01, this.#up(this.#left(n)), this.#up(this.#right(n)));
  }

  get(key: Hex): Hex | undefined {
    if (this.#count === 0) return undefined;
    const kb = toBytes(norm(key, "key"));
    let n = 10;
    while (!this.#isLeaf(n)) n = bit(kb, this.#h(n) - 1) ? this.#right(n) : this.#left(n);
    return highestDiffBit(kb, this.#key(n)) === -1 ? toHex(this.#b.subarray(n + 33, n + 65)) : undefined;
  }

  prove(key: Hex): SmtProof {
    const kb = toBytes(norm(key, "key"));
    const found: { d: number; h: Uint8Array }[] = []; // descending height
    let n = this.#count === 0 ? -1 : 10;
    while (n >= 0) {
      const d = highestDiffBit(kb, this.#key(n));
      const h = this.#h(n);
      if (!this.#isLeaf(n) && d < h) {
        const right = bit(kb, h - 1) === 1;
        const l = this.#left(n);
        const r = this.#right(n);
        found.push({ d: h - 1, h: this.#up(right ? l : r) });
        n = right ? r : l;
        continue;
      }
      // kb leaves n's prefix at bit d: subtree n, lifted to height d, is the only sibling left.
      if (d >= 0) found.push({ d, h: lift(this.#ownHash(n), this.#key(n), h, d) });
      break;
    }
    let bitmap = 0n;
    const siblings: Hex[] = [];
    for (let i = found.length - 1; i >= 0; i--) {
      bitmap |= 1n << BigInt(found[i]!.d);
      siblings.push(toHex(found[i]!.h));
    }
    return { bitmap, siblings };
  }

  /** Every leaf once, ascending by key: pre-order with left before right is key order. One pass over the bytes. */
  *entries(): IterableIterator<[Hex, Hex]> {
    let at = 10;
    while (at < this.#body) {
      if (this.#b[at] === 0) {
        yield [toHex(this.#b.subarray(at + 1, at + 33)), toHex(this.#b.subarray(at + 33, at + 65))];
        at += LEAF_BYTES;
      } else {
        at += BRANCH_BYTES;
      }
    }
  }
}
