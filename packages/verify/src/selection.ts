import { agentKey, ZERO } from "@ar/merkle";
import { encodeAbiParameters, encodePacked, getAddress, isAddress, keccak256, stringToHex, type Address, type Hex } from "viem";
import { wellFormed } from "./lookup.ts";

const IS_HEX32 = /^0x[0-9a-fA-F]{64}$/;

/** Lowercased, de-duplicated, ascending as uint160 (equal-length lowercase hex sorts like the number). Throws on a bad address. */
function canonicalSet(operators: readonly string[]): Address[] {
  if (!Array.isArray(operators)) throw new Error("operators is not an array");
  const set = new Set<string>();
  for (const o of operators) {
    if (typeof o !== "string" || !isAddress(o, { strict: false })) throw new Error(`not an address: ${String(o)}`);
    set.add(o.toLowerCase());
  }
  return [...set].sort() as Address[];
}

/**
 * The resolver-set commitment of an epoch (plan "Resolver set"): keccak256(abi.encode(address[] operators)) with the
 * operators lowercased, de-duplicated and sorted ascending as uint160; ZERO for the empty set. Throws on a bad address.
 */
export function resolverSetRoot(operators: Address[]): Hex {
  const set = canonicalSet(operators);
  if (set.length === 0) return ZERO;
  return keccak256(encodeAbiParameters([{ type: "address[]" }], [set]));
}

/** The selection query key of a resolve: agentKey(registryId, NFC(agentId)). Throws on a malformed input. */
export function resolveQueryKey(registryId: Hex, agentId: string): Hex {
  if (typeof registryId !== "string" || !IS_HEX32.test(registryId)) throw new Error("registryId is not 32-byte hex");
  if (typeof agentId !== "string" || agentId === "" || !wellFormed(agentId)) throw new Error("invalid_agent_id");
  return agentKey(registryId.toLowerCase() as Hex, agentId.normalize("NFC"));
}

/**
 * The selection query key of a search:
 * keccak256(utf8("search:" + minLevel + ":" + NFC(q).trim().toLowerCase().replace(/\s+/g, " "))).
 * Throws when minLevel is not a non-negative integer or q is not a well-formed string.
 */
export function searchQueryKey(q: string, minLevel: number): Hex {
  if (typeof q !== "string" || !wellFormed(q)) throw new Error("q is not a well-formed string");
  if (!Number.isSafeInteger(minLevel) || minLevel < 0) throw new Error("minLevel is not a non-negative integer");
  const norm = q.normalize("NFC").trim().toLowerCase().replace(/\s+/g, " ");
  return keccak256(stringToHex(`search:${minLevel}:${norm}`));
}

/**
 * The rendezvous ranking: score_i = uint256(keccak256(abi.encodePacked(bytes32 randomness, bytes32 queryKey, address
 * operator_i))), highest first; on a tie the lower address first. Operators are de-duplicated (case-insensitive) and
 * returned checksummed. Throws on malformed input.
 */
export function rankResolvers(randomness: Hex, queryKey: Hex, operators: Address[]): Address[] {
  if (typeof randomness !== "string" || !IS_HEX32.test(randomness)) throw new Error("randomness is not 32-byte hex");
  if (typeof queryKey !== "string" || !IS_HEX32.test(queryKey)) throw new Error("queryKey is not 32-byte hex");
  const scored = canonicalSet(operators).map((op) => ({ op, score: BigInt(keccak256(encodePacked(["bytes32", "bytes32", "address"], [randomness, queryKey, op]))) }));
  scored.sort((x, y) => (x.score !== y.score ? (x.score > y.score ? -1 : 1) : x.op < y.op ? -1 : x.op > y.op ? 1 : 0));
  return scored.map((s) => getAddress(s.op));
}

export interface SelectionCheck {
  operators: Address[];
  /** the set root committed for the epoch (resolver_sets / the epoch's commitment) */
  setRoot: Hex;
  /** beaconRandomness of the verified drand beacon */
  randomness: Hex;
  queryKey: Hex;
  /** the operator whose answer is being accepted */
  operator: Address;
  /** default 3 (RESOLVER_ATTEMPTS) */
  maxRank?: number;
}

/**
 * Checks that `operator` was a legitimate pick: `operators` hashes to `setRoot`, the operator is in the set, and its
 * rank under (randomness, queryKey) is at most `maxRank` (default 3). `rank` is the operator's 1-based rank (null when it
 * is not in the set or the input is malformed). Never throws.
 */
export function verifySelection(s: SelectionCheck): { ok: boolean; rank: number | null; reasons: string[] } {
  try {
    if (typeof s !== "object" || s === null) return { ok: false, rank: null, reasons: ["malformed selection: not an object"] };
    const maxRank = s.maxRank ?? 3;
    if (!Number.isSafeInteger(maxRank) || maxRank < 1) return { ok: false, rank: null, reasons: ["malformed selection: maxRank is not a positive integer"] };
    if (typeof s.setRoot !== "string" || !IS_HEX32.test(s.setRoot)) return { ok: false, rank: null, reasons: ["malformed selection: setRoot is not 32-byte hex"] };
    if (typeof s.operator !== "string" || !isAddress(s.operator, { strict: false })) return { ok: false, rank: null, reasons: ["malformed selection: operator is not an address"] };
    const reasons: string[] = [];
    if (resolverSetRoot(s.operators) !== s.setRoot.toLowerCase()) reasons.push("operator set does not match setRoot");
    const ranked = rankResolvers(s.randomness, s.queryKey, s.operators);
    const i = ranked.findIndex((op) => op.toLowerCase() === s.operator.toLowerCase());
    if (i < 0) return { ok: false, rank: null, reasons: [...reasons, "operator is not in the resolver set"] };
    const rank = i + 1;
    if (rank > maxRank) reasons.push(`rank ${rank} is above maxRank ${maxRank}`);
    return { ok: reasons.length === 0, rank, reasons };
  } catch (e) {
    return { ok: false, rank: null, reasons: [`malformed selection: ${e instanceof Error ? e.message : String(e)}`] };
  }
}

/* ------------------------------------------------------------------ protocol v2: weighted selection (P7b-5) */

/** A member of a v2 resolver set: its operator and its committed weight (uint32, 1..2^32 − 1). */
export interface WeightedMember {
  operator: string;
  weight: number;
}

const U32_MAX = 0xffff_ffff;
const TWO_128 = 1n << 128n;

/** Lowercased, ascending as uint160; throws on a bad address, a duplicate operator or a weight outside 1..2^32 − 1. */
function canonicalWeighted(members: readonly WeightedMember[]): { operator: Address; weight: number }[] {
  if (!Array.isArray(members)) throw new Error("members is not an array");
  const seen = new Set<string>();
  const out: { operator: Address; weight: number }[] = [];
  for (const m of members) {
    if (typeof m !== "object" || m === null || typeof m.operator !== "string" || !isAddress(m.operator, { strict: false })) throw new Error(`not an address: ${String(m?.operator)}`);
    if (!Number.isSafeInteger(m.weight) || m.weight < 1 || m.weight > U32_MAX) throw new Error(`weight of ${m.operator} is not 1..2^32-1`);
    const op = m.operator.toLowerCase();
    if (seen.has(op)) throw new Error(`duplicate operator ${op}`);
    seen.add(op);
    out.push({ operator: op as Address, weight: m.weight });
  }
  return out.sort((a, b) => (a.operator < b.operator ? -1 : a.operator > b.operator ? 1 : 0));
}

/**
 * The v2 resolver-set commitment (smartcontracts/README "Resolver selection, protocol v2"):
 * keccak256(abi.encode(uint8(2), address[] operators, uint32[] weights)), operators lowercased and ascending as uint160,
 * weights in the same order; ZERO for the empty set. Throws on a bad address, a duplicate or a weight outside 1..2^32−1.
 */
export function resolverSetRootV2(members: readonly WeightedMember[]): Hex {
  const set = canonicalWeighted(members);
  if (set.length === 0) return ZERO;
  return keccak256(encodeAbiParameters([{ type: "uint8" }, { type: "address[]" }, { type: "uint32[]" }], [2, set.map((m) => m.operator), set.map((m) => m.weight)]));
}

/**
 * floor(log2(x) × 2^64) for 1 <= x <= 2^256, exactly as specified (integer part = bit length − 1; the fraction by 64
 * squarings of the mantissa held in [2^127, 2^128), truncating).
 */
export function log2Fixed64(x: bigint): bigint {
  if (typeof x !== "bigint" || x < 1n || x > 1n << 256n) throw new Error("x out of range");
  const n = BigInt(x.toString(2).length - 1);
  let y = n <= 127n ? x << (127n - n) : x >> (n - 127n);
  let frac = 0n;
  for (let i = 1n; i <= 64n; i++) {
    y = (y * y) >> 127n;
    if (y >= TWO_128) {
      y >>= 1n;
      frac |= 1n << (64n - i);
    }
  }
  return (n << 64n) | frac;
}

/**
 * The v2 draw of one member: d = 256·2^64 − log2Fixed64(h + 1), h = uint256(keccak256(abi.encodePacked(bytes32
 * randomness, bytes32 queryKey, address operator))). d / 2^64 / log2(e) is −ln(u) for u = (h + 1) / 2^256 uniform in
 * (0, 1]; the member's key is d / weight (an exponential race: member i comes first with probability weight_i / Σ weight).
 */
export function drawV2(randomness: Hex, queryKey: Hex, operator: Address): bigint {
  const h = BigInt(keccak256(encodePacked(["bytes32", "bytes32", "address"], [randomness, queryKey, operator])));
  return (256n << 64n) - log2Fixed64(h + 1n);
}

/**
 * The v2 weighted rendezvous ranking: ascending by d_i / weight_i, compared exactly as d_i × weight_j < d_j × weight_i;
 * on a tie the lower address first. Returns checksummed operators. Throws on malformed input.
 */
export function rankResolversWeighted(randomness: Hex, queryKey: Hex, members: readonly WeightedMember[]): Address[] {
  if (typeof randomness !== "string" || !IS_HEX32.test(randomness)) throw new Error("randomness is not 32-byte hex");
  if (typeof queryKey !== "string" || !IS_HEX32.test(queryKey)) throw new Error("queryKey is not 32-byte hex");
  const scored = canonicalWeighted(members).map((m) => ({ op: m.operator, w: BigInt(m.weight), d: drawV2(randomness.toLowerCase() as Hex, queryKey.toLowerCase() as Hex, m.operator) }));
  scored.sort((x, y) => {
    const l = x.d * y.w;
    const r = y.d * x.w;
    return l !== r ? (l < r ? -1 : 1) : x.op < y.op ? -1 : x.op > y.op ? 1 : 0;
  });
  return scored.map((s) => getAddress(s.op));
}

/** A v2 selection check: `members` (operators and weights) must hash to `setRoot` with resolverSetRootV2. */
export interface WeightedSelectionCheck {
  members: WeightedMember[];
  setRoot: Hex;
  randomness: Hex;
  queryKey: Hex;
  operator: Address;
  maxRank?: number;
}

/** verifySelection for protocol v2 (weighted). Never throws. */
export function verifySelectionV2(s: WeightedSelectionCheck): { ok: boolean; rank: number | null; reasons: string[] } {
  try {
    if (typeof s !== "object" || s === null) return { ok: false, rank: null, reasons: ["malformed selection: not an object"] };
    const maxRank = s.maxRank ?? 3;
    if (!Number.isSafeInteger(maxRank) || maxRank < 1) return { ok: false, rank: null, reasons: ["malformed selection: maxRank is not a positive integer"] };
    if (typeof s.setRoot !== "string" || !IS_HEX32.test(s.setRoot)) return { ok: false, rank: null, reasons: ["malformed selection: setRoot is not 32-byte hex"] };
    if (typeof s.operator !== "string" || !isAddress(s.operator, { strict: false })) return { ok: false, rank: null, reasons: ["malformed selection: operator is not an address"] };
    const reasons: string[] = [];
    if (resolverSetRootV2(s.members) !== s.setRoot.toLowerCase()) reasons.push("member set does not match setRoot");
    const ranked = rankResolversWeighted(s.randomness, s.queryKey, s.members);
    const i = ranked.findIndex((op) => op.toLowerCase() === s.operator.toLowerCase());
    if (i < 0) return { ok: false, rank: null, reasons: [...reasons, "operator is not in the resolver set"] };
    const rank = i + 1;
    if (rank > maxRank) reasons.push(`rank ${rank} is above maxRank ${maxRank}`);
    return { ok: reasons.length === 0, rank, reasons };
  } catch (e) {
    return { ok: false, rank: null, reasons: [`malformed selection: ${e instanceof Error ? e.message : String(e)}`] };
  }
}

/**
 * The root of a stored set, by protocol: v2 (resolverSetRootV2) when every member carries a weight, v1 (resolverSetRoot)
 * when none does; throws when only some do.
 */
export function setRootOf(members: readonly { operator: string; weight?: number | null }[]): Hex {
  const weighted = members.filter((m) => m.weight !== undefined && m.weight !== null);
  if (weighted.length && weighted.length !== members.length) throw new Error("a resolver set mixes weighted and unweighted members");
  return weighted.length ? resolverSetRootV2(members as WeightedMember[]) : resolverSetRoot(members.map((m) => m.operator as Address));
}

/** The ranking of a stored set, by protocol (see setRootOf). */
export function rankSet(randomness: Hex, queryKey: Hex, members: readonly { operator: string; weight?: number | null }[]): Address[] {
  const weighted = members.some((m) => m.weight !== undefined && m.weight !== null);
  return weighted ? rankResolversWeighted(randomness, queryKey, members as WeightedMember[]) : rankResolvers(randomness, queryKey, members.map((m) => m.operator as Address));
}

/** The sum the integer v2 weights of a capped set are scaled to (each weight fits uint32). */
export const WEIGHT_SCALE = 1_000_000_000;

/**
 * Traffic caps on raw weights (P7b-5; computed by the worker before it commits the set, never by clients): each member's
 * share of the total weight is at most its cap (basis points; new node 50 = 0.5% for its first 90 days, every operator
 * 1 000 = 10% from GA), by water-filling: capped members get exactly cap × total, the rest keep their raw proportions.
 * A cap set that cannot hold (the capped members' caps sum to 100% or more, or every member would be capped) leaves the
 * weights uncapped. Returns integer
 * weights (each ≥ 1) scaled so they sum to about WEIGHT_SCALE, in the input order.
 */
export function capWeights(members: readonly { operator: string; raw: number; capBps?: number | null }[]): { operator: string; weight: number }[] {
  const raw = members.map((m) => (Number.isFinite(m.raw) && m.raw > 0 ? m.raw : 0));
  const cap = members.map((m) => (m.capBps === undefined || m.capBps === null ? 1 : Math.min(1, Math.max(0, m.capBps / 10_000))));
  const capped = new Set<number>();
  let w = [...raw];
  for (let round = 0; round <= members.length; round++) {
    const capSum = [...capped].reduce((a, i) => a + cap[i]!, 0);
    // infeasible: the capped caps reach 100%, or every member would be capped (their caps sum below 100%)
    if (capSum >= 1 || capped.size === raw.length) { w = [...raw]; break; }
    const freeSum = raw.reduce((a, x, i) => (capped.has(i) ? a : a + x), 0);
    const total = freeSum / (1 - capSum);
    let changed = false;
    for (let i = 0; i < raw.length; i++) {
      if (!capped.has(i) && total > 0 && raw[i]! / total > cap[i]!) { capped.add(i); changed = true; }
    }
    if (!changed) {
      w = raw.map((x, i) => (capped.has(i) ? cap[i]! * total : x));
      break;
    }
  }
  const sum = w.reduce((a, x) => a + x, 0);
  return members.map((m, i) => ({ operator: m.operator, weight: sum > 0 ? Math.max(1, Math.floor((w[i]! * WEIGHT_SCALE) / sum)) : 1 }));
}
