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
