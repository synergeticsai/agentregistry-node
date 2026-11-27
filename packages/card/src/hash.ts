import { keccak_256 } from "@noble/hashes/sha3.js";
import { bytesToHex } from "@noble/hashes/utils.js";
import { canonicalCardBytes } from "./sign.ts";
import { normalizeCard, parseCard, type AgentCard } from "./schema.ts";

export type Hex = `0x${string}`;

/** keccak256(JCS(normalized card without signatures)). Merkle leaf input. Throws CardError on an invalid card. */
export function cardHash(card: AgentCard): Hex {
  return `0x${bytesToHex(keccak_256(canonicalCardBytes(normalizeCard(parseCard(card)))))}`;
}
