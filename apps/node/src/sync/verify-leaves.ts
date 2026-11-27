import type { KeyObject } from "node:crypto";
import { EXT, cardHash, getExtension, verifyCard, type AgentCard, type IdentityParams } from "@ar/card";
import { ZERO, agentKey, agentValueHash, type Hex, type Tier } from "@ar/merkle";
import type { SyncLeaf } from "@ar/shared";
import { keccak256, stringToHex } from "viem";

/**
 * Leaf verification for node sync (P4 Task 10, SECURITY-CRITICAL). The sync API is not trusted: every leaf a node takes
 * into its trees is checked here, with the same @ar/merkle / @ar/card functions the API and the worker build leaves with
 * (spec §8.12), never re-derived encodings:
 *  - key == agentKey(registryId, NFC(agentId)), and the card's identity extension (when present) names that agent and registry;
 *  - cardHash(card) == leaf.cardHash and agentValueHash(cardHash, tier, status, kyaCredHash, updatedEpoch) == valueHash;
 *  - the card's JWS verifies with a key of the leaf's OWN registry (kid `<registryId>#<version>`), and only with a key from
 *    `keys`, which sync.ts fills from RegistryDirectory.keyAt(registryId, version) on chain (never from the API's list);
 *  - the KYA credential, when given, is the one the leaf commits to (keccak256(utf8(jwt)) == kyaCredHash).
 * A leaf with no card ("opaque") is counted in the tree and never answered; whatever it does carry (inputs, agent id,
 * credential) must still be consistent. Any inconsistency fails the leaf (and sync.ts refuses the epoch): a node never serves data it cannot prove.
 */

export type LeafCheck = { ok: true } | { ok: false; reason: string };

const HEX32 = /^0x[0-9a-f]{64}$/;
const DEC = /^(0|[1-9][0-9]{0,19})$/;
const UINT64_MAX = (1n << 64n) - 1n;
/** kid `0x<registryId>#<version>`, version a uint32 */
const KID = /^(0x[0-9a-f]{64})#([1-9][0-9]{0,9})$/;
const UINT32_MAX = 2 ** 32 - 1;

const fail = (reason: string): LeafCheck => ({ ok: false, reason });
const isObj = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

/** The parts of a kid: its registry and its key version (null when it is not a registry kid). */
export function parseKid(kid: string): { registryId: Hex; version: number } | null {
  const m = KID.exec(kid);
  if (!m) return null;
  const version = Number(m[2]);
  return version <= UINT32_MAX ? { registryId: m[1] as Hex, version } : null;
}

/**
 * Most signatures a card may carry (P4-R21). Signatures are outside cardHash, so an untrusted API can append any number
 * without changing a root; each would cost a key lookup. Registry-signed cards carry one (the API strips old ones).
 */
export const MAX_CARD_SIGNATURES = 8;

/** True when a card carries more than MAX_CARD_SIGNATURES signatures. */
export const tooManySignatures = (card: unknown): boolean =>
  isObj(card) && Array.isArray(card.signatures) && card.signatures.length > MAX_CARD_SIGNATURES;

/** The kids a card's signatures name (protected headers that do not parse are skipped: verifyCard rejects them). */
export function cardKids(card: unknown): string[] {
  if (!isObj(card) || !Array.isArray(card.signatures)) return [];
  const out = new Set<string>();
  for (const s of card.signatures) {
    if (!isObj(s) || typeof s.protected !== "string" || s.protected.length > 4096) continue;
    try {
      const h: unknown = JSON.parse(Buffer.from(s.protected, "base64url").toString("utf8"));
      if (isObj(h) && typeof h.kid === "string") out.add(h.kid);
    } catch {
      /* not a header */
    }
  }
  return [...out];
}

/** String.prototype.isWellFormed: a lone surrogate has no UTF-8 encoding, so agentKey would hash something else. */
const wellFormed = (s: string) => (s as string & { isWellFormed(): boolean }).isWellFormed();

/**
 * Verifies one non-removed leaf of a snapshot or delta page. `keys` maps a kid to the public key RegistryDirectory holds
 * for it (the only keys a card may verify with); `mismatched` names kids the API listed with a different key than the
 * chain (for the reason only); `epoch`, when given, bounds updatedEpoch. Never throws.
 */
export async function verifyLeaf(l: SyncLeaf, keys: ReadonlyMap<string, KeyObject>, o: { epoch?: bigint; mismatched?: ReadonlySet<string> } = {}): Promise<LeafCheck> {
  try {
    if (!isObj(l)) return fail("malformed: not an object");
    for (const f of ["registryId", "key", "valueHash"] as const) if (typeof l[f] !== "string" || !HEX32.test(l[f])) return fail(`malformed: ${f} is not lowercase 32-byte hex`);
    if (l.valueHash === ZERO) return fail("malformed: a zero value is a removal, not a leaf");

    const inputs = [l.cardHash, l.tier, l.status, l.kyaCredHash, l.updatedEpoch];
    if (inputs.every((x) => x === null)) {
      // opaque without inputs: the API keeps no version of this leaf (counted, never answered)
      if (l.card !== null || l.agentId !== null || l.id !== null || l.kya !== null) return fail("malformed: an agent or card without leaf inputs");
      return { ok: true };
    }
    if (inputs.some((x) => x === null)) return fail("malformed: leaf inputs are partly missing");
    if (typeof l.cardHash !== "string" || !HEX32.test(l.cardHash)) return fail("malformed: cardHash");
    if (typeof l.kyaCredHash !== "string" || !HEX32.test(l.kyaCredHash)) return fail("malformed: kyaCredHash");
    if (!Number.isInteger(l.tier) || l.tier! < 0 || l.tier! > 4) return fail("malformed: tier is not 0..4");
    if (l.status !== 1 && l.status !== 2) return fail("malformed: status is not 1 (listed) or 2 (suspended)");
    if (typeof l.updatedEpoch !== "string" || !DEC.test(l.updatedEpoch) || BigInt(l.updatedEpoch) > UINT64_MAX) return fail("malformed: updatedEpoch");
    const updatedEpoch = BigInt(l.updatedEpoch);
    if (o.epoch !== undefined && updatedEpoch > o.epoch) return fail(`value_hash: updatedEpoch ${updatedEpoch} is after the epoch ${o.epoch}`);
    const value = agentValueHash({ cardHash: l.cardHash as Hex, tier: l.tier as Tier, status: l.status, kyaCredHash: l.kyaCredHash as Hex, updatedEpoch });
    if (value !== l.valueHash) return fail("value_hash: the leaf inputs do not hash to valueHash");

    // the KYA credential, when given, is the one the leaf commits to
    if (l.kya !== null) {
      if (!isObj(l.kya) || typeof l.kya.jwt !== "string" || l.kya.jwt.length > 64 * 1024) return fail("malformed: kya");
      if (l.kya.attestationUid !== null && (typeof l.kya.attestationUid !== "string" || !HEX32.test(l.kya.attestationUid))) return fail("malformed: kya.attestationUid");
      if (l.kyaCredHash === ZERO || keccak256(stringToHex(l.kya.jwt)) !== l.kyaCredHash) return fail("kya: the credential is not the one the leaf's kyaCredHash names");
    }

    // key binding: the agent id, whenever the API names one, derives the leaf key
    if (l.agentId !== null) {
      if (typeof l.agentId !== "string" || l.agentId === "" || !wellFormed(l.agentId)) return fail("key_binding: agentId is not a well-formed string");
      if (agentKey(l.registryId as Hex, l.agentId.normalize("NFC")) !== l.key) return fail("key_binding: key is not agentKey(registryId, NFC(agentId))");
    }
    // opaque (no card: none stored, or the agent never had one): counted in the tree, never answered
    if (l.card === null) return { ok: true };
    if (!isObj(l.card)) return fail("malformed: card");
    if (l.agentId === null) return fail("key_binding: a card without the agent id its key is made from");
    const agentId = l.agentId.normalize("NFC");
    const card = l.card as unknown as AgentCard;
    let hash: Hex;
    try {
      hash = cardHash(card);
    } catch (e) {
      return fail(`card_hash: the card cannot be hashed (${e instanceof Error ? e.message : "invalid"})`);
    }
    if (hash !== l.cardHash) return fail("card_hash: the card does not hash to the leaf's cardHash");
    const identity = getExtension<IdentityParams>(card, EXT.identity);
    if (identity && identity.did.normalize("NFC") !== agentId) return fail("key_binding: the card's identity extension names another agent");
    if (identity && identity.registry.toLowerCase() !== l.registryId) return fail("key_binding: the card's identity extension names another registry");

    // the signature, with an on-chain key of the leaf's own registry only
    if (tooManySignatures(card)) return fail(`card_signature: more than ${MAX_CARD_SIGNATURES} signatures`);
    let foreign: string | undefined;
    const sig = await verifyCard(card, async (kid) => {
      const p = parseKid(kid);
      if (!p || p.registryId !== l.registryId) {
        foreign = kid;
        return null;
      }
      return keys.get(kid) ?? null;
    });
    if (!sig.valid) {
      const kids = cardKids(card);
      if (kids.some((k) => o.mismatched?.has(k))) return fail(`key_mismatch: the card is signed with ${kids.join(", ")}, whose key listed by the API is not RegistryDirectory.keyAt on chain`);
      return fail(foreign ? `card_signature: signed by ${foreign}, not a key of registry ${l.registryId}` : `card_signature: ${sig.reason ?? "invalid"}`);
    }

    return { ok: true };
  } catch (e) {
    return fail(`verification failed: ${e instanceof Error ? e.message : String(e)}`);
  }
}
