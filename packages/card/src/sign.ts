import type { KeyObject } from "node:crypto";
import canonicalize from "canonicalize";
import { FlattenedSign, flattenedVerify } from "jose";
import { b64urlDecode, b64urlDecodeUtf8, b64urlEncode } from "./b64.ts";
import { CardError, checkCard, normalizeCard, parseCard, type AgentCard } from "./schema.ts";

/** Key material accepted by signCard / returned by resolveKey: Node KeyObject or WebCrypto CryptoKey. */
export type KeyLike = CryptoKey | KeyObject;

export interface SigningKey {
  privateKey: KeyLike;
  /** `<registryId>#<keyVersion>` */
  kid: string;
}

export interface VerifyResult {
  valid: boolean;
  /** kid of the first signature that verified. */
  kid?: string;
  reason?: string;
}

const enc = new TextEncoder();

/** RFC 8785 JCS bytes of the card without `signatures`. Exactly the properties given; see normalizeCard for defaults. */
export function canonicalCardBytes(card: AgentCard): Uint8Array {
  const { signatures: _signatures, ...unsigned } = parseCard(card); // throws CardError, never hashes unchecked bytes
  const json = canonicalize(unsigned);
  if (json === undefined) throw new CardError("invalid_card", "not canonicalizable");
  return enc.encode(json);
}

/** Registry key id: `0x<registryId bytes32>#<keyVersion>`. Enforced when signing; verification defers to resolveKey. */
export const KID_RE = /^0x[0-9a-f]{64}#[1-9][0-9]*$/;

/**
 * A2A section 8.4 profile: normalize, JCS (without `signatures`), detached JWS with EdDSA over
 * `protected "." base64url(payload)`. Protected header is base64url(JCS({alg:"EdDSA",typ:"JOSE",kid})).
 * Returns the normalized card with the signature appended to any existing ones.
 */
export async function signCard(card: AgentCard, key: SigningKey): Promise<AgentCard> {
  if (!KID_RE.test(key.kid)) throw new CardError("invalid_kid", "kid must match ^0x[0-9a-f]{64}#[1-9][0-9]*$");
  const normalized = normalizeCard(parseCard(card));
  const protectedJson = canonicalize({ alg: "EdDSA", typ: "JOSE", kid: key.kid })!;
  const jws = await new FlattenedSign(canonicalCardBytes(normalized))
    // key order alg, kid, typ == JCS order, so jose's JSON.stringify yields the JCS bytes
    .setProtectedHeader(JSON.parse(protectedJson))
    .sign(key.privateKey);
  if (jws.protected === undefined) throw new Error("jose returned no protected header");
  return { ...normalized, signatures: [...(normalized.signatures ?? []), { protected: jws.protected, signature: jws.signature }] };
}

// `jku` is tolerated and ignored (never fetched); any other extra key (crit, b64, jwk, x5u, ...) is rejected.
const ALLOWED_HEADER_KEYS = new Set(["alg", "typ", "kid", "jku"]);

function parseProtected(p: string): { kid: string } {
  if (!/^[A-Za-z0-9_-]+$/.test(p)) throw new Error("protected header is not base64url");
  const h: unknown = JSON.parse(b64urlDecodeUtf8(p));
  if (!h || typeof h !== "object" || Array.isArray(h)) throw new Error("protected header is not an object");
  const o = h as Record<string, unknown>;
  for (const k of Object.keys(o)) if (!ALLOWED_HEADER_KEYS.has(k)) throw new Error(`unexpected protected header "${k}"`);
  if (o.alg !== "EdDSA") throw new Error("alg must be EdDSA");
  if (o.typ !== undefined && o.typ !== "JOSE") throw new Error("typ must be JOSE when present");
  if (typeof o.kid !== "string" || o.kid === "") throw new Error("kid missing");
  return { kid: o.kid };
}

/**
 * Valid if any signature verifies against the key `resolveKey(kid)` returns. Never throws: every failure
 * (bad card, malformed signature, unknown kid, wrong key) is `{ valid: false, reason }`.
 */
export async function verifyCard(
  card: AgentCard,
  resolveKey: (kid: string) => Promise<KeyLike | null>,
): Promise<VerifyResult> {
  try {
    const checked = checkCard(card);
    if (!checked.ok) return { valid: false, reason: checked.reason };
    const normalized = normalizeCard(checked.card);
    const sigs = normalized.signatures ?? [];
    if (sigs.length === 0) return { valid: false, reason: "no signatures" };
    const payload = b64urlEncode(canonicalCardBytes(normalized));
    const b64uCanonical = (s: string) => {
      try {
        return b64urlEncode(b64urlDecode(s)) === s;
      } catch {
        return false;
      }
    };
    const reasons: string[] = [];
    for (const [i, sig] of sigs.entries()) {
      try {
        const { kid } = parseProtected(sig.protected);
        const key = await resolveKey(kid);
        if (!key) {
          reasons.push(`no key for kid ${kid}`);
          continue;
        }
        await flattenedVerify({ protected: sig.protected, payload, signature: sig.signature }, key, { algorithms: ["EdDSA"] });
        // reject non-canonical base64url (e.g. altered trailing bits that decode identically)
        if (!b64uCanonical(sig.signature) || !b64uCanonical(sig.protected)) {
          reasons.push("non_canonical_signature");
          continue;
        }
        return { valid: true, kid };
      } catch (e) {
        reasons.push(e instanceof Error ? e.message : "verification failed");
      }
    }
    return { valid: false, reason: reasons.length === 1 ? reasons[0] : reasons.map((r, i) => `signature ${i}: ${r}`).join("; ") };
  } catch (e) {
    return { valid: false, reason: e instanceof Error ? e.message : "verification failed" };
  }
}
