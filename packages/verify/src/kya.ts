import { keccak_256 } from "@noble/hashes/sha3.js";
import { bytesToHex, utf8ToBytes } from "@noble/hashes/utils.js";
import { compactVerify } from "jose";
import { b64urlDecode, b64urlDecodeUtf8, type KeyLike } from "@ar/card";

type Hex = `0x${string}`;

/** W3C Bitstring Status List minimum size (16 KB); a smaller list is refused (it would single credentials out). */
export const STATUS_LIST_MIN_BITS = 131_072;
/** Largest decompressed status list accepted (zip-bomb guard): 16 MB = 134 M entries. */
const MAX_LIST_BYTES = 16 * 1024 * 1024;

/** An EAS attestation as read from `EAS.getAttestation(uid)`. */
export interface KyaAttestation {
  uid?: Hex;
  /** the attestation's schema uid; must equal ctx.schemaUid when that is given */
  schema?: Hex;
  attester: Hex;
  revocable?: boolean;
  /** 0 = not revoked */
  revocationTime: bigint;
  /** 0 = never expires */
  expirationTime: bigint;
  /** abi.encode(bytes32 agentKey, bytes32 ownerHash, uint8 tier, bytes32 credHash, uint64 expiry) */
  data: Hex;
}

export interface KyaContext {
  /** Public key of a kid `<issuer did>#key-<n>` (e.g. from the issuer's did:web document). */
  resolveIssuerKey(kid: string): Promise<KeyLike | null>;
  /**
   * The EVM addresses of the credential issuer (`iss`), e.g. the CAIP-10 `#evm-<n>` entries of its did:web document. The
   * attestation's attester must be one of them, so another issuer's attestation over this credential is refused.
   */
  resolveIssuerAddresses(issuerDid: string): Promise<readonly string[]>;
  /** Fetches the status list credential (a vc+jwt) at `statusListCredential`. */
  fetchStatusList(url: string): Promise<string>;
  /** KYAIssuerResolver.isAccredited(attester, tier), read at verification time. */
  isAccredited(attester: Hex, tier: number): Promise<boolean>;
  /** The credential's EAS attestation for the agent being checked. REQUIRED for validity (R20): without it the result is `attestation_missing`. */
  attestation?: KyaAttestation;
  /** The agent's leaf key (agentKey(registryId, NFC(agentId))). Required with an attestation (`agent_unchecked` otherwise). */
  agentKey?: Hex;
  /** deployment.kyaSchemaUid: the attestation must use it. Required with an attestation (`schema_unchecked` otherwise). */
  schemaUid?: Hex;
  /** unix seconds; default now */
  now?: number;
  /** tolerated clock difference for nbf / exp, seconds; default 60 */
  clockSkewSec?: number;
}

export interface KyaCredentialClaims {
  issuer: string;
  kid: string;
  /** the owner DID (credentialSubject.id) */
  subject: string;
  tier: number;
  check: "KYB" | "KYC";
  provider: string | null;
  notBefore: number;
  expires: number;
  statusListIndex: number;
  statusListCredential: string;
  /** keccak256(utf8(jwt)): the agents' leaf kyaCredHash and the attestation's credHash */
  credHash: Hex;
}

/**
 * `ok` is true only when every check passed. `reasons` names each failed check:
 * malformed_jwt, bad_header, bad_claims, unknown_key, bad_signature, not_yet_valid, expired, status_list_unavailable,
 * status_list_invalid, status_list_expired, revoked, attestation_missing, agent_unchecked, schema_unchecked, attestation_revoked,
 * attestation_expired, attestation_mismatch, attester_mismatch, accreditation_unavailable, not_accredited.
 */
export interface KyaResult { ok: boolean; reasons: string[]; credential?: KyaCredentialClaims }

const keccakUtf8 = (s: string): Hex => `0x${bytesToHex(keccak_256(utf8ToBytes(s)))}`;
/** keccak256(utf8(jwt)) */
export const credHashOf = (jwt: string): Hex => keccakUtf8(jwt);

const HEX32 = /^0x[0-9a-fA-F]{64}$/;
const B64U = /^[A-Za-z0-9_-]+$/;
const COMPACT = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/;
const word = (n: bigint) => n.toString(16).padStart(64, "0");

/** abi.encode(bytes32 agentKey, bytes32 ownerHash, uint8 tier, bytes32 credHash, uint64 expiry), lowercase hex. */
export function encodeKyaAttestationData(v: { agentKey: Hex; ownerHash: Hex; tier: number; credHash: Hex; expiry: bigint }): Hex {
  if (![v.agentKey, v.ownerHash, v.credHash].every((h) => HEX32.test(h))) throw new Error("agentKey, ownerHash and credHash must be 32-byte hex");
  if (!Number.isInteger(v.tier) || v.tier < 0 || v.tier > 255 || v.expiry < 0n || v.expiry >= 1n << 64n) throw new Error("tier must be uint8, expiry uint64");
  return `0x${v.agentKey.slice(2)}${v.ownerHash.slice(2)}${word(BigInt(v.tier))}${v.credHash.slice(2)}${word(v.expiry)}`.toLowerCase() as Hex;
}

/** The inverse of encodeKyaAttestationData; null for anything that is not exactly that encoding. */
export function decodeKyaAttestationData(data: string): { agentKey: Hex; ownerHash: Hex; tier: number; credHash: Hex; expiry: bigint } | null {
  if (typeof data !== "string" || !/^0x[0-9a-fA-F]{320}$/.test(data)) return null;
  const w = (i: number) => data.slice(2 + i * 64, 2 + (i + 1) * 64).toLowerCase();
  const tier = BigInt(`0x${w(2)}`);
  const expiry = BigInt(`0x${w(4)}`);
  if (tier > 255n || expiry >= 1n << 64n) return null; // not a canonical uint8 / uint64 word
  return { agentKey: `0x${w(0)}`, ownerHash: `0x${w(1)}`, tier: Number(tier), credHash: `0x${w(3)}`, expiry };
}

/**
 * Bitstring Status List `encodedList`: multibase base64url ("u" prefix) of the GZIP-compressed bitstring. Rejects when
 * malformed, when it is not gzip, and with `status_list_too_large` as soon as the output passes MAX_LIST_BYTES (it stops
 * reading there: zip-bomb guard). Uses the Web `DecompressionStream`, so it runs in browsers and in Node >= 18.
 */
export async function decodeStatusList(encoded: string): Promise<Uint8Array> {
  if (typeof encoded !== "string" || encoded[0] !== "u" || !B64U.test(encoded.slice(1))) throw new Error("encodedList is not multibase base64url");
  let gz: Uint8Array;
  try { gz = b64urlDecode(encoded.slice(1)); } catch { throw new Error("encodedList is not multibase base64url"); }
  return gunzipCapped(gz, MAX_LIST_BYTES);
}

async function gunzipCapped(gz: Uint8Array, max: number): Promise<Uint8Array> {
  const ds = new DecompressionStream("gzip");
  const writer = ds.writable.getWriter();
  // errors surface on the reader; these promises are only settled here so nothing is left unhandled
  writer.write(gz as Uint8Array<ArrayBuffer>).catch(() => {});
  writer.close().catch(() => {});
  const reader = ds.readable.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    let r: ReadableStreamReadResult<Uint8Array>;
    try { r = await reader.read(); } catch { throw new Error("status_list_invalid: not gzip"); }
    if (r.done) break;
    total += r.value.length;
    if (total > max) {
      await reader.cancel().catch(() => {});
      throw new Error("status_list_too_large");
    }
    chunks.push(r.value);
  }
  const out = new Uint8Array(total);
  let o = 0;
  for (const c of chunks) { out.set(c, o); o += c.length; }
  return out;
}

/** Bit `index` of a status list; index 0 is the most significant bit of byte 0. */
export const statusBit = (bits: Uint8Array, index: number): 0 | 1 => (((bits[index >> 3] ?? 0) >> (7 - (index & 7))) & 1) as 0 | 1;

const ALLOWED_HEADER = new Set(["alg", "typ", "kid"]);
const obj = (v: unknown): Record<string, unknown> | null => (v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : null);
const json = (part: string): unknown => JSON.parse(b64urlDecodeUtf8(part));

/** `{alg: "EdDSA", typ: "vc+jwt", kid}` and nothing else; null otherwise. */
function header(part: string): { kid: string } | null {
  try {
    const h = obj(json(part));
    if (!h || Object.keys(h).some((k) => !ALLOWED_HEADER.has(k))) return null;
    if (h.alg !== "EdDSA" || h.typ !== "vc+jwt" || typeof h.kid !== "string" || !h.kid) return null;
    return { kid: h.kid };
  } catch {
    return null;
  }
}

const intClaim = (v: unknown) => (typeof v === "number" && Number.isSafeInteger(v) ? v : null);
const strings = (v: unknown): string[] => (Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : []);

const VC2 = "https://www.w3.org/ns/credentials/v2";
/** VCDM 2.0 `issuer`: a URL string or an object with `id`. */
const issuerId = (v: unknown): string | null => (typeof v === "string" ? v : typeof obj(v)?.id === "string" ? (obj(v)!.id as string) : null);
/** An XMLSchema dateTime that names exactly the unix second `sec` (validFrom / validUntil must agree with nbf / exp). */
const sameInstant = (v: unknown, sec: number) => typeof v === "string" && Date.parse(v) === sec * 1000;

/**
 * W3C VC-JOSE-COSE (VCDM 2.0): the JWT payload IS the credential, with registered claims that agree with it
 * (iss = issuer, sub = credentialSubject.id, nbf = validFrom, exp = validUntil). The VC-JWT 1.1 `vc` wrapper is refused.
 */
function kyaClaims(p: Record<string, unknown>, kid: string, jwt: string): KyaCredentialClaims | null {
  const subject = obj(p.credentialSubject);
  const status = obj(p.credentialStatus);
  const nbf = intClaim(p.nbf);
  const exp = intClaim(p.exp);
  if (p.vc !== undefined || typeof p.iss !== "string" || typeof p.sub !== "string" || nbf === null || exp === null || !subject || !status) return null;
  if (strings(p["@context"])[0] !== VC2) return null;
  const types = strings(p.type);
  if (!types.includes("VerifiableCredential") || !types.includes("KYACredential")) return null;
  if (issuerId(p.issuer) !== p.iss || subject.id !== p.sub) return null;
  if (!sameInstant(p.validFrom, nbf) || !sameInstant(p.validUntil, exp)) return null;
  const tier = subject.tier;
  if (typeof tier !== "number" || !Number.isInteger(tier) || tier < 2 || tier > 4) return null;
  if (subject.check !== "KYB" && subject.check !== "KYC") return null;
  if (subject.provider !== undefined && typeof subject.provider !== "string") return null;
  if (status.type !== "BitstringStatusListEntry" || status.statusPurpose !== "revocation" || typeof status.statusListCredential !== "string") return null;
  const idx = status.statusListIndex;
  const index = typeof idx === "string" && /^(0|[1-9][0-9]{0,9})$/.test(idx) ? Number(idx) : typeof idx === "number" && Number.isSafeInteger(idx) && idx >= 0 ? idx : null;
  if (index === null) return null;
  return {
    issuer: p.iss, kid, subject: p.sub, tier, check: subject.check, provider: (subject.provider as string | undefined) ?? null,
    notBefore: nbf, expires: exp, statusListIndex: index, statusListCredential: status.statusListCredential, credHash: credHashOf(jwt),
  };
}

/** Verifies a compact vc+jwt with the key of its kid; returns its claims, or the reason it failed. */
async function verifiedJwt(jwt: string, ctx: KyaContext, kidPrefix: string): Promise<{ claims: Record<string, unknown>; kid: string } | { reason: string }> {
  if (typeof jwt !== "string" || !COMPACT.test(jwt)) return { reason: "malformed_jwt" };
  const [h, p] = jwt.split(".") as [string, string, string];
  const head = header(h);
  if (!head) return { reason: "bad_header" };
  let claims: Record<string, unknown> | null;
  try { claims = obj(json(p)); } catch { claims = null; }
  if (!claims) return { reason: "malformed_jwt" };
  const iss = typeof claims.iss === "string" ? claims.iss : null;
  if (!iss || !head.kid.startsWith(`${iss}#`) || (kidPrefix && !head.kid.startsWith(kidPrefix))) return { reason: "bad_header" };
  let key: KeyLike | null;
  try { key = await ctx.resolveIssuerKey(head.kid); } catch { key = null; }
  if (!key) return { reason: "unknown_key" };
  try {
    await compactVerify(jwt, key, { algorithms: ["EdDSA"] });
  } catch {
    return { reason: "bad_signature" };
  }
  return { claims, kid: head.kid };
}

/**
 * The status list's revocation bit for the credential, or the reason it cannot be used. The list is a VC-JOSE-COSE
 * BitstringStatusListCredential of the SAME issuer, signed by one of its keys, and must carry `exp` (an old list replayed
 * by a cache or a hostile fetch layer expires).
 */
async function statusOf(cred: KyaCredentialClaims, ctx: KyaContext, now: number, skew: number): Promise<0 | 1 | "status_list_unavailable" | "status_list_invalid" | "status_list_expired"> {
  let listJwt: string;
  try { listJwt = await ctx.fetchStatusList(cred.statusListCredential); } catch { return "status_list_unavailable"; }
  const v = await verifiedJwt(listJwt, ctx, `${cred.issuer}#`);
  if ("reason" in v) return "status_list_invalid";
  const p = v.claims;
  const subject = obj(p.credentialSubject);
  const exp = intClaim(p.exp);
  if (p.iss !== cred.issuer || issuerId(p.issuer) !== cred.issuer || !subject || exp === null || p.vc !== undefined) return "status_list_invalid";
  if (strings(p["@context"])[0] !== VC2 || !strings(p.type).includes("BitstringStatusListCredential")) return "status_list_invalid";
  if (p.validUntil !== undefined && !sameInstant(p.validUntil, exp)) return "status_list_invalid";
  if (p.sub !== cred.statusListCredential && p.id !== cred.statusListCredential) return "status_list_invalid";
  if (subject.type !== "BitstringStatusList" || subject.statusPurpose !== "revocation" || typeof subject.encodedList !== "string") return "status_list_invalid";
  let bits: Uint8Array;
  try { bits = await decodeStatusList(subject.encodedList); } catch { return "status_list_invalid"; }
  if (bits.length * 8 < STATUS_LIST_MIN_BITS || cred.statusListIndex >= bits.length * 8) return "status_list_invalid";
  if (exp <= now - skew) return "status_list_expired";
  return statusBit(bits, cred.statusListIndex);
}

const same = (a: string, b: string) => a.toLowerCase() === b.toLowerCase();

/** The attestation agrees with the credential and is about ctx.agentKey (and under ctx.schemaUid when given). */
function attestationMatches(a: KyaAttestation, cred: KyaCredentialClaims, ctx: KyaContext): boolean {
  if (a.revocable === false || !ctx.agentKey) return false;
  if (ctx.schemaUid && (!a.schema || !same(a.schema, ctx.schemaUid))) return false;
  const d = decodeKyaAttestationData(a.data);
  if (!d || !same(d.agentKey, ctx.agentKey)) return false;
  return same(d.ownerHash, keccakUtf8(cred.subject)) && d.tier === cred.tier && same(d.credHash, cred.credHash) && d.expiry === BigInt(cred.expires);
}

/**
 * Checks a KYA credential (spec §8.12 client rules, ruling R20 as tightened by P2-R43). Valid only when ALL hold:
 * - the vc+jwt (VC-JOSE-COSE, VCDM 2.0) verifies (EdDSA, typ vc+jwt) under the issuer key its kid names, the kid belongs
 *   to `iss`, and the payload is a KYACredential whose registered claims agree with it;
 * - nbf / exp hold at `now` (± clockSkewSec);
 * - its bit in the issuer's own signed, unexpired Bitstring Status List is 0;
 * - an EAS attestation is given (else `attestation_missing`) for `agentKey` (required, else `agent_unchecked`): unrevoked,
 *   unexpired, revocable, under `schemaUid` (required, else `schema_unchecked`), data exactly (agentKey, keccak256(sub), tier, keccak256(jwt), exp);
 * - its attester is one of the issuer's own EVM addresses (`resolveIssuerAddresses(iss)`, else `attester_mismatch`);
 * - `isAccredited(attester, tier)` is true NOW: a suspended issuer invalidates its existing credentials.
 * Never throws: every failure is a reason.
 */
export async function verifyKya(jwt: string, ctx: KyaContext): Promise<KyaResult> {
  try {
    const v = await verifiedJwt(jwt, ctx, "");
    if ("reason" in v) return { ok: false, reasons: [v.reason] };
    const cred = kyaClaims(v.claims, v.kid, jwt);
    if (!cred) return { ok: false, reasons: ["bad_claims"] };
    const reasons: string[] = [];
    const now = ctx.now ?? Math.floor(Date.now() / 1000);
    const skew = ctx.clockSkewSec ?? 60;
    if (cred.notBefore > now + skew) reasons.push("not_yet_valid");
    if (cred.expires <= now - skew) reasons.push("expired");

    const bit = await statusOf(cred, ctx, now, skew);
    if (bit === 1) reasons.push("revoked");
    else if (bit !== 0) reasons.push(bit);

    const a = ctx.attestation;
    if (!a) {
      reasons.push("attestation_missing");
      return { ok: false, reasons, credential: cred };
    }
    if (!ctx.agentKey) reasons.push("agent_unchecked");
    if (!ctx.schemaUid) reasons.push("schema_unchecked"); // the same data under an ungated schema must not count
    if (a.revocationTime !== 0n) reasons.push("attestation_revoked");
    if (a.expirationTime !== 0n && a.expirationTime <= BigInt(now)) reasons.push("attestation_expired");
    if (ctx.agentKey && !attestationMatches(a, cred, ctx)) reasons.push("attestation_mismatch");
    let own = false;
    try { own = (await ctx.resolveIssuerAddresses(cred.issuer)).some((x) => typeof x === "string" && same(x, a.attester)); } catch { own = false; }
    if (!own) reasons.push("attester_mismatch");
    try {
      if ((await ctx.isAccredited(a.attester, cred.tier)) !== true) reasons.push("not_accredited");
    } catch {
      reasons.push("accreditation_unavailable");
    }
    return { ok: reasons.length === 0, reasons, credential: cred };
  } catch {
    return { ok: false, reasons: ["malformed_jwt"] };
  }
}
