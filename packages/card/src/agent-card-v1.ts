import { z } from "zod";
import { guardRaw } from "./schema.ts";

/*
 * The Synergetics "agent-card/v1" (the owner-signed card, `$schema` https://schemas.synergetics.ai/agent-card/v1.json),
 * as the agent SDK writes and checks it (agent-sdk src/talk/agentCard.ts, validateOwnerCardShape, settled 2026-10-30).
 * It is NOT the A2A AgentCard of schema.ts: it is what the legacy Synergetics apps publish as `{ "card": <card>, "seal"?:
 * ... }`, and what the legacy importer curates on (launch L-DEMO-a, ruling L-R13).
 *
 * The rules are the SDK's, so a card the SDK accepts is accepted here: required fields, `id` / `controller` DIDs, endpoints
 * with exactly one of url / address (no localhost / private-IP url), skills with ids and tags, decimal-string money, the
 * physical / ERC-1271 key conditionals, non-empty signatures. Like the SDK, unknown (forward-compatible) fields are let
 * through unexamined; on top of it, forbidden keys (`__proto__`, `constructor`, `prototype`), unsafe integers and nesting
 * deeper than 64 levels anywhere are refused (the same raw guard as the A2A card). The JWS signature is NOT verified here.
 *
 * Stricter than the SDK (untrusted input; fails closed, the agent stays unlisted with the reason): array caps (endpoints 32,
 * skills 64, tags 64 per list, wallets 32, keys 16, signatures 8), string caps (4 096; url 2 048; DID 512; money amount and
 * currency 64; timestamps 64), and `publicKeyMultibase` / `contractAddress` must be strings when present (the SDK ignores
 * them on key types that do not need them). The real stg cards (L-DEMO-a fix 1 fixtures) are far inside every cap.
 */

export const AGENT_CARD_V1_SCHEMA = "https://schemas.synergetics.ai/agent-card/v1.json" as const;

const DID = /^did:[a-z0-9]+:.+$/;
const CAIP10 = /^[-a-z0-9]{3,8}:[-_a-zA-Z0-9]{1,32}:[-.%a-zA-Z0-9]{1,128}$/;
const MONEY = /^[0-9]+(\.[0-9]+)?$/;
const SKILL_ID = /^[a-z0-9_-]{1,64}$/;
const PRIVATE_HOST = [
  /^localhost$/i, /^127\./, /^10\./, /^172\.(1[6-9]|2\d|3[01])\./, /^192\.168\./, /^169\.254\./, /^0\.0\.0\.0$/,
  /^\[?::1\]?$/, /^\[?::\]?$/, /^\[?fe80:/i, /^\[?f[cd][0-9a-f]{2}:/i,
];

const str = z.string().max(4_096);
const did = z.string().max(512).regex(DID, "must be a DID");
const timestamp = z.string().max(64).refine((s) => !Number.isNaN(Date.parse(s)), "must be a parseable timestamp");
const strings = (max: number) => z.array(str).max(max);
const money = z.looseObject({ amount: z.string().max(64).regex(MONEY, "must be a decimal string"), currency: z.string().min(1).max(64) });

const endpoint = z
  .looseObject({
    protocol: z.enum(["a2a", "mcp", "agenttalk-https", "agenttalk-relay", "http", "grpc", "mqtt", "webrtc"]),
    url: z.string().min(1).max(2_048).optional(),
    address: z.string().regex(CAIP10, "must be a CAIP-10 account id").optional(),
  })
  .superRefine((e, ctx) => {
    if ((e.url === undefined) === (e.address === undefined)) ctx.addIssue({ code: "custom", message: "must carry exactly one of url or address" });
    if (e.url !== undefined) {
      let host: string | undefined;
      try { host = new URL(e.url).hostname; } catch { host = undefined; }
      if (host && PRIVATE_HOST.some((p) => p.test(host))) ctx.addIssue({ code: "custom", message: "a localhost / private-IP url", path: ["url"] });
    }
  });

const skill = z.looseObject({
  id: z.string().regex(SKILL_ID, "must match ^[a-z0-9_-]{1,64}$"),
  name: str,
  description: str,
  tags: strings(64).min(1),
  price: money.optional(),
});

const key = z
  .looseObject({
    id: str,
    type: z.enum(["Multikey", "EcdsaSecp256k1VerificationKey2019", "Ed25519VerificationKey2020", "JsonWebKey2020", "Eip1271Verification2026"]),
    publicKeyMultibase: z.string().max(4_096).optional(),
    contractAddress: z.string().optional(),
  })
  .superRefine((k, ctx) => {
    if (k.type === "Eip1271Verification2026") {
      if (typeof k.contractAddress !== "string" || !CAIP10.test(k.contractAddress)) ctx.addIssue({ code: "custom", message: "contractAddress (CAIP-10) is required", path: ["contractAddress"] });
    } else if (!k.publicKeyMultibase) ctx.addIssue({ code: "custom", message: "publicKeyMultibase is required", path: ["publicKeyMultibase"] });
  });

const cardObject = z
  .looseObject({
    $schema: z.literal(AGENT_CARD_V1_SCHEMA),
    id: did,
    sequence: z.number().int().min(1),
    name: z.string().min(1).max(80),
    description: z.string().max(1_000),
    kind: z.enum(["software", "physical", "hybrid"]),
    controller: did,
    endpoints: z.array(endpoint).min(1).max(32),
    skills: z.array(skill).min(1).max(64),
    visibility: z.enum(["public", "platform"]),
    createdAt: timestamp,
    updatedAt: timestamp,
    signatures: z.array(z.looseObject({ protected: z.string().min(1).max(4_096), signature: z.string().min(1).max(4_096) })).min(1).max(8),
    physical: z.record(z.string(), z.unknown()).optional(),
    intent: z.looseObject({ purpose: str }).optional(),
    payment: z.looseObject({ defaultPrice: money.optional() }).optional(),
    keys: z.array(key).max(16).optional(),
    wallets: strings(32).optional(),
    tags: strings(64).optional(),
  })
  .superRefine((c, ctx) => {
    if ((c.kind === "physical" || c.kind === "hybrid") && !c.physical) ctx.addIssue({ code: "custom", message: "required when kind is physical or hybrid", path: ["physical"] });
  });

/** Raw input: the raw guard first (forbidden keys, unsafe numbers, depth), then the card's shape. */
export const agentCardV1Schema = z
  .unknown()
  .superRefine((v, ctx) => guardRaw(v, [], 0, (message, path) => ctx.addIssue({ code: "custom", message, path })))
  .pipe(cardObject);

export type AgentCardV1 = z.infer<typeof cardObject>;

/**
 * The field names this schema defines: a reason's path keeps only these and array indices, every other segment (a key the
 * document chose, e.g. under `extensions` or `source`) becomes `*`, so a reason never carries attacker text (L-DEMO-a m-1).
 */
const KNOWN_FIELDS = new Set([
  "$schema", "id", "sequence", "name", "description", "kind", "controller", "endpoints", "skills", "visibility", "createdAt",
  "updatedAt", "signatures", "physical", "intent", "payment", "keys", "wallets", "tags", "extensions", "source", "role",
  "protocol", "url", "address", "price", "amount", "currency", "purpose", "defaultPrice", "type", "publicKeyMultibase",
  "contractAddress", "protected", "signature",
]);
const safePath = (path: readonly PropertyKey[]) =>
  path.map((p) => (typeof p === "number" || (typeof p === "string" && KNOWN_FIELDS.has(p)) ? String(p) : "*")).join(".");
export type AgentCardV1Check = { ok: true; card: AgentCardV1 } | { ok: false; reason: string };

/** Validates an agent-card/v1. Never throws; the reason names the first problem (`invalid_agent_card_v1: <path> <message>`). */
export function checkAgentCardV1(input: unknown): AgentCardV1Check {
  try {
    const r = agentCardV1Schema.safeParse(input);
    if (r.success) return { ok: true, card: r.data };
    const i = r.error.issues[0];
    // zod's messages here are ours or name expected types / values, never the received value
    return { ok: false, reason: `invalid_agent_card_v1: ${i ? `${safePath(i.path)} ${i.message}`.trim() : "schema"}` };
  } catch (e) {
    return { ok: false, reason: "invalid_agent_card_v1: unreadable" };
  }
}

/**
 * `did:pkh:eip155:<chainId>:<0x address>` → its chain id and lowercase address; null for anything else (another method or
 * namespace, a chain id that is not a positive safe integer, an address that is not 20 bytes of hex).
 */
export function parseDidPkh(did: string): { chainId: number; address: string } | null {
  if (typeof did !== "string") return null;
  const m = /^did:pkh:eip155:([1-9][0-9]{0,15}):(0x[0-9a-fA-F]{40})$/.exec(did);
  if (!m) return null;
  const chainId = Number(m[1]);
  return Number.isSafeInteger(chainId) ? { chainId, address: m[2]!.toLowerCase() } : null;
}
