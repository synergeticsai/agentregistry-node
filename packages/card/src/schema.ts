import { z } from "zod";
import canonicalize from "canonicalize";
import { extensionParamSchemas } from "./extensions.ts";

/*
 * Source of truth: A2A protocol v1.0 `specification/a2a.proto` (messages AgentCard, AgentInterface,
 * AgentProvider, AgentCapabilities, AgentExtension, AgentSkill, AgentCardSignature, SecurityRequirement,
 * StringList, SecurityScheme), https://github.com/a2aproject/A2A/blob/main/specification/a2a.proto
 * main @ 9fff3e08ab33bb7674e7d98fc7c08ae8592bb4bd (2026-11-05). Wire names are ProtoJSON lowerCamelCase.
 * (specification/json/a2a.json is not published at that commit; the proto is the normative file.)
 *
 * ProtoJSON mappings used here:
 *  - SecurityScheme (oneof)   -> object with exactly one of apiKeySecurityScheme | httpAuthSecurityScheme |
 *                                oauth2SecurityScheme | openIdConnectSecurityScheme | mtlsSecurityScheme
 *  - SecurityRequirement      -> { schemes?: { <name>: { list?: string[] } } }  (default-valued members omitted)
 *  - google.protobuf.Struct   -> any JSON object
 */

export class CardError extends Error {
  readonly code: string;
  constructor(code: string, detail?: string) {
    super(!detail ? code : detail.startsWith(code) ? detail : `${code}: ${detail}`);
    this.name = "CardError";
    this.code = code;
  }
}

const str = z.string();
const jsonObject = z.record(z.string(), z.json());
const stringList = z.strictObject({ list: z.array(str).optional() });

export const securityRequirementSchema = z.strictObject({ schemes: z.record(z.string(), stringList).optional() });

// Inner scheme bodies are validated for shape of the oneof wrapper only (their fields are opaque JSON).
const securitySchemeSchema = z
  .partialRecord(
    z.enum([
      "apiKeySecurityScheme",
      "httpAuthSecurityScheme",
      "oauth2SecurityScheme",
      "openIdConnectSecurityScheme",
      "mtlsSecurityScheme",
    ]),
    jsonObject,
  )
  .refine((o) => Object.keys(o).length === 1, "SecurityScheme must set exactly one scheme");

export const agentInterfaceSchema = z.strictObject({
  url: str,
  protocolBinding: str,
  tenant: str.optional(),
  protocolVersion: str,
});

export const agentProviderSchema = z.strictObject({ url: str, organization: str });

export const agentExtensionSchema = z.strictObject({
  uri: str.min(1),
  description: str.optional(),
  required: z.boolean().optional(),
  params: jsonObject.optional(),
});

export const agentCapabilitiesSchema = z.strictObject({
  streaming: z.boolean().optional(),
  pushNotifications: z.boolean().optional(),
  extensions: z.array(agentExtensionSchema).optional(),
  extendedAgentCard: z.boolean().optional(),
});

export const agentSkillSchema = z.strictObject({
  id: str,
  name: str,
  description: str,
  tags: z.array(str),
  examples: z.array(str).optional(),
  inputModes: z.array(str).optional(),
  outputModes: z.array(str).optional(),
  securityRequirements: z.array(securityRequirementSchema).optional(),
});

export const agentCardSignatureSchema = z.strictObject({
  protected: str,
  signature: str,
  header: jsonObject.optional(),
});

const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype"]);
const MAX_DEPTH = 64;

/** Raw-input guard: runs on the caller's object before zod can silently drop or coerce anything (also used by agent-card-v1.ts). */
export function guardRaw(v: unknown, path: (string | number)[], depth: number, issue: (msg: string, path: (string | number)[]) => void): void {
  if (depth > MAX_DEPTH) return issue("nesting too deep", path);
  if (typeof v === "number") {
    if (!Number.isFinite(v)) issue("non-finite number", path);
    else if (Number.isInteger(v) && !Number.isSafeInteger(v)) issue("integer outside the safe range", path);
    return;
  }
  if (Array.isArray(v)) {
    v.forEach((x, i) => guardRaw(x, [...path, i], depth + 1, issue));
    return;
  }
  if (v && typeof v === "object") {
    for (const k of Object.getOwnPropertyNames(v)) {
      if (FORBIDDEN_KEYS.has(k)) issue(`forbidden key "${k}"`, [...path, k]);
      else guardRaw((v as Record<string, unknown>)[k], [...path, k], depth + 1, issue);
    }
  }
}

const cardObject = z
  .strictObject({
    name: str,
    description: str,
    supportedInterfaces: z.array(agentInterfaceSchema),
    provider: agentProviderSchema.optional(),
    version: str,
    documentationUrl: str.optional(),
    capabilities: agentCapabilitiesSchema,
    securitySchemes: z.record(z.string(), securitySchemeSchema).optional(),
    securityRequirements: z.array(securityRequirementSchema).optional(),
    defaultInputModes: z.array(str),
    defaultOutputModes: z.array(str),
    skills: z.array(agentSkillSchema),
    signatures: z.array(agentCardSignatureSchema).optional(),
    iconUrl: str.optional(),
  })
  .superRefine((card, ctx) => {
    const seen = new Set<string>();
    card.capabilities.extensions?.forEach((ext, i) => {
      if (seen.has(ext.uri)) {
        ctx.addIssue({ code: "custom", message: `duplicate extension uri ${ext.uri}`, path: ["capabilities", "extensions", i, "uri"] });
      }
      seen.add(ext.uri);
      // Synergetics extensions: validate params (notably money-as-string) wherever the card is parsed.
      const schema = extensionParamSchemas[ext.uri];
      if (!schema) return;
      const r = schema.safeParse(ext.params ?? {});
      if (r.success) return;
      for (const issue of r.error.issues) {
        ctx.addIssue({ code: "custom", message: issue.message, path: ["capabilities", "extensions", i, "params", ...issue.path] });
      }
    });
  });

/** Parses raw input: first a raw guard (forbidden keys, unsafe numbers), then the strict card shape. */
export const agentCardSchema = z
  .unknown()
  .superRefine((v, ctx) => guardRaw(v, [], 0, (message, path) => ctx.addIssue({ code: "custom", message, path })))
  .pipe(cardObject);

export type AgentCard = z.infer<typeof cardObject>;
export type AgentCardSignature = z.infer<typeof agentCardSignatureSchema>;
export type AgentExtension = z.infer<typeof agentExtensionSchema>;
export type AgentSkill = z.infer<typeof agentSkillSchema>;
export type AgentInterface = z.infer<typeof agentInterfaceSchema>;

/**
 * Apply A2A section 8.4.1 presence: a field holding its proto3 default value is omitted unless it is
 * REQUIRED or declared `optional` in a2a.proto (explicitly set `optional` fields are kept as given,
 * so `capabilities.streaming: false` survives). See README.md for the full table. Stripped:
 *   AgentCard: securitySchemes {}, securityRequirements [], signatures []
 *   AgentInterface.tenant ""
 *   AgentCapabilities.extensions []
 *   AgentExtension: uri "", description "", required false
 *   AgentSkill: examples [], inputModes [], outputModes [], securityRequirements []
 *   SecurityRequirement.schemes {}, StringList.list []   (card and skill securityRequirements)
 * Message-typed fields (provider, params, signatures[].header) and security-scheme bodies are opaque / kept as given.
 * Pure and idempotent; input is not mutated.
 */
export function normalizeCard(card: AgentCard): AgentCard {
  const c = structuredClone(card) as Record<string, any>;
  const drop = (o: Record<string, any>, key: string, isDefault: (v: unknown) => boolean) => {
    if (key in o && isDefault(o[key])) delete o[key];
  };
  const emptyArr = (v: unknown) => Array.isArray(v) && v.length === 0;
  const emptyObj = (v: unknown) => !!v && typeof v === "object" && !Array.isArray(v) && Object.keys(v).length === 0;
  const isFalse = (v: unknown) => v === false;
  const emptyStr = (v: unknown) => v === "";
  const reqs = (list: unknown) => {
    if (!Array.isArray(list)) return;
    for (const r of list) {
      for (const sl of Object.values(r.schemes ?? {}) as Record<string, any>[]) drop(sl, "list", emptyArr);
      drop(r, "schemes", emptyObj);
    }
  };

  drop(c.capabilities, "extensions", emptyArr);
  for (const e of c.capabilities.extensions ?? []) {
    drop(e, "uri", emptyStr);
    drop(e, "required", isFalse);
    drop(e, "description", emptyStr);
  }
  for (const i of c.supportedInterfaces) drop(i, "tenant", emptyStr);
  reqs(c.securityRequirements);
  drop(c, "securitySchemes", emptyObj);
  drop(c, "securityRequirements", emptyArr);
  drop(c, "signatures", emptyArr);
  for (const s of c.skills) {
    reqs(s.securityRequirements);
    for (const k of ["examples", "inputModes", "outputModes", "securityRequirements"]) drop(s, k, emptyArr);
  }
  return c as AgentCard;
}

function jcsUnsigned(card: AgentCard): string {
  const { signatures: _s, ...rest } = card;
  const json = canonicalize(rest);
  if (json === undefined) throw new CardError("invalid_card", "not canonicalizable");
  return json;
}

export type CheckResult = { ok: true; card: AgentCard } | { ok: false; reason: string };

/**
 * Schema-validates `input` and proves the validated value serializes (normalized, without signatures)
 * to exactly the same JCS bytes as the caller's raw input, so nothing zod dropped or rewrote can ride
 * along unsigned. Never throws.
 */
export function checkCard(input: unknown): CheckResult {
  try {
    const parsed = agentCardSchema.safeParse(input);
    if (!parsed.success) {
      const i = parsed.error.issues[0];
      return { ok: false, reason: `invalid_card: ${i ? `${i.path.join(".")} ${i.message}`.trim() : "schema"}` };
    }
    if (jcsUnsigned(normalizeCard(input as AgentCard)) !== jcsUnsigned(normalizeCard(parsed.data))) {
      return { ok: false, reason: "non_canonical_input" };
    }
    return { ok: true, card: parsed.data };
  } catch (e) {
    return { ok: false, reason: `invalid_card: ${e instanceof Error ? e.message : "unreadable"}` };
  }
}

/** Like checkCard but throws CardError (code "invalid_card" / "non_canonical_input"). */
export function parseCard(input: unknown): AgentCard {
  const r = checkCard(input);
  if (!r.ok) throw new CardError(r.reason.startsWith("non_canonical") ? "non_canonical_input" : "invalid_card", r.reason);
  return r.card;
}
