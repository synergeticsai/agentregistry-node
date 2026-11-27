import { z } from "zod";
import type { AgentCard } from "./schema.ts";

export const EXT = {
  identity: "https://schemas.synergetics.ai/a2a/ext/identity/v1",
  intent: "https://schemas.synergetics.ai/a2a/ext/intent/v1",
  payments: "https://schemas.synergetics.ai/a2a/ext/payments/v1",
} as const;

/** Money is always a decimal string (JCS-safe, no float rounding): digits, optional 1-6 fractional digits. */
export const MONEY_RE = /^\d+(\.\d{1,6})?$/;
export const moneySchema = z.string().regex(MONEY_RE, "money must be a decimal string like \"5\" or \"0.05\" (max 6 decimals)");

const str = z.string().min(1);

export const identityParamsSchema = z.strictObject({
  did: z.string().regex(/^did:[a-z0-9]+:.+/, "must be a DID"),
  /** Registry id (bytes32 hex) that published this card. */
  registry: str,
  erc8004: z.array(z.strictObject({ agentRegistry: str, agentId: str })).optional(),
  /** CAIP-10 account ids. */
  wallets: z.array(str).optional(),
});

export const intentParamsSchema = z.strictObject({
  purpose: str,
  allowedActions: z.array(str).optional(),
  forbiddenActions: z.array(str).optional(),
  onBehalfOf: z.strictObject({ type: str, name: str, did: str.optional() }).optional(),
  spendingLimits: z
    .strictObject({
      currency: str,
      maxPerTx: moneySchema.optional(),
      maxPerPeriod: moneySchema.optional(),
      /** ISO 8601 duration. */
      period: str.optional(),
    })
    .optional(),
  /** vc+jwt, owner to agent (maps 1:1 to an AP2 Intent Mandate). */
  delegationCredential: str.optional(),
});

export const paymentsParamsSchema = z.strictObject({
  rails: z.array(str),
  x402: z.strictObject({ network: str, asset: str, payTo: str }).optional(),
  pricing: z
    .array(z.strictObject({ skill: str, amount: moneySchema, currency: str, unit: str }))
    .optional(),
});

export type IdentityParams = z.infer<typeof identityParamsSchema>;
export type IntentParams = z.infer<typeof intentParamsSchema>;
export type PaymentsParams = z.infer<typeof paymentsParamsSchema>;

export const extensionParamSchemas: Readonly<Record<string, z.ZodType>> = {
  [EXT.identity]: identityParamsSchema,
  [EXT.intent]: intentParamsSchema,
  [EXT.payments]: paymentsParamsSchema,
};

/**
 * Add (or replace, matched by uri) an extension in `capabilities.extensions`. Params of Synergetics
 * extensions are validated; unknown uris pass through. Returns a new card; existing `signatures` are
 * dropped because they no longer cover the content.
 */
export function withExtension(card: AgentCard, uri: string, params: unknown): AgentCard {
  const schema = extensionParamSchemas[uri];
  const checked = (schema ? schema.parse(params) : params) as Record<string, never>;
  const { signatures: _drop, ...rest } = structuredClone(card);
  const existing = rest.capabilities.extensions ?? [];
  const next = { uri, params: checked };
  const i = existing.findIndex((e) => e.uri === uri);
  const extensions = i === -1 ? [...existing, next] : existing.map((e, j) => (j === i ? { ...e, params: checked } : e));
  return { ...rest, capabilities: { ...rest.capabilities, extensions } };
}

/** Params of the extension with this uri; returns null if absent or invalid (known uris are validated). Never throws. */
export function getExtension<T = Record<string, unknown>>(card: AgentCard, uri: string): T | null {
  const ext = card.capabilities.extensions?.find((e) => e.uri === uri);
  if (!ext) return null;
  const schema = extensionParamSchemas[uri];
  if (!schema) return (ext.params ?? {}) as T;
  const r = schema.safeParse(ext.params ?? {});
  return r.success ? (r.data as T) : null;
}
