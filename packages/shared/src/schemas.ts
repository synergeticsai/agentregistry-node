import { z } from "zod";
import { NETWORK_STAGES, REGIONS, ROLES } from "./roles.js";

/** Input validation shared by the forms (instant feedback) and the API (the real gate). */

export const email = z.string().trim().toLowerCase().max(254).pipe(z.email({ message: "Enter a valid email address" }));

// NIST 800-63B: length over complexity rules; the API also rejects very common passwords.
export const password = z
  .string()
  .min(10, "Use at least 10 characters")
  .max(128, "Use at most 128 characters");

const name = z.string().trim().min(1, "Enter your name").max(80);
const httpsUrl = z.string().trim().max(300).pipe(z.url({ protocol: /^https$/, message: "Use an https:// address" }));
const hostname = z
  .string()
  .trim()
  .toLowerCase()
  .max(253)
  .regex(/^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$/, "Enter a domain like example.com");
const label = (max: number) => z.string().trim().min(2, "Too short").max(max);
/** An EVM address (0x + 40 hex), as typed; the API compares lowercase. */
export const evmAddress = z.string().trim().regex(/^0x[a-fA-F0-9]{40}$/, "Enter a wallet address (0x…)");

export const signupSchema = z.object({
  name,
  email,
  password,
  roles: z.array(z.enum(ROLES)).min(1, "Pick at least one role").max(ROLES.length).transform((r) => [...new Set(r)]),
  acceptTerms: z.literal(true, { message: "Please accept the terms" }),
});
export type SignupInput = z.infer<typeof signupSchema>;

export const loginSchema = z.object({ email, password: z.string().min(1).max(128) });
export const forgotSchema = z.object({ email });
export const resetSchema = z.object({ token: z.string().min(20).max(200), password });
export const verifyEmailSchema = z.object({ token: z.string().min(20).max(200) });
export const changePasswordSchema = z.object({ current: z.string().min(1).max(128), next: password });
export const addRoleSchema = z.object({ role: z.enum(ROLES) });

/* ---------- setup inputs, one per role ---------- */

/** Ids of the agreements the person ticked (requirements.ts); the API checks every required one is there. */
const agreements = z.array(z.string().max(40)).max(10).default([]);

export const builderSetupSchema = z.object({
  agentName: label(60),
  description: z.string().trim().min(10, "Say what the agent is for").max(400),
  domain: hostname,
  endpoint: httpsUrl,
  skills: z.array(z.string().trim().min(2).max(40)).min(1, "Add at least one skill").max(10),
  /**
   * Optional wallet named on the card (identity extension `wallets`, CAIP-10 on the configured chain). Once the owner
   * proves it with SIWE (POST /api/siwe/verify, purpose link-wallet) the agent gets L1 without the DNS record.
   */
  wallet: z.union([evmAddress, z.literal("")]).default(""),
  /** What the agent is built on (card runtime extension; @ar/card AGENT_FRAMEWORKS). Left out: shown as "custom". */
  framework: z.enum(["claude", "grok", "muse", "openclaw", "dots", "custom"]).optional(),
  agreements,
});

const registrySlug = z.string().trim().toLowerCase().regex(/^[a-z0-9][a-z0-9-]{1,38}[a-z0-9]$/, "3–40 letters, numbers or dashes");
/** A raw 32-byte Ed25519 public key, base64url without padding. */
export const ed25519PublicKey = z.string().trim().regex(/^[A-Za-z0-9_-]{43}$/, "An Ed25519 public key (32 bytes, base64url)");
/** A raw 64-byte Ed25519 signature, base64url without padding. */
const ed25519Signature = z.string().trim().regex(/^[A-Za-z0-9_-]{86}$/, "An Ed25519 signature (64 bytes, base64url)");
const challengeId = z.string().trim().regex(/^[A-Za-z0-9_-]{20,100}$/, "The challenge from /api/connector/challenge");
/** An EVM address that can control a registry on chain (not the zero address). */
const controllerAddress = evmAddress.refine((a) => !/^0x0{40}$/i.test(a), "The zero address cannot control a registry");

/**
 * External registry (Task 16): proof of possession of BOTH keys over the message returned by POST /api/connector/challenge
 * (`keySignature`: the Ed25519 key over its UTF-8 bytes; `controllerSignature`: the EVM controller, EIP-191 personal_sign,
 * or ERC-1271 for a contract wallet). No private key ever reaches the host.
 */
export const externalRegistryProofSchema = z.object({
  publicKey: ed25519PublicKey,
  controller: controllerAddress,
  challenge: challengeId,
  keySignature: ed25519Signature,
  controllerSignature: z.string().regex(/^0x([0-9a-fA-F]{2})+$/, "A hex signature").max(20_000),
});

export const registrySetupSchema = z.object({
  name: label(60),
  kind: z.enum(["company", "platform", "country"]),
  slug: registrySlug,
  /** hosted: the host creates and keeps the keys (encrypted). external: the registry signs its own cards (Connector sync). */
  hosting: z.enum(["hosted", "external"]).default("hosted"),
  external: externalRegistryProofSchema.optional(),
  agreements,
}).refine((v) => (v.hosting === "external") === (v.external !== undefined), { message: "An external registry proves its keys (and only an external one does)", path: ["external"] });

export const nodeSetupSchema = z.object({
  region: z.enum(REGIONS),
  organisation: label(80),
  /** Base wallet for payouts and the stake (operator guide, section 2). Its key stays offline. */
  payoutWallet: z.string().trim().regex(/^0x[a-fA-F0-9]{40}$/, "Enter a Base wallet address (0x…)"),
  /**
   * P4: the operator account the node is staked and bound under on chain (OperatorStaking), and the Work Pool payee
   * of its shares. Empty: the payout wallet. The API stores it lowercase.
   */
  operatorAddress: z.union([evmAddress.refine((a) => !/^0x0{40}$/i.test(a), "The zero address cannot operate a node"), z.literal("")]).default(""),
  foundingPartner: z.boolean().default(false),
  agreements,
});

export const issuerSetupSchema = z.object({
  orgName: label(80),
  website: httpsUrl,
  jurisdiction: label(60),
  licence: label(80),
  webhookUrl: z.union([httpsUrl, z.literal("")]).default(""),
  agreements,
});

export const integratorSetupSchema = z.object({
  appName: label(60),
  minTrustLevel: z.number().int().min(0).max(4),
  agreements,
});

export const SETUP_SCHEMAS = {
  builder: builderSetupSchema,
  registry: registrySetupSchema,
  resolver: nodeSetupSchema,
  watcher: nodeSetupSchema,
  issuer: issuerSetupSchema,
  integrator: integratorSetupSchema,
} as const;

/* ---------- other actions ---------- */

/** A lookup page's size when none is asked (2 units: ceil(20 / 10)), and the most one holds for anyone (API access). */
export const LOOKUP_DEFAULT_LIMIT = 20;
export const LOOKUP_MAX_LIMIT = 50;

export const lookupQuerySchema = z.object({
  q: z.string().trim().max(120).default(""),
  minLevel: z.coerce.number().int().min(0).max(4).default(0),
  /** Launch L-SOURCES: registry | mcp | erc8004 | legacy (importSource), or a registry source id (GET /api/v1/sources) */
  source: z.string().trim().regex(/^(registry|mcp|erc8004|legacy|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$/i).optional(),
  /** only agents on this chain (an EIP-155 chain id): imported agents by the chain of their registry contract, agents
   * registered here when it is the chain this registry anchors on; MCP servers have no chain */
  chain: z.coerce.number().int().min(1).max(2_147_483_647).optional(),
  /** Launch L-SOURCES: the nextCursor of the previous page (API access: signed, so longer than before) */
  cursor: z.string().trim().max(400).optional(),
  /**
   * Launch L-SOURCES: page size. API access: default 20 (was 50; a page costs 1 unit per 10 results returned, so at most 2); an ask above 50
   * is clamped to 50, never refused; the caller's own page size then applies (anonymous 20, an API key its plan's
   * registry.lookups.max_page).
   */
  limit: z.coerce.number().int().min(1).default(LOOKUP_DEFAULT_LIMIT).transform((n) => Math.min(n, LOOKUP_MAX_LIMIT)),
});

export const apiKeyCreateSchema = z.object({ name: label(40) });
export const policySchema = z.object({ minTrustLevel: z.number().int().min(0).max(4) });
export const decisionSchema = z.object({ note: z.string().trim().max(300).default("") });
export const settingsSchema = z.object({ networkStage: z.enum(NETWORK_STAGES) });
export const adminUserPatchSchema = z.object({ status: z.enum(["active", "disabled"]) });
/** MVP A6: the admin's optional reason for a moderation change (at most 500 characters; the API sanitises it and writes it to the audit log). */
export const adminReasonSchema = z.string().trim().max(500).optional();
/** `disabled` is the MVP name of `suspended` (disable / enable a node); both at once must agree. */
export const nodePatchSchema = z.object({ foundingPartner: z.boolean().optional(), suspended: z.boolean().optional(), disabled: z.boolean().optional(), reason: adminReasonSchema })
  .refine((v) => v.suspended === undefined || v.disabled === undefined || v.suspended === v.disabled, { message: "suspended and disabled disagree", path: ["disabled"] })
  .refine((v) => v.foundingPartner !== undefined || v.suspended !== undefined || v.disabled !== undefined, { message: "Nothing to change", path: ["suspended"] });
/** MVP A6: hide / unhide an agent: `status` (listed | suspended) or `hidden`, exactly one. */
export const adminAgentPatchSchema = z.object({ status: z.enum(["listed", "suspended"]).optional(), hidden: z.boolean().optional(), reason: adminReasonSchema })
  .refine((v) => (v.status === undefined) !== (v.hidden === undefined), { message: "Send status or hidden", path: ["hidden"] });
export const adminRolePatchSchema = z.object({ status: z.enum(["active", "suspended", "rejected"]), note: z.string().trim().max(300).default("") });
export const kyaRequestSchema = z.object({ subjectType: z.enum(["business", "person"]), subjectName: z.string().trim().min(2).max(120) });

/**
 * The node calls this when `ar node register --code <setup-code>` runs on the operator's server.
 *
 * P4 Task 4A: the node proves it holds both of its keys. Each proof signs the same UTF-8 text (addresses and hashes
 * only: no PII, and not an EIP-4361 message):
 *   "agentregistry node signer\ncode:" + sha256hex(code) + "\ned25519:" + publicKey
 *  - `signerProof`: EIP-191 personal_sign by `signerAddress` (an EOA), 0x + 65 bytes hex;
 *  - `ed25519Proof`: the Ed25519 key `publicKey` (raw 32 bytes, base64url) over the same bytes (64 bytes, base64url).
 * The API requires all three: they are optional here only so a missing one is answered 400 `invalid_proof`, like a bad one.
 */
export const nodeRegisterSchema = z.object({
  code: z.string().regex(/^AR-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}$/),
  publicKey: z.string().regex(/^[A-Za-z0-9+/=_-]{40,200}$/),
  version: z.string().max(40).default("unknown"),
  signerAddress: evmAddress.optional(),
  signerProof: z.string().max(200).optional(),
  ed25519Proof: z.string().max(200).optional(),
  /** Where the node serves: https (http only when the API runs with NODE_ALLOW_HTTP, never in production). */
  publicUrl: z.string().trim().max(200).pipe(z.url({ protocol: /^https?$/, message: "Use an https:// address" })).optional(),
});

/* ---------- Connector of an external registry (Task 16) ---------- */

/** POST /api/connector/challenge (signed in, registry role): the message both keys of a new external registry sign. */
export const connectorChallengeSchema = z.object({ slug: registrySlug, publicKey: ed25519PublicKey, controller: controllerAddress });
/** POST /api/connector/keys/challenge (Connector token): the message the NEW signing key signs. */
export const connectorKeyChallengeSchema = z.object({ publicKey: ed25519PublicKey });
/**
 * POST /api/connector/keys (Connector token): a new key version. `proof`: the NEW key's signature over the challenge message
 * (possession); `coSignature`: the same message signed by the registry's CURRENT key (`by: "key"`, Ed25519 base64url) or
 * by its controller (`by: "controller"`, EIP-191 / ERC-1271 hex): the token alone never adds a key (P2-R55 I1).
 */
export const connectorKeySchema = z.object({
  publicKey: ed25519PublicKey, challenge: challengeId, proof: ed25519Signature,
  coSignature: z.discriminatedUnion("by", [
    z.object({ by: z.literal("key"), signature: ed25519Signature }),
    z.object({ by: z.literal("controller"), signature: z.string().regex(/^0x([0-9a-fA-F]{2})+$/, "A hex signature").max(20_000) }),
  ]),
});

export const CONNECTOR_SYNC_MAX_CARDS = 500;
export const CONNECTOR_SYNC_MAX_TOMBSTONES = 500;
/**
 * POST /api/connector/sync (Connector token). `cards`: A2A Agent Cards signed by this registry's own key (checked one by
 * one by @ar/card, so a bad card is reported with its index); `tombstones`: agent ids (DIDs) to remove; `branchRoot`: the
 * branch root the Connector expects after the batch (optional; a mismatch rejects the batch).
 */
export const connectorSyncSchema = z.object({
  cards: z.array(z.unknown()).max(CONNECTOR_SYNC_MAX_CARDS).default([]),
  tombstones: z.array(z.string().min(1).max(512)).max(CONNECTOR_SYNC_MAX_TOMBSTONES).default([]),
  branchRoot: z.string().regex(/^0x[0-9a-fA-F]{64}$/, "A 32-byte hex root").optional(),
});
export type ConnectorSyncInput = z.infer<typeof connectorSyncSchema>;

/* ---------- SIWE (EIP-4361) wallet proofs and claims of imported agents ---------- */

export const SIWE_PURPOSES = ["link-wallet", "claim"] as const;
export type SiwePurpose = (typeof SIWE_PURPOSES)[number];

/** POST /api/siwe/nonce: the message is built for `address`; a claim names the imported agent. */
export const siweNonceSchema = z.object({
  purpose: z.enum(SIWE_PURPOSES),
  address: evmAddress,
  agentId: z.uuid().optional(),
}).refine((v) => (v.purpose === "claim") === (v.agentId !== undefined), { message: "A claim names the agent (and only a claim does)", path: ["agentId"] });

/** POST /api/siwe/verify: the exact message returned by /api/siwe/nonce and the wallet's signature over it (EIP-191; ERC-1271 / ERC-6492 for contract wallets). */
export const siweVerifySchema = z.object({
  message: z.string().min(1).max(4096),
  signature: z.string().regex(/^0x([0-9a-fA-F]{2})+$/, "A hex signature").max(20_000),
});

/** Turns a zod error into { field: message } for forms and 400 responses. */
export function fieldErrors(error: z.ZodError): Record<string, string> {
  const out: Record<string, string> = {};
  for (const issue of error.issues) {
    const key = issue.path.join(".") || "_";
    if (!out[key]) out[key] = issue.message;
  }
  return out;
}
