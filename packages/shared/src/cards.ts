import { z } from "zod";

/**
 * B3 (P5): a builder edits the card of its own agent (PATCH /api/builder/agents/:id/card). Only agents registered here
 * whose card this host signs (the root or the owner's hosted registry); never imported agents, claim pointers or agents
 * of an external (Connector) registry, nor cards whose identity is stale (409 card_identity_stale). The server sanitises the text (NFC, invisible characters removed), checks every
 * interface URL (https, public DNS name), re-signs the card with the registry's current key and bumps its `version`;
 * the next epoch anchors the new card hash.
 */

const httpsUrl = z.string().trim().max(300).pipe(z.url({ protocol: /^https$/, message: "Use an https:// address" }));

/** One A2A interface of the card (`supportedInterfaces`). */
export const builderCardInterfaceSchema = z.strictObject({
  url: httpsUrl,
  protocolBinding: z.enum(["JSONRPC", "GRPC", "HTTP+JSON"]).default("JSONRPC"),
  protocolVersion: z.string().trim().regex(/^\d{1,3}(\.\d{1,3}){0,2}$/, "A version like 1.0").default("1.0"),
});

/**
 * PATCH /api/builder/agents/:id/card. Every field optional, at least one given. `endpoint` is the short form of
 * `interfaces: [{ url: endpoint }]` (one or the other). The first interface is the agent's endpoint.
 */
export const builderCardPatchSchema = z.strictObject({
  name: z.string().trim().min(2, "Too short").max(60).optional(),
  description: z.string().trim().min(10, "Say what the agent is for").max(400).optional(),
  skills: z.array(z.string().trim().min(2).max(40)).min(1, "Add at least one skill").max(10).optional(),
  interfaces: z.array(builderCardInterfaceSchema).min(1, "Add at least one interface").max(5).optional(),
  endpoint: httpsUrl.optional(),
  /** What the agent is built on (card runtime extension); "custom" also names no particular framework. */
  framework: z.enum(["claude", "grok", "muse", "openclaw", "dots", "custom"]).optional(),
})
  .refine((v) => Object.values(v).some((x) => x !== undefined), { message: "Change at least one field", path: ["_"] })
  .refine((v) => v.endpoint === undefined || v.interfaces === undefined, { message: "Send endpoint or interfaces, not both", path: ["endpoint"] });
export type BuilderCardPatch = z.infer<typeof builderCardPatchSchema>;

/** The answer of a card edit. */
export interface BuilderCardEditResult {
  agentId: string;
  /** the card's new `version` */
  version: string;
  /** keccak256 of the new card's canonical bytes: the leaf input the next epoch anchors */
  cardHash: string;
  status: "listed" | "suspended";
  /**
   * The system hold the edit lifted, or null. claim_revoked (the ERC-8004 claim the agent came from ended, and the owner
   * has now replaced the copied content) and wallet_unlinked_unsigned (ruling P5-R2: the re-sign dropped the unlinked
   * wallet) are lifted by an edit that changes the text; a re-sign that only drops a wallet lifts nothing. An admin's
   * suspension stays; did_superseded and claim_revoked_unsigned refuse the edit (409 card_identity_stale).
   */
  holdCleared: "claim_revoked" | "wallet_unlinked_unsigned" | null;
  /** always true: lookups keep serving the last anchored card (with its proof) until the next epoch anchors this one */
  pendingUpdate: true;
}

/** Why PATCH /api/builder/agents/:id/card refuses an agent (its error code); see lib/card-edit.ts in the API. */
export type CardEditRefusal =
  | "not_editable" | "external_registry" | "not_sealed" | "card_identity_stale" | "role_inactive" | "registry_inactive" | "not_hosted";

/**
 * Why a builder's agent is held back (B4): its system reason (lib/holds.ts in the API) or `tombstoned` (its external
 * registry's Connector removed it). An admin suspension is the separate `adminSuspended` flag.
 */
export type BuilderHold = "claim_revoked" | "claim_revoked_unsigned" | "did_superseded" | "wallet_unlinked_unsigned" | "tombstoned";

/** One row of GET /api/builder/agents: the caller's own agents only. */
export interface BuilderAgentView {
  /** Launch L-SOURCES: the yearly verification (L2) state, as on lookups (AgentCardView.verification) */
  verification?: { level: number; validUntil: string | null; renewable: boolean; lapsed: boolean };
  id: string;
  did: string;
  name: string;
  domain: string;
  endpoint: string;
  /** the derived trust level (as the next leaf carries it) */
  trustLevel: number;
  status: "draft" | "listed" | "suspended" | "claimed";
  domainVerified: boolean;
  sealedAt: string | null;
  previousDid: string | null;
  /** this agent's KYA requests (chargeStatus: P3 KYA billing; "none" while billing is off) */
  kya: { id: string; status: "pending" | "approved" | "rejected"; chargeStatus: "none" | "awaiting_payment" | "charged" | "included" | "waived" | "reversed"; note: string | null; createdAt: string }[];
  /** the system hold (shown to the owner only), or null */
  hold: BuilderHold | null;
  /** an admin suspended it (no reason text is exposed) */
  adminSuspended: boolean;
  /** PATCH /api/builder/agents/:id/card would accept an edit now (same checks) */
  editable: boolean;
  /** the code PATCH would refuse with, or null when editable */
  editRefusal: CardEditRefusal | null;
  /** ISO time the agent's current anchored card state was anchored (posted epoch); null with proofs off or until a posted epoch carries it */
  anchoredAt: string | null;
}
