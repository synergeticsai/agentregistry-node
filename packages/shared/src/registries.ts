import { z } from "zod";

/**
 * The public registry tree (B2, for the P5 explorer): read-only, unauthenticated, paginated, cacheable for 60 s.
 *   GET /api/v1/registries?parent=<id|root>&cursor=&limit=   RegistryTreeResponse
 *   GET /api/v1/registries/:id                               RegistryDetailResponse
 *   GET /api/v1/registries/:id/agents?cursor=&limit=          RegistryAgentsResponse
 * `<id>` is the registry's bytes32 id (0x…), its uuid or its slug. Registries still in setup or refused on chain
 * (`onchain_status = failed`) are not part of the tree (404). No personal data: a registry is named by its own display
 * name, never by its owner's account.
 */

type Hex = `0x${string}`;

/** One registry of the tree. */
export interface RegistryNodeView {
  /** bytes32 registry id (RegistryDirectory id, the prefix of its card key ids) */
  id: Hex;
  slug: string;
  name: string;
  kind: "root" | "company" | "platform" | "country" | "imported";
  /** 0 = the root */
  level: number;
  /** the parent's bytes32 id; null for the root */
  parentId: Hex | null;
  /** hosted: this host keeps its keys; external: it signs its own cards (Connector); imported: an import branch */
  hosting: "hosted" | "external" | "imported";
  status: "attached" | "syncing" | "live";
  /** RegistryDirectory record: pending until the worker created it on chain */
  onchainStatus: "pending" | "created";
  /**
   * RegistryDirectory.isActive as last mirrored (P2-R60 A2): false once a GUARDIAN suspended this registry or an ancestor.
   * Its agents are then hidden (the agents list is empty) and anchored as suspended.
   */
  onchainActive: boolean;
  /** agents listed in this registry now (live database; hidden, suspended and removed agents not counted) */
  agentCount: number;
  /** child registries in the tree */
  childCount: number;
  /** this registry's branch in the latest epoch posted on chain; null when it was not part of it */
  anchored: { epoch: string; branchRoot: Hex; leafCount: number } | null;
  lastSyncAt: string | null;
}

/** The latest root posted on chain (RootAnchor.rootAt(epoch) == root), or null before the first one. */
export interface LatestEpochView { epoch: string; root: Hex; postedAt: string | null }

export interface RegistryTreeResponse {
  /** the registry whose children are listed */
  parent: RegistryNodeView | null;
  /** ordered by slug; at most `limit` */
  children: RegistryNodeView[];
  /** pass as `cursor` for the next page; null on the last page */
  nextCursor: string | null;
  latestEpoch: LatestEpochView | null;
}

export interface RegistryDetailResponse {
  registry: RegistryNodeView;
  /** from the root down to the parent (empty for the root) */
  ancestors: RegistryNodeView[];
  latestEpoch: LatestEpochView | null;
}

/** An agent of one registry as the explorer lists it. Server data: check it with GET /api/lookup/:id and @ar/verify. */
export interface RegistryAgentView {
  /** the agent's uuid (GET /api/lookup/:id, /api/v1/agents/:id/card.json) */
  id: string;
  did: string;
  name: string;
  description: string;
  /** the derived trust level, as the next leaf will carry it */
  trustLevel: number;
  /** registry: registered here; directory: indexed from an import source */
  source: "registry" | "directory";
  sealedAt: string;
  /** the epoch of this agent's newest version at or before the latest posted epoch; null when it was never anchored */
  anchoredEpoch: string | null;
  /** a Merkle proof can be served for it (anchored, listed in that version, proofs configured): see GET /api/lookup/:id */
  proofAvailable: boolean;
}

export interface RegistryAgentsResponse {
  registry: RegistryNodeView;
  /** newest first; empty while the registry is suspended on chain */
  agents: RegistryAgentView[];
  nextCursor: string | null;
}

/** An opaque page cursor: pass back exactly the `nextCursor` the server sent (anything else is 400 bad_cursor). */
const cursor = z.string().max(300);
const limit = z.coerce.number().int().min(1).max(100).default(50);

/** GET /api/v1/registries query. `parent` defaults to the root. */
export const registryTreeQuerySchema = z.object({
  parent: z.string().trim().min(1).max(80).default("root"),
  cursor: cursor.optional(),
  limit,
});

/** GET /api/v1/registries/:id/agents query. */
export const registryAgentsQuerySchema = z.object({ cursor: cursor.optional(), limit });
