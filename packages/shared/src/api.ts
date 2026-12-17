import type { NetworkStage, Role } from "./roles.js";

/** Response shapes the web app reads. The API returns exactly these. */

export type RoleStatus = "setup" | "pending" | "active" | "rejected" | "suspended";

export interface MeResponse {
  user: {
    id: string;
    /** the short, non-PII "Account ID" (first 8 characters of id) that SIWE statements name */
    accountRef: string;
    email: string;
    /** the IAM `name` claim or the name typed at sign-up; null when IAM gave none (never derived from the email) */
    name: string | null;
    emailVerified: boolean;
    isAdmin: boolean;
    createdAt: string;
  };
  /** started: false until the role's setup has been run once */
  roles: Array<{ role: Role; status: RoleStatus; foundingPartner: boolean; started: boolean }>;
  networkStage: NetworkStage;
  /** sandbox shortcuts are available (hosted sandbox nodes, test syncs) */
  sandboxTools: boolean;
  /** how people sign in: with a password, or through Cognito/IAM (password forms are then off) */
  authMode: "password" | "iam";
  /** "cognito" when the caller signed in through the shared Cognito pool as an individual (L-B2C-COGNITO); absent otherwise */
  provider?: "cognito";
}

export interface ApiError {
  error: string;          // machine code, e.g. "invalid_credentials"
  message: string;        // safe to show to the user
  fields?: Record<string, string>;
}

type Hex = `0x${string}`;

/** A compressed sparse-Merkle proof: `bitmap` is a uint256 as a decimal string, siblings by height ascending. */
export interface WireProof { bitmap: string; siblings: Hex[] }

/**
 * Proof of an agent leaf (spec §8.12), bigints as decimal strings. branchProof: valueHash under key in branchRoot;
 * rootProof: branchValueHash(branchRoot, leafCount, epoch) under registryId in root; root = RootAnchor.rootAt(epoch).
 * valueHash = agentValueHash(cardHash(card), trustLevel, leaf.status, leaf.kyaCredHash, leaf.updatedEpoch).
 */
export interface AgentProof {
  epoch: string;
  root: Hex;
  registryId: Hex;
  key: Hex;
  valueHash: Hex;
  branchProof: WireProof;
  branchRoot: Hex;
  leafCount: string;
  rootProof: WireProof;
  /** where the root was posted; txHash is null when the worker could not recover the posting transaction */
  anchor: { chainId: number; contract: Hex; txHash: Hex | null };
  /** leaf fields that are not in the card or the view */
  leaf: { status: "listed" | "suspended"; kyaCredHash: Hex; updatedEpoch: string };
}

/** A public Agent Card as returned by lookups (lite paper, section 5). */
export interface AgentCardView {
  id: string;
  did: string;
  name: string;
  description: string;
  /**
   * Who publishes the agent: a registry agent's registry name (`account <ref>` under the root registry); an imported agent's
   * on-chain owner (ERC-8004 / legacy token owner, a 0x address) or its MCP publisher. null when none is known: an import
   * system account is never shown as an owner.
   */
  owner: string | null;
  registry: string;
  endpoint: string;
  skills: string[];
  trustLevel: number;
  /**
   * The owner's KYA credential (owner-level: every agent of the owner shows it while it is valid). `jwt` is the issuer-signed
   * vc+jwt and `attestation` the agent's EAS attestation uid once the worker has recorded it: check both with
   * @ar/verify verifyKya. Unauthenticated server data until verified.
   */
  credential?: { issuer: string; level: number; expiresAt: string; jwt?: string; credHash?: string; attestation?: { uid: string; schema?: string } };
  /**
   * Reputation aggregates (P4 Task 20A): score 0-100 over visible reviews, null while the agent is new (fewer than 3);
   * uptime a fraction 0-1 and latencyMs, medians over at least two watcher operators, else null. isNew and paymentsCompleted
   * (used on-chain receipts) are absent until the aggregates have been computed. Never changes the trust level.
   */
  reputation: { score: number | null; reviews: number; uptime: number | null; latencyMs: number | null; isNew?: boolean; paymentsCompleted?: number };
  limits?: { perDayUsd: number };
  sealedAt: string;
  /** keccak256 of the card's canonical bytes (0x…), for agents sealed by a registry here */
  cardHash?: string;
  /** the signed A2A Agent Card (JSON), for agents sealed by a registry here */
  card?: Record<string, unknown>;
  /**
   * Merkle proof of the agent's LAST ANCHORED state against the root posted on chain (check it with @ar/verify). When
   * set, card, cardHash and trustLevel are that anchored state. Absent for listings indexed from elsewhere and for
   * agents not anchored yet.
   */
  proof?: AgentProof;
  /** the agent's live record differs from its last anchored state (or it was never anchored): the next epoch anchors it */
  pendingUpdate?: boolean;
  /**
   * For agents registered here when proofs are on: ok = proof attached; unanchored = not in the latest posted epoch yet;
   * busy = the server could not load the snapshot in time (retry); card_mismatch = anchored, but the stored card does
   * not match the anchored card hash, so no proof can be served. Absent for listings from elsewhere.
   */
  /** onchain: an ERC-8004 import, proven by its token on its own chain (not anchored in the registry tree) */
  proofStatus?: "ok" | "unanchored" | "busy" | "card_mismatch" | "onchain";
  /**
   * The CAIP-10 wallets the card names (identity extension), each with `verified`: whether the agent's owner proved it with
   * SIWE here. On cards of EXTERNAL registries (Task 16) the wallets are the registry's own assertion and may be unverified;
   * on cards this host signs they are always verified (P2-R51). Absent when the card names none.
   */
  wallets?: { caip10: string; verified: boolean }[];
  /** where an indexed listing came from (source "directory") */
  /**
   * unreachable: the source's registration file could not be fetched or no longer validates (ERC-8004 imports); the
   * agent is shown with its last valid card.
   */
  listing?: { registry: string; registryUrl: string; name: string; website: string; unreachable?: boolean };
  source: "directory" | "indexer" | "registry";
  /**
   * Launch L-GROWTH (L-R56): for an imported listing (source "directory"), the importer that listed it, from this server's
   * own records (never read from the card). Absent on agents registered here and on indexer listings.
   */
  importSource?: "mcp" | "erc8004" | "legacy";
  /**
   * Launch L-GROWTH (L-R56): whether the owner can claim this imported listing here now ("Is this your agent? Claim it"),
   * and how: `siwe` = sign with the ERC-8004 owner wallet (POST /api/siwe/nonce purpose claim), `dns` = a DNS record on the
   * MCP namespace domain (POST /api/claims/:id/dns). When not, `reason` is the error code the claim would answer
   * (claim_unsupported, source_inactive, agent_suspended, already_claimed). A hint only: the claim itself checks again.
   * Absent on agents registered here and on indexer listings. `chainId` (on-chain agents, 2026-12-16): the chain of the
   * agent's token, which the SIWE message of its claim names (it can be another chain than this API's CHAIN_ID).
   */
  claim?: { claimable: true; method: "siwe" | "dns"; chainId?: number } | { claimable: false; reason: string; chainId?: number };
  /** MVP A4: online nodes to ask directly (see NetworkNodeRef); absent on old hubs */
  nodes?: { id: string; label: string; endpoint: string }[];
  /**
   * Launch L-SOURCES: the registry this result comes from, as the registry of registries sees it. `registry` (above) stays
   * the registry's name (backward compatible); this object carries its tier (native = attached here and in our Merkle
   * root, indexed = read-only external mirror, linked = the contract's owner proved control), verifiedBadge (the owner's
   * plan has registry.verified_badge) and, for imported results, the registry source id (GET /api/v1/sources).
   */
  registryInfo?: { name: string; tier: "native" | "indexed" | "linked"; verifiedBadge: boolean; sourceId?: string };
  /** Launch L-SOURCES: one of the site's agent icons, for agents registered here whose card iconUrl is <APP_ORIGIN>/icons/agents/<key>.svg */
  iconKey?: string;
  /** Launch L-SOURCES: how many lookups returned this agent in the last 7 days (public aggregate; absent when not counted) */
  lookups7d?: number;
  /** Launch L-SOURCES: the name to show (a trailing machine id such as "agent-<uuid>" removed); `name` stays the raw name */
  displayName?: string;
  /** Launch L-SOURCES: the description is generator boilerplate ("Agent card for AGENT device ..."): show the skills instead */
  descriptionIsTemplate?: true;
  /**
   * Launch L-SOURCES: the yearly verification (L2) state. level = effective tier now; validUntil = the owner's newest
   * credential expiry (null: never verified); lapsed = expired (the agent is back at its own level, at most L1, still listed);
   * renewable = lapsed or expiring within 30 days.
   */
  verification?: { level: number; validUntil: string | null; renewable: boolean; lapsed: boolean };
}

export interface LookupResponse {
  results: AgentCardView[];
  /** Launch L-SOURCES: the number of matching listed agents (all pages); a lower bound when totalCapped */
  total: number;
  /** true when more agents match than a lookup counts (it counts up to the last reachable page): show `total` as "N+" */
  totalCapped?: boolean;
  source: "directory" | "indexer" | "registry";
  /**
   * Launch L-SOURCES: pass as `cursor` for the next page; null on the last page. API access: a signed cursor, bound to the
   * query, its filters and the caller, valid 15 minutes (anonymous) or an hour (signed in, API key). A cursor that is not
   * valid here answers 400 `cursor_invalid`, an expired one 400 `cursor_expired`: start again from the first page.
   */
  nextCursor?: string | null;
  /** API access: set when nextCursor is null although more agents match, because this caller reached its paging depth */
  more?: LookupMore;
}

/**
 * API access: why a page ends although more results exist: the caller reached the deepest result its access pages to
 * (LIMITS_ENFORCE `depth`).
 *  - depth_anonymous: no API key and not signed in (200 results; 100 without search terms; a registry listing 200)
 *  - depth_session: signed in on the website (the free key's 1,000)
 *  - depth_plan: an API key, at its plan's registry.lookups.max_depth (Individual 1,000; paid plans 10,000)
 */
export interface LookupMore {
  reason: "depth_anonymous" | "depth_session" | "depth_plan";
  /** how many results deep this caller may page */
  maxDepth: number;
  /** what lifts the cap, in words for people */
  hint: string;
}

/** Where a node runs, as its owner set it: ISO 3166-1 alpha-2 country, city, and the map point (degrees). */
export interface NodeLocation { country: string; city: string; latitude: number; longitude: number }

export interface NodeView {
  id: string;
  kind: "resolver" | "watcher";
  region: string;
  network: string;
  status: "pending" | "installing" | "certifying" | "live" | "suspended";
  publicKey: string | null;
  version: string | null;
  foundingPartner: boolean;
  /**
   * amountMicroUsdc: decimal string of integer micro-units (MAIN-M1), the on-chain stake when the operator is indexed, else
   * the recorded one. amountUsdc: DEPRECATED whole-USDC number alias, kept only because the console still reads it (P5 switches).
   */
  stake: { status: "none" | "covered" | "pending" | "placed"; amountMicroUsdc: string; amountUsdc: number };
  /** The Work Pool payee and slashing identity of the node (lowercase), its EVM signer and the operator's jail flag, as indexed from the chain. */
  operator?: string | null;
  signer?: string | null;
  jailed?: boolean;
  /** The chain index's view of the operator (micro-unit strings), null until the operator has staked. */
  stakeOnChain?: { stakedMicroUsdc: string; unbondingMicroUsdc: string; slashedTotalMicroUsdc: string } | null;
  /** null until the owner sets it (PUT /api/v1/nodes/:id/location) */
  location?: NodeLocation | null;
  createdAt: string;
}

/**
 * Measured node numbers (P4 Task 17); nothing here is sampled or invented. With too little data the numbers are 0 and
 * `insufficientData` is true. Watchers have no availability or latency: both are null.
 */
export interface NodeMetrics {
  /** % of attempts answered, 7 d (gateway usage plus watcher samples); 0 with insufficientData under 50 attempts; null for watchers */
  availability: number | null;
  /** p95 answer latency in ms from the gateway's latency buckets, 24 h (upper bound of the bucket); 0 without answers; null for watchers */
  p95Ms: number | null;
  /** minutes since the first posted epoch above the node's synced epoch was posted; 0 when current */
  freshnessMin: number;
  /** 100 × valid / (valid + invalid) over verified answers and watcher verdicts, 7 d; 0 without any */
  correctness: number;
  /** proven faults (fault_challenges with fault = true) in 180 d */
  strikes: number;
  /** 24 values, oldest first: work units per UTC hour */
  requestsPerHour: number[];
  /** % of all resolver work units in 24 h that are this operator's */
  trafficShare: number;
  /** claimed Work Pool payouts per UTC month of the period's claimableAt; microUsdc is a decimal string of micro-units (MAIN-M1) */
  earnings: { month: string; microUsdc: string }[];
  /** measurements the watcher had accepted in 7 d (watchers only) */
  reportsAccepted?: number;
  /** always false: the numbers are measured */
  sample: false;
  /** true while the headline numbers rest on too little data (a resolver under 50 attempts in 7 d; a watcher with no measurements) */
  insufficientData: boolean;
}

/** POST /api/siwe/nonce: sign `message` with the wallet, then POST it to /api/siwe/verify before expiresAt. */
export interface SiweNonceResponse { nonce: string; message: string; expiresAt: string }

/** A wallet linked with SIWE (GET /api/siwe/wallets). address lowercase; chain as CAIP-2. */
export interface WalletView { address: string; chainId: number; caip10: string; verifiedAt: string }

/** The result of claiming an imported agent: the new registry agent; the imported id now points at it. */
export interface ClaimResult { agentId: string; did: string; registry: string; pointerId: string; method: "siwe" | "dns" }

/** POST /api/connector/sync: the batch was applied (all of it, or nothing and an error). */
export interface ConnectorSyncResult {
  /** cards in the batch (every one was accepted) */
  accepted: number;
  /** tombstones that matched an agent of this registry (now removed: suspended, no leaf) */
  removed: number;
  /** this registry's branch root as the next epoch would build it now (includes our effective tier and KYA hash per leaf) */
  branchRoot: string;
  leafCount: number;
  /**
   * T16 b-m1: epochs were anchored while this answer was computed, so branchRoot may mix two states: do not echo it; the
   * next sync's answer is exact (a mismatch is not checked for such a batch)
   */
  branchRootStale?: true;
}
