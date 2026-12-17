/**
 * Wire types of the resolver / watcher network (P4). Bigints travel as decimal strings; hashes and keys as lowercase 0x hex.
 */
import { z } from "zod";
import type { AgentCardView } from "./api.js";

/** GET /api/v1/network/deployment: the contracts the network runs on (public addresses only). */
export interface NetworkDeployment {
  chainId: number;
  contracts: {
    RootAnchor: string; RegistryDirectory: string; OperatorStaking: string; FaultVerifier: string; WorkPool: string; USDC: string;
    /** MVP A5: the TEST-ONLY stake token of a testnet-profile deployment (OperatorStaking.token()); absent otherwise */
    TestSGTX?: string;
    /** P7: the real SGTX of an SGTX-pool deployment (OperatorStaking.token(); transfer-gated until the TGE unlock); absent otherwise */
    SGTX?: string;
  };
  rootRegistryId: string;
}

/** GET /api/v1/sync/head: the newest epoch whose root is posted on chain (null body: none yet). */
export interface SyncHead {
  epoch: string;
  root: string;
  resolverSetRoot: string;
  postedAt: string | null;
  txHash: string | null;
}

/** An Ed25519 key of a registry: `kid` is `<registryId>#<version>`, `publicKey` the raw 32 bytes in base64url. Retired keys still verify older cards. */
export interface SyncRegistryKey { kid: string; publicKey: string; retired: boolean }

/** A registry of the anchored epoch: its branch root and leaf count as hashed into the root tree, and its card keys. */
export interface SyncRegistry {
  /** the registry's bytes32 id, also its key in the root tree */
  registryId: string;
  branchRoot: string;
  leafCount: string;
  keys: SyncRegistryKey[];
}

/**
 * One leaf of a branch tree. `valueHash` is the value in the tree (all zero in a delta page: the leaf was removed). The
 * leaf inputs (cardHash … updatedEpoch) are those the anchored value was hashed from, null where this API keeps no stored
 * version of the leaf or the leaf was removed: a node counts such a leaf in the root but never answers for it. `card`
 * (with `agentId` = the DID and `id` = the registry's agent id) is set only when it hashes to `cardHash` and the DID
 * derives the leaf key. `tier` is the effective tier as anchored; `status` is 1 listed, 2 suspended.
 */
export interface SyncLeaf {
  registryId: string;
  key: string;
  valueHash: string;
  agentId: string | null;
  id: string | null;
  card: Record<string, unknown> | null;
  cardHash: string | null;
  tier: number | null;
  status: number | null;
  kyaCredHash: string | null;
  updatedEpoch: string | null;
  /** the credential whose hash the leaf carries (vc+jwt, public) and the EAS attestation of this agent's key, if any */
  kya: { jwt: string; attestationUid: string | null } | null;
}

/** A page of a snapshot (`epoch` = the requested epoch) or of the deltas (`epoch` = `to`). `registries` is the same on every page. */
export interface SyncPage {
  epoch: string;
  root: string;
  registries: SyncRegistry[];
  leaves: SyncLeaf[];
  nextCursor: string | null;
}

/** A resolver of an epoch's committed set: its operator (staked on chain), answer signer, public endpoint and region. */
export interface NetworkResolver {
  operator: string;
  signer: string;
  endpoint: string;
  region: string;
  /**
   * P7b-5: the committed selection weight in a protocol v2 epoch (resolverSetRoot = resolverSetRootV2 over operators and
   * weights; rank with rankResolversWeighted / verifySelectionV2); null in a v1 epoch (verifySelection).
   */
  weight: number | null;
}

/**
 * GET /api/v1/network/resolvers?epoch=: the resolver set the worker committed with a posted epoch (default the newest).
 * `resolverSetRoot` = RootAnchor.resolverSetRootAt(epoch) = keccak256(abi.encode(address[] operators)), operators
 * ascending as uint160 (ZERO for an empty set); `resolvers` in that order.
 */
export interface NetworkResolvers {
  epoch: string;
  resolverSetRoot: string;
  resolvers: NetworkResolver[];
}

/** A resolver's signed Answer on the wire (FaultVerifier's struct; uint64 fields as decimal strings). */
export interface NetworkAnswer {
  key: string;
  registryId: string;
  present: boolean;
  valueHash: string;
  epoch: string;
  root: string;
  drandRound: string;
  requestId: string;
}

/**
 * One result a resolver returned, as the gateway verified it: the resolver's own signed answer, proof and card (check
 * them with @ar/verify verifyResolverAnswer), `agent.id` and `reputation` from this API (null where it knows no agent),
 * `cardSignatureValid` as the gateway checked it, `kya` only when its credential hash is the one the leaf commits.
 */
export interface NetworkLookupResult {
  agent: { id: string | null; did: string | null; registryId: string };
  card: Record<string, unknown> | null;
  cardSignatureValid: boolean;
  kya: { jwt: string; attestationUid: string | null } | null;
  proof: Record<string, unknown>;
  answer: NetworkAnswer;
  answerSig: string;
  reputation: AgentCardView["reputation"] | null;
}

/**
 * An online node a caller can ask directly (MVP A4): `endpoint` is its public URL; `GET <endpoint>/v1/lookup` answers
 * from its mirrored anchored tree with a Merkle proof the caller checks against the on-chain root (@ar/verify).
 */
export interface NetworkNodeRef { id: string; label: string; endpoint: string }

/**
 * GET /api/v1/lookup (P4 Task 13). `resolver` set: `results` are the selected resolver's signed, verified answers
 * (NetworkLookupResult; one per search hit, all with one requestId; a resolve answers present or a signed absence).
 * `resolver: null`: this API's own builtin answer (AgentCardView, unsigned, with proofs where anchored); selection
 * `unavailable` (network off, no posted epoch, no or mismatching resolver set, no fresh beacon, a search without a search
 * term) or `exhausted` (every attempt failed; a search answered with zero hits counts as failed, so a resolver
 * answer always holds at least one hit). `query.queryKey` is the selection key (null when nothing was selected for).
 * `selection.rank` is the answering resolver's 1-based rank (null without one): check it with @ar/verify verifySelection
 * (v1 epochs) or verifySelectionV2 (v2 epochs: the members carry weights) against GET /api/v1/network/resolvers?epoch=<setEpoch>.
 */
export interface NetworkLookupResponse {
  query: { registry: string; agent: string; queryKey: string | null } | { id: string; queryKey: string | null } | { q: string; minLevel: number; limit: number; queryKey: string | null };
  /** the latest posted epoch (null before the first) */
  epoch: string | null;
  root: string | null;
  anchor: { chainId: number; contract: string; txHash: string | null } | null;
  drandRound: string | null;
  selection: { status: "ok" | "unavailable" | "exhausted"; setEpoch: string | null; round: string | null; randomness: string | null; rank: number | null };
  resolver: { operator: string; signer: string } | null;
  results: NetworkLookupResult[] | AgentCardView[];
  /** MVP A4: online joined/resolver nodes to ask directly (at most LOOKUP_NODES_MAX, random pick of the freshest); absent on old hubs */
  nodes?: NetworkNodeRef[];
}

/* ------------------------------------------------------------------ watch reports (P4 Task 14) */

const HEX32_RE = /^0x[0-9a-fA-F]{64}$/;
const hex32 = (what: string) => z.string().regex(HEX32_RE, `${what}: 32 bytes as 0x hex`).transform((v) => v.toLowerCase());
/** a uint64 as a decimal string (no sign, no leading zeros) */
const uint64String = (what: string) => z.string().regex(/^(0|[1-9][0-9]{0,19})$/, `${what}: a decimal uint64`).refine((v) => BigInt(v) < 1n << 64n, `${what}: a decimal uint64`);
const uint32 = z.number().int().min(0).max(0xffff_ffff);

/** Most measurements and most samples in one report. */
export const WATCH_REPORT_MAX_ITEMS = 200;

/**
 * One signed Measurement (EIP-712, @ar/verify measurementTypedData) as it travels: uint64s as decimal strings, `sig` the
 * watcher signer's 65-byte signature (v 27/28, low s). `observedAt` is unix seconds.
 */
export const measurementWireSchema = z.object({
  agentKey: hex32("agentKey"),
  epoch: uint64String("epoch"),
  observedAt: uint64String("observedAt"),
  up: z.boolean(),
  httpStatus: z.number().int().min(0).max(0xffff),
  latencyMs: uint32,
  probeId: hex32("probeId"),
  sig: z.string().regex(/^0x[0-9a-fA-F]{130}$/, "sig: a 65-byte signature as 0x hex").transform((v) => v.toLowerCase()),
});
export type MeasurementWire = z.input<typeof measurementWireSchema>;

/** One sampled resolver answer. `challengeTx` (the FaultVerifier.challenge transaction) only with verdict "invalid". */
export const resolverSampleSchema = z.object({
  operator: z.string().regex(/^0x[0-9a-fA-F]{40}$/, "operator: an address").transform((v) => v.toLowerCase()),
  requestId: hex32("requestId"),
  round: uint64String("round"),
  verdict: z.enum(["valid", "invalid", "timeout", "error"]),
  latencyMs: uint32,
  challengeTx: hex32("challengeTx").optional(),
}).refine((s) => s.challengeTx === undefined || s.verdict === "invalid", { message: "challengeTx only goes with verdict invalid", path: ["challengeTx"] });
export type ResolverSampleWire = z.input<typeof resolverSampleSchema>;

/** POST /api/v1/watch/reports (watcher nodes, signed request). `epoch`: a posted epoch every measurement is for. */
export const watchReportSchema = z.object({
  epoch: uint64String("epoch"),
  measurements: z.array(measurementWireSchema).max(WATCH_REPORT_MAX_ITEMS).default([]),
  samples: z.array(resolverSampleSchema).max(WATCH_REPORT_MAX_ITEMS).default([]),
});
export type WatchReport = z.input<typeof watchReportSchema>;

/** Why one item of a report was not stored (the rest of the report is). */
export type WatchRejectReason =
  | "duplicate" | "epoch_mismatch" | "stale_observation" | "not_a_leaf" | "own_agent" | "hourly_limit"
  | "not_in_resolver_set" | "own_operator";

/**
 * The answer to a watch report. `units.credited`: watcher work units this report earned (+1 per new measurement of an
 * agent and epoch the operator has not earned a unit for yet, at most MEASUREMENTS_PER_HOUR_CAP per operator and UTC
 * hour); `units.reason` says why none could be earned (null when eligible).
 */
export interface WatchReportResult {
  accepted: { measurements: number; samples: number };
  rejected: { kind: "measurement" | "sample"; index: number; reason: WatchRejectReason }[];
  units: { credited: number; reason: "not_live" | "not_active" | "network_unavailable" | "cap_reached" | null };
}

/** One answer_evidence row (GET /api/v1/watch/evidence): a signed resolver answer the gateway rejected. Re-verify it yourself. */
export interface WatchEvidence {
  id: string;
  operator: string;
  signer: string;
  /** the Answer as received (uint64s as decimal strings) */
  answer: Record<string, unknown>;
  answerSig: string;
  reason: "contradicts_anchor" | "foreign_signer";
  createdAt: string;
  /** pass as `after` to read the rows after this one */
  cursor: string;
}

/** GET /api/v1/watch/evidence?after=&limit= (oldest first). `next`: the cursor to poll with next time (null before any row). */
export interface WatchEvidencePage {
  evidence: WatchEvidence[];
  next: string | null;
  more: boolean;
}

/**
 * GET /api/v1/nodes/:id/earnings (owner or admin; P4 Task 17). Money amounts are decimal strings of integer micro-units
 * (MAIN-M1). `units`: the node's operator's work_units_hourly rows of the last 30 days, oldest first (hour = ISO UTC
 * hour start). `claims`: payouts the chain index saw claimed by the operator. `claimable`: leaves the Work Pool reader
 * offers for the operator, minus periods already claimed and periods cancelled or expired on chain; empty until the
 * reader is wired.
 */
export interface NodeEarnings {
  units: { hour: string; units: number; faults: number }[];
  claims: { period: string; amountMicroUsdc: string; txHash: string }[];
  claimable: { period: string; amountMicroUsdc: string; proof: string[]; root: string; claimableAt: string }[];
}
