import { EXT, cardHash, getExtension, verifyCard, type AgentCard, type IdentityParams, type KeyLike } from "@ar/card";
import { AgentStatus, ZERO, agentKey, agentValueHash, branchValueHash, verifyProof, type Hex, type SmtProof, type Tier } from "@ar/merkle";

/** A compressed SMT proof on the wire: `bitmap` is a uint256 as a decimal string. */
export interface WireProof { bitmap: string; siblings: Hex[] }

/**
 * The proof a lookup result carries (always the LAST ANCHORED state of the agent). Bigints are decimal strings.
 * `leaf` holds the leaf fields that are not in the card or the view, so the caller can recompute `valueHash`:
 * valueHash = agentValueHash(cardHash(card), view.trustLevel, leaf.status, leaf.kyaCredHash, leaf.updatedEpoch).
 */
export interface AgentProof {
  epoch: string;
  /** the root-tree root of `epoch` (what RootAnchor.rootAt(epoch) must return) */
  root: Hex;
  registryId: Hex;
  key: Hex;
  valueHash: Hex;
  branchProof: WireProof;
  branchRoot: Hex;
  leafCount: string;
  rootProof: WireProof;
  /** where the root was posted (informational: verify against a RootAnchor you trust, not this address) */
  anchor: { chainId: number; contract: `0x${string}`; txHash: Hex | null };
  leaf: { status: "listed" | "suspended"; kyaCredHash: Hex; updatedEpoch: string };
}

/** The parts of a lookup result (`AgentCardView` of @ar/shared) that verification reads. */
export interface VerifiableAgent {
  trustLevel: number;
  card?: Record<string, unknown>;
  proof?: AgentProof;
}

export interface VerifyContext {
  /** The agent id the caller asked for (the agent's DID). NFC-normalised here before the key is derived. */
  requestedAgentId: string;
  /** The registry the caller asked in (bytes32 hex), when it asked in one: the proof must be for that registry. */
  registryId?: Hex;
  /** RootAnchor.rootAt(epoch) read from the chain (or a cached recent root): ZERO when the epoch is not anchored. */
  rootAt(epoch: bigint): Promise<Hex>;
  /** Public key of a card signature's kid (`<registryId>#<version>`), e.g. from the registry's published keys. */
  resolveKey(kid: string): Promise<KeyLike | null>;
  /**
   * RootAnchor.isInvalidated(epoch). Required in practice: without it the anchored check fails closed, because an
   * invalidated epoch keeps its root in rootAt.
   */
  isInvalidated?(epoch: bigint): Promise<boolean>;
  /**
   * RegistryDirectory.isActive(registryId) (P2-R60 A2): false once a GUARDIAN suspended the registry or an ancestor (spec
   * §8.2: a suspended registry makes its whole subtree inactive), e.g. after its key leaked. Required in practice:
   * without it (or when it throws or answers anything but true) `registryActive` fails closed.
   */
  isRegistryActive?(registryId: Hex): Promise<boolean>;
}

export interface VerifyChecks {
  /** the card's JWS verifies with a key of the proof's registry */
  cardSignature: boolean;
  /** registryId is the requested registry, key == agentKey(registryId, NFC(requestedAgentId)), the card's identity extension agrees */
  keyBinding: boolean;
  /** valueHash is recomputed from the card and leaf fields, and the branch proof puts it under key in branchRoot */
  branchProof: boolean;
  /** the root-tree leaf branchValueHash(branchRoot, leafCount, epoch) is under registryId in root */
  rootProof: boolean;
  /** root == rootAt(epoch) on chain and the epoch is not invalidated */
  anchored: boolean;
  /** RegistryDirectory.isActive(proof.registryId) is true now (ctx.isRegistryActive) */
  registryActive: boolean;
}

/**
 * What a successful verification proves. ONLY `card` (the object passed in) and these fields are authenticated; every
 * other field of the view (name, did, owner, registry name, endpoint, credential, reputation, pendingUpdate, ...) is
 * unauthenticated server data. Read display values from the card, not from the view.
 */
export interface ProvenAgent {
  /** the anchored epoch the proof is for */
  epoch: bigint;
  /** the registry whose branch tree holds the agent. Without ctx.registryId, an agent id may match a leaf in ANY
   * registry: pass ctx.registryId whenever you know which registry you expect. */
  registryId: Hex;
  /** trust tier 0..4 committed in the leaf */
  tier: number;
  /** "suspended" also verifies: callers must require "listed" themselves */
  status: "listed" | "suspended";
  kyaCredHash: Hex;
  /** cardHash(card) committed in the leaf */
  cardHash: Hex;
}

/**
 * `proven` is set exactly when `ok` is true. **ok does not mean listed**: a suspended agent's leaf verifies too, so
 * check `proven.status === "listed"` (and `proven.tier`) before trusting the agent.
 */
export interface VerifyResult { ok: boolean; checks: VerifyChecks; reasons: string[]; proven?: ProvenAgent }

const HEX32 = /^0x[0-9a-fA-F]{64}$/;
const DEC = /^(0|[1-9][0-9]*)$/;
const UINT64_MAX = (1n << 64n) - 1n;
const UINT256_MAX = (1n << 256n) - 1n;

interface Parsed {
  epoch: bigint; root: Hex; registryId: Hex; key: Hex; valueHash: Hex;
  branchProof: SmtProof; branchRoot: Hex; leafCount: bigint; rootProof: SmtProof;
  status: number; kyaCredHash: Hex; updatedEpoch: bigint;
}

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const lower = (h: string) => h.toLowerCase() as Hex;

function hex32(v: unknown, what: string): Hex {
  if (typeof v !== "string" || !HEX32.test(v)) throw new Error(`${what} is not 32-byte hex`);
  return lower(v);
}

function uint(v: unknown, what: string, max: bigint): bigint {
  if (typeof v !== "string" || !DEC.test(v) || v.length > 80) throw new Error(`${what} is not a decimal string`);
  const n = BigInt(v);
  if (n > max) throw new Error(`${what} is out of range`);
  return n;
}

function wireProof(v: unknown, what: string): SmtProof {
  if (!isObj(v)) throw new Error(`${what} is missing`);
  if (!Array.isArray(v.siblings)) throw new Error(`${what}.siblings is not an array`);
  if (v.siblings.length > 256) throw new Error(`${what} has more than 256 siblings`);
  return { bitmap: uint(v.bitmap, `${what}.bitmap`, UINT256_MAX), siblings: v.siblings.map((s, i) => hex32(s, `${what}.siblings[${i}]`)) };
}

/** `absent`: a non-inclusion proof, whose `leaf` is ignored (status 0, kyaCredHash ZERO, updatedEpoch 0). */
function parseProof(p: unknown, absent = false): Parsed {
  if (!isObj(p)) throw new Error("no proof (not anchored yet, or not from a registry)");
  const leaf = absent ? { status: "absent", kyaCredHash: ZERO, updatedEpoch: "0" } : p.leaf;
  if (!isObj(leaf)) throw new Error("leaf is missing");
  if (!absent && leaf.status !== "listed" && leaf.status !== "suspended") throw new Error("leaf.status must be listed or suspended");
  return {
    epoch: uint(p.epoch, "epoch", UINT64_MAX),
    root: hex32(p.root, "root"),
    registryId: hex32(p.registryId, "registryId"),
    key: hex32(p.key, "key"),
    valueHash: hex32(p.valueHash, "valueHash"),
    branchProof: wireProof(p.branchProof, "branchProof"),
    branchRoot: hex32(p.branchRoot, "branchRoot"),
    leafCount: uint(p.leafCount, "leafCount", UINT64_MAX),
    rootProof: wireProof(p.rootProof, "rootProof"),
    status: absent ? 0 : leaf.status === "listed" ? AgentStatus.Listed : AgentStatus.Suspended,
    kyaCredHash: hex32(leaf.kyaCredHash, "leaf.kyaCredHash"),
    updatedEpoch: uint(leaf.updatedEpoch, "leaf.updatedEpoch", UINT64_MAX),
  };
}

/** Lone UTF-16 surrogates (a high surrogate not followed by a low one, or a low one not preceded by a high one). */
const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;

/** String.prototype.isWellFormed (Node 20+), with a regex fallback where it is missing. @internal */
export function wellFormed(s: string): boolean {
  const native = (s as string & { isWellFormed?: () => boolean }).isWellFormed;
  return typeof native === "function" ? native.call(s) : !LONE_SURROGATE.test(s);
}

/** @internal exported for tests: the fallback used when String.prototype.isWellFormed is missing */
export const wellFormedFallback = (s: string): boolean => !LONE_SURROGATE.test(s);

const msg = (e: unknown) => (e instanceof Error ? e.message : String(e));

/** Runs `f`; a throw becomes `fallback` and a reason, never an exception. */
async function guard<T>(reasons: string[], what: string, fallback: T, f: () => Promise<T> | T): Promise<T> {
  try {
    return await f();
  } catch (e) {
    reasons.push(`${what}: ${msg(e)}`);
    return fallback;
  }
}

/** The proof's registry is the requested one (when one was requested) and key == agentKey(registryId, agentId). */
function proofKeyBinding(p: Parsed, wanted: Hex | undefined, agentId: string, reasons: string[]): boolean {
  let ok = true;
  if (wanted !== undefined && wanted !== p.registryId) {
    reasons.push(`key binding: proof is for registry ${p.registryId}, not the requested ${wanted}`);
    ok = false;
  }
  if (agentKey(p.registryId, agentId).toLowerCase() !== p.key) {
    reasons.push("key binding: key is not agentKey(registryId, NFC(requestedAgentId))");
    ok = false;
  }
  return ok;
}

/** The root-tree leaf branchValueHash(branchRoot, leafCount, epoch) is under key registryId in root. */
function rootProofHolds(p: Parsed, reasons: string[]): boolean {
  const leaf = branchValueHash(p.branchRoot, p.leafCount, p.epoch);
  if (!verifyProof(p.root, p.registryId, leaf, p.rootProof)) {
    reasons.push("root proof: does not verify against root");
    return false;
  }
  return true;
}

/** root == rootAt(epoch) on chain (non-zero) and the epoch is not invalidated (fails closed without isInvalidated). */
async function anchoredHolds(p: Parsed, ctx: VerifyContext, reasons: string[]): Promise<boolean> {
  if (p.epoch === 0n) {
    reasons.push("anchored: epoch 0 is never anchored");
    return false;
  }
  const onChain: unknown = await ctx.rootAt(p.epoch);
  if (typeof onChain !== "string" || !HEX32.test(onChain) || lower(onChain) === ZERO) {
    reasons.push(`anchored: rootAt(${p.epoch}) has no root`);
    return false;
  }
  if (lower(onChain) !== p.root) {
    reasons.push(`anchored: root differs from rootAt(${p.epoch})`);
    return false;
  }
  if (typeof ctx.isInvalidated !== "function") {
    reasons.push("anchored: no isInvalidated callback, so an invalidated epoch cannot be ruled out");
    return false;
  }
  if ((await ctx.isInvalidated(p.epoch)) !== false) {
    reasons.push(`anchored: epoch ${p.epoch} is invalidated`);
    return false;
  }
  return true;
}

/** Validates the context fields both paths read; returns the requested registry (lowercase) or a reason. */
function checkContext(ctx: VerifyContext): { wanted: Hex | undefined } | { reason: string } {
  if (!isObj(ctx) || typeof ctx.requestedAgentId !== "string" || ctx.requestedAgentId === "") return { reason: "context: requestedAgentId is missing" };
  // a lone surrogate has no UTF-8 encoding: NFC + agentKey of it would hash a replacement character instead
  if (!wellFormed(ctx.requestedAgentId)) return { reason: "invalid_agent_id" };
  if (ctx.registryId !== undefined && (typeof ctx.registryId !== "string" || !HEX32.test(ctx.registryId))) {
    return { reason: "context: registryId is not 32-byte hex" };
  }
  return { wanted: ctx.registryId === undefined ? undefined : lower(ctx.registryId) };
}

/**
 * The tier committed in the leaf of an inclusion proof for this card: the one t in 0..4 with
 * agentValueHash(cardHash(card), t, status, kyaCredHash, updatedEpoch) == valueHash; undefined when none matches or the
 * input is malformed. The leaf commits the tier, so this is how a caller without a trustLevel (a resolver answer) learns
 * it; verifyAgentResult then checks the value hash and the proofs. Never throws.
 * @internal
 */
export function committedTier(card: unknown, proof: unknown): number | undefined {
  try {
    if (!isObj(card)) return undefined;
    const p = parseProof(proof);
    const hash = cardHash(card as unknown as AgentCard);
    for (const tier of [0, 1, 2, 3, 4] as const) {
      const v = agentValueHash({ cardHash: hash, tier, status: p.status, kyaCredHash: p.kyaCredHash, updatedEpoch: p.updatedEpoch });
      if (v.toLowerCase() === p.valueHash) return tier;
    }
  } catch {
    // malformed: no tier
  }
  return undefined;
}

/** What a successful non-inclusion verification proves: no agent `key` in `registryId` at the anchored `epoch`. */
export interface ProvenAbsence {
  epoch: bigint;
  registryId: Hex;
  key: Hex;
}

/**
 * Checks a non-inclusion proof (spec §8.12: a non-inclusion proof is an ordinary proof for value 0): the key binding to
 * the requested agent and registry, the proof shows no leaf (valueHash ZERO), and either the root-tree proof shows the
 * registry itself absent from root (FaultVerifier's registry-absent rule: every key under it is absent; the branch fields
 * are then ignored), or the root-tree proof puts branchValueHash(branchRoot, leafCount, epoch) under registryId AND the
 * branch proof puts ZERO under key in branchRoot; and root is anchored for an epoch that is not invalidated.
 * `cardSignature` and `registryActive` are vacuously true: an absence has no card, and an inactive registry has no
 * answerable agents, so absence is consistent with it (isRegistryActive is not called). `proof.leaf` is ignored.
 * Never throws. `absent` is set exactly when `ok` is true.
 * @internal used by verifyResolverAnswer for `present: false`
 */
export async function verifyAgentAbsence(proof: unknown, ctx: VerifyContext): Promise<{ ok: boolean; checks: VerifyChecks; reasons: string[]; absent?: ProvenAbsence }> {
  const checks: VerifyChecks = { cardSignature: true, keyBinding: false, branchProof: false, rootProof: false, anchored: false, registryActive: true };
  const reasons: string[] = [];
  try {
    const c = checkContext(ctx);
    if ("reason" in c) return { ok: false, checks, reasons: [c.reason] };
    let p: Parsed;
    try {
      p = parseProof(proof, true);
    } catch (e) {
      return { ok: false, checks, reasons: [`malformed proof: ${msg(e)}`] };
    }
    const agentId = ctx.requestedAgentId.normalize("NFC");
    checks.keyBinding = await guard(reasons, "key binding", false, () => proofKeyBinding(p, c.wanted, agentId, reasons));

    // Registry absent from root (then every key under it is absent), else the registry's branch leaf and a ZERO branch proof.
    const registryAbsent = await guard(reasons, "root proof", false, () => verifyProof(p.root, p.registryId, ZERO, p.rootProof));
    checks.rootProof = registryAbsent || (await guard(reasons, "root proof", false, () => rootProofHolds(p, reasons)));
    checks.branchProof = await guard(reasons, "branch proof", false, () => {
      if (p.valueHash !== ZERO) {
        reasons.push("branch proof: valueHash is not zero (an inclusion proof)");
        return false;
      }
      if (registryAbsent) return true;
      if (!verifyProof(p.branchRoot, p.key, ZERO, p.branchProof)) {
        reasons.push("branch proof: does not prove the key absent under branchRoot");
        return false;
      }
      return true;
    });
    checks.anchored = await guard(reasons, "anchored", false, () => anchoredHolds(p, ctx, reasons));
    const ok = Object.values(checks).every(Boolean);
    if (ok) return { ok, checks, reasons, absent: { epoch: p.epoch, registryId: p.registryId, key: p.key } };
  } catch (e) {
    reasons.push(`verification failed: ${msg(e)}`);
  }
  if (reasons.length === 0) reasons.push("verification failed");
  return { ok: false, checks, reasons };
}

/**
 * Checks a lookup result end to end (spec §8.12 client rules): the card's signature (with a key of the proof's
 * registry), the key binding to the requested agent and registry, the leaf value recomputed from the card, the branch
 * proof, the root-tree proof, that the root is the one anchored on chain for an epoch that is not invalidated, and that
 * the registry is active in RegistryDirectory (not suspended by the GUARDIAN, nor any ancestor).
 * Never throws: malformed input is `ok: false` with reasons. KYA validity is checked by verifyKya, resolver answer
 * signatures by verifyResolverAnswer (answer.ts).
 *
 * On success `proven` holds the authenticated leaf values; `ok: true` does NOT mean listed, check
 * `proven.status === "listed"`. Only `r.card` and `proven` are authenticated: the other
 * fields of a lookup result (name, did, credential, reputation, ...) are not. Without `ctx.registryId` the agent id may
 * match a leaf in any registry, so pass it whenever the caller knows which registry it expects.
 */
export async function verifyAgentResult(r: VerifiableAgent, ctx: VerifyContext): Promise<VerifyResult> {
  const checks: VerifyChecks = { cardSignature: false, keyBinding: false, branchProof: false, rootProof: false, anchored: false, registryActive: false };
  const reasons: string[] = [];
  let leafValues: ProvenAgent | undefined;
  try {
    if (!isObj(r)) return { ok: false, checks, reasons: ["result is not an object"] };
    const c = checkContext(ctx);
    if ("reason" in c) return { ok: false, checks, reasons: [c.reason] };
    const wanted = c.wanted;

    let p: Parsed | undefined;
    try {
      p = parseProof(r.proof);
    } catch (e) {
      reasons.push(`malformed proof: ${msg(e)}`);
    }
    const registryId = p?.registryId ?? wanted;

    // Card signature, with a key of the proof's (or the requested) registry only.
    const card = isObj(r.card) ? (r.card as unknown as AgentCard) : undefined;
    if (!card) reasons.push("card is missing");
    else {
      let foreign: string | undefined;
      const res = await verifyCard(card, async (kid) => {
        if (registryId !== undefined && !kid.toLowerCase().startsWith(`${registryId}#`)) {
          foreign = kid;
          return null;
        }
        try {
          return await ctx.resolveKey(kid);
        } catch (e) {
          reasons.push(`resolveKey(${kid}) failed: ${msg(e)}`);
          return null;
        }
      });
      checks.cardSignature = res.valid;
      if (!res.valid) reasons.push(foreign ? `card signature: signed by ${foreign}, a key of another registry` : `card signature: ${res.reason ?? "invalid"}`);
    }
    if (!p) return { ok: false, checks, reasons };

    // Key binding.
    const agentId = ctx.requestedAgentId.normalize("NFC");
    checks.keyBinding = await guard(reasons, "key binding", false, () => {
      let ok = proofKeyBinding(p, wanted, agentId, reasons);
      const identity = card ? getExtension<IdentityParams>(card, EXT.identity) : null;
      if (identity && identity.did.normalize("NFC") !== agentId) {
        reasons.push("key binding: the card's identity extension names another agent");
        ok = false;
      }
      if (identity && identity.registry.toLowerCase() !== p.registryId) {
        reasons.push("key binding: the card's identity extension names another registry");
        ok = false;
      }
      return ok;
    });

    // Leaf value recomputed from the card, then the branch proof.
    checks.branchProof = await guard(reasons, "branch proof", false, () => {
      if (!card) return false;
      if (p.valueHash === ZERO) {
        reasons.push("branch proof: valueHash is zero (a non-inclusion proof)");
        return false;
      }
      const tier = r.trustLevel;
      if (typeof tier !== "number" || !Number.isInteger(tier) || tier < 0 || tier > 4) {
        reasons.push("branch proof: trustLevel is not 0..4");
        return false;
      }
      if (p.updatedEpoch > p.epoch) {
        reasons.push("branch proof: leaf.updatedEpoch is after the anchored epoch");
        return false;
      }
      let hash: Hex;
      try {
        hash = cardHash(card);
      } catch (e) {
        reasons.push(`branch proof: card cannot be hashed: ${msg(e)}`);
        return false;
      }
      const value = agentValueHash({ cardHash: hash, tier: tier as Tier, status: p.status, kyaCredHash: p.kyaCredHash, updatedEpoch: p.updatedEpoch });
      if (value.toLowerCase() !== p.valueHash) {
        reasons.push("branch proof: valueHash does not match the card, trust level and leaf fields");
        return false;
      }
      if (!verifyProof(p.branchRoot, p.key, p.valueHash, p.branchProof)) {
        reasons.push("branch proof: does not verify against branchRoot");
        return false;
      }
      leafValues = { epoch: p.epoch, registryId: p.registryId, tier, status: p.status === AgentStatus.Listed ? "listed" : "suspended", kyaCredHash: p.kyaCredHash, cardHash: lower(hash) };
      return true;
    });

    // Root-tree proof: the registry's branch leaf of this epoch under key registryId.
    checks.rootProof = await guard(reasons, "root proof", false, () => rootProofHolds(p, reasons));

    // Anchored on chain, not invalidated.
    checks.anchored = await guard(reasons, "anchored", false, () => anchoredHolds(p, ctx, reasons));

    // The proof's registry is active in RegistryDirectory now (not suspended, nor any ancestor).
    checks.registryActive = await guard(reasons, "registry active", false, async () => {
      if (typeof ctx.isRegistryActive !== "function") {
        reasons.push("registry active: no isRegistryActive callback, so a suspended registry cannot be ruled out");
        return false;
      }
      if ((await ctx.isRegistryActive(p.registryId)) !== true) {
        reasons.push(`registry active: registry ${p.registryId} is not active in RegistryDirectory`);
        return false;
      }
      return true;
    });
  } catch (e) {
    reasons.push(`verification failed: ${msg(e)}`);
  }
  const ok = Object.values(checks).every(Boolean);
  if (!ok && reasons.length === 0) reasons.push("verification failed");
  return ok && leafValues ? { ok, checks, reasons, proven: leafValues } : { ok: false, checks, reasons };
}
