import type { PrivateKeyAccount, PublicClient } from "viem";
import { RootAnchorAbi } from "@ar/chain";
import { ZERO, branchValueHash, verifyProof, type Hex, type SmtProof } from "@ar/merkle";
// subpath imports: the node bundle never pulls in drand.ts's BLS library (@noble/curves), which it does not use
import { answerTypedData, type AbsenceProof, type Answer } from "@ar/verify/answer";
import { drandRound } from "@ar/verify/quicknet";
import type { AgentProof, WireProof } from "@ar/verify";
import type { PinnedDeployment } from "../deployment.js";
import { OpaqueLeafError, type VerifiedState } from "../sync/trees.js";
import type { SigningJournal } from "./journal.js";

/**
 * Guarded answer signing (P4 Task 11, SECURITY-CRITICAL). The node's EVM signer signs a FaultVerifier `Answer` (EIP-712,
 * domain { "AgentRegistryResolver", "1", chainId, FaultVerifier proxy }, @ar/verify answerTypedData) ONLY after this guard
 * sequence, in this order, passed for the epoch of the state it answers from:
 *   1. rootAt(epoch) != 0                                    else "unanchored"
 *   2. !isInvalidated(epoch)                                 else "invalidated" (and the epoch is dropped at once)
 *   3. state.root == rootAt(epoch)                           else "root_mismatch"
 *   4. its own proof verifies against rootAt(epoch)          else "proof_invalid"
 *   5. the leaf is not opaque                                else "opaque"
 *   6. |round − drandRound(now)| ≤ DRAND_SKEW_ROUNDS (5)     else "round_skew"
 *   7. only then sign: the gate is asked again (it may have closed while the chain was read), the answer is journalled
 *      durably (journal.ts: a different answer for a journalled slot or another root for a pinned epoch is "conflict",
 *      an epoch below the journal floor "below_floor"; a journal that cannot be written throws), and only then the
 *      signature is made.
 * Before guard 1 (Task 15B): the signing gate (instance.ts: the doppelganger wait, a duplicate instance) is asked; a
 * closed gate is "held", with no chain read. The gate and the journal are REQUIRED (fix r1 M3): createAnswerSigner throws
 * without them, so no signer without the double-sign protection can exist (tests pass a real journal or an explicit stub).
 * A signed answer that is false is slashable (FaultVerifier.challenge), and two different signed answers for one state
 * are a double sign (slashed in full), so every refusal fails closed: an RPC error or a journal write error throws (never
 * signs), and a malformed input throws before anything is signed.
 *
 * Chain reads (RootAnchor at `latest`, so an invalidation is seen as soon as it is mined) are cached per epoch for at most
 * `cacheMs` (30 s). A non-zero root never changes (postRoot is once per epoch) and an invalidation is final, so only a
 * zero root and "not invalidated" ever expire; main.ts re-checks the served epoch's invalidation every 30 s besides.
 */

export const DRAND_SKEW_ROUNDS = 5n;
export const CHAIN_CACHE_MS = 30_000;
/** epochs whose chain reads are cached (the served one, a refused one, a few asked-for ones) */
const MAX_CACHED_EPOCHS = 32;
const UINT64_MAX = (1n << 64n) - 1n;
const HEX32 = /^0x[0-9a-f]{64}$/;

export type SignRefusal = "unanchored" | "invalidated" | "root_mismatch" | "proof_invalid" | "opaque" | "round_skew" | "held" | "conflict" | "below_floor";
/** the refusals of guards 1–4 (and an epoch below the journal floor): the epoch itself is not answerable */
export const EPOCH_REFUSALS: ReadonlySet<SignRefusal> = new Set(["unanchored", "invalidated", "root_mismatch", "proof_invalid", "below_floor"]);

/** `Answer` on the wire: the uint64 fields as decimal strings. */
export interface AnswerWire {
  key: Hex;
  registryId: Hex;
  present: boolean;
  valueHash: Hex;
  epoch: string;
  root: Hex;
  drandRound: string;
  requestId: Hex;
}

export const toWire = (a: Answer): AnswerWire => ({ ...a, epoch: a.epoch.toString(), drandRound: a.drandRound.toString() });
export const fromWire = (w: AnswerWire): Answer => ({ ...w, epoch: BigInt(w.epoch), drandRound: BigInt(w.drandRound) });

export type Signed = { answer: Answer; answerSig: Hex; proof: AgentProof | AbsenceProof };
export type SignResult = Signed | { refused: SignRefusal };

export interface EpochOnChain {
  root: Hex;
  invalidated: boolean;
}

export interface AnswerSignerOptions {
  publicClient: PublicClient;
  deployment: PinnedDeployment;
  /** the node's EVM signer (keys.ts signer.account); its key never leaves the viem account */
  account: Pick<PrivateKeyAccount, "signTypedData">;
  /** chain reads are cached per epoch at most this long (default 30 s; 0 = always read) */
  cacheMs?: number;
  /** ms since the Unix epoch (default Date.now) */
  now?: () => number;
  /** called once when a chain read shows `epoch` invalidated: the node drops it at once */
  onInvalidated?: (epoch: bigint) => void;
  /** Task 15B: every answer is journalled (durably) before it is signed; a conflicting one is refused. Required. */
  journal: Pick<SigningJournal, "record">;
  /** Task 15B: signing is allowed only while this says so (doppelganger wait, duplicate instance: instance.ts). Required. */
  gate: { allowed(): boolean };
}

export interface AnswerSigner {
  /** guards 1–3 for `state` (and 6 for `round` when given): null when they pass, else the refusal */
  checkEpoch(state: VerifiedState, round?: bigint): Promise<SignRefusal | null>;
  /** RootAnchor's view of `epoch` (cached as above) */
  epochOnChain(epoch: bigint): Promise<EpochOnChain>;
  /** records that `epoch` is invalidated (final): guard 2 refuses it from now on, whatever is cached */
  markInvalidated(epoch: bigint): void;
  /** the full guard sequence, then the signature (see the module comment) */
  signFor(state: VerifiedState, registryId: Hex, key: Hex, round: bigint, requestId: Hex): Promise<SignResult>;
}

const lower = (h: string) => h.toLowerCase() as Hex;
const smt = (w: WireProof): SmtProof => ({ bitmap: BigInt(w.bitmap), siblings: w.siblings.map(lower) });

/**
 * Guard 4: the proof the node built (VerifiedState.prove) for (registryId, key) verifies against `root` (= rootAt(epoch)),
 * re-checked here independently of how prove() built it. Inclusion and non-inclusion in the branch, and the
 * registry-absent rule (the root tree holds ZERO under registryId, branch fields empty). Never throws.
 */
export function proofVerifies(p: AgentProof | AbsenceProof, o: { epoch: bigint; root: Hex; registryId: Hex; key: Hex }): boolean {
  try {
    if (p.epoch !== o.epoch.toString() || lower(p.root) !== o.root || lower(p.registryId) !== o.registryId || lower(p.key) !== o.key) return false;
    const value = lower(p.valueHash);
    const branchRoot = lower(p.branchRoot);
    if (!HEX32.test(value) || !HEX32.test(branchRoot) || !/^(0|[1-9][0-9]{0,19})$/.test(p.leafCount)) return false;
    const leafCount = BigInt(p.leafCount);
    const rootProof = smt(p.rootProof);
    // the registry is in the epoch: the branch proof, then the root-tree proof of its branchValueHash
    if (verifyProof(branchRoot, o.key, value, smt(p.branchProof)) && verifyProof(o.root, o.registryId, branchValueHash(branchRoot, leafCount, o.epoch), rootProof)) return true;
    // the registry is not in the epoch: nothing can be under it
    return value === ZERO && branchRoot === ZERO && leafCount === 0n && verifyProof(o.root, o.registryId, ZERO, rootProof);
  } catch {
    return false;
  }
}

export function createAnswerSigner(o: AnswerSignerOptions): AnswerSigner {
  // checked at run time too: a caller that bypasses the types never gets an unprotected signer
  if (typeof o.journal?.record !== "function") throw new Error("createAnswerSigner: a signing journal is required (resolver/journal.ts): every answer is journalled before it is signed");
  if (typeof o.gate?.allowed !== "function") throw new Error("createAnswerSigner: a signing gate is required (instance.ts): nothing is signed while another instance may run");
  const cacheMs = o.cacheMs ?? CHAIN_CACHE_MS;
  const now = o.now ?? Date.now;
  const domain = { chainId: o.deployment.chainId, faultVerifier: o.deployment.contracts.FaultVerifier };
  const anchor = o.deployment.contracts.RootAnchor;
  const cache = new Map<string, { at: number; value: Promise<EpochOnChain> }>();
  /** epochs seen invalidated (final, so kept; bounded, as an invalidation is rare and only the newest matter) */
  const invalidated = new Set<string>();
  const MAX_INVALIDATED = 1024;
  function markInvalidated(epoch: bigint): void {
    const id = epoch.toString();
    if (invalidated.has(id)) return;
    invalidated.add(id);
    while (invalidated.size > MAX_INVALIDATED) invalidated.delete(invalidated.values().next().value!);
    o.onInvalidated?.(epoch);
  }

  async function readEpoch(epoch: bigint): Promise<EpochOnChain> {
    const [root, inv] = await Promise.all([
      o.publicClient.readContract({ address: anchor, abi: RootAnchorAbi, functionName: "rootAt", args: [epoch] }),
      o.publicClient.readContract({ address: anchor, abi: RootAnchorAbi, functionName: "isInvalidated", args: [epoch] }),
    ]);
    if (typeof root !== "string" || !HEX32.test(root.toLowerCase())) throw new Error(`RootAnchor.rootAt(${epoch}) answered a malformed root`);
    return { root: lower(root), invalidated: inv !== false };
  }

  function epochOnChain(epoch: bigint): Promise<EpochOnChain> {
    if (epoch < 0n || epoch > UINT64_MAX) return Promise.resolve({ root: ZERO, invalidated: false });
    const id = epoch.toString();
    const hit = cache.get(id);
    if (hit && now() - hit.at < cacheMs) return hit.value;
    // single flight per epoch; a failed read is not cached (the next request reads again)
    const value = readEpoch(epoch);
    cache.delete(id);
    cache.set(id, { at: now(), value });
    while (cache.size > MAX_CACHED_EPOCHS) cache.delete(cache.keys().next().value!);
    value.then((v) => {
      if (v.invalidated) markInvalidated(epoch);
    }, () => {
      if (cache.get(id)?.value === value) cache.delete(id);
    });
    return value;
  }

  async function checkEpoch(state: VerifiedState, round?: bigint): Promise<SignRefusal | null> {
    const chain = await epochOnChain(state.epoch);
    if (chain.root === ZERO) return "unanchored"; // 1
    if (chain.invalidated || invalidated.has(state.epoch.toString())) return "invalidated"; // 2
    if (lower(state.root) !== chain.root) return "root_mismatch"; // 3
    if (round !== undefined && !roundOk(round)) return "round_skew"; // 6
    return null;
  }

  function roundOk(round: bigint): boolean {
    const current = drandRound(now() / 1000);
    const d = round > current ? round - current : current - round;
    return d <= DRAND_SKEW_ROUNDS;
  }

  async function signFor(state: VerifiedState, registryId: Hex, key: Hex, round: bigint, requestId: Hex): Promise<SignResult> {
    const reg = lower(registryId);
    const k = lower(key);
    const rid = lower(requestId);
    if (!HEX32.test(reg) || !HEX32.test(k) || !HEX32.test(rid)) throw new Error("signFor: registryId, key and requestId must be 32-byte hex");
    if (typeof round !== "bigint" || round < 0n || round > UINT64_MAX) throw new Error("signFor: round must be a uint64");
    if (!o.gate.allowed()) return { refused: "held" }; // 0 (no chain read while held)

    const chain = await epochOnChain(state.epoch);
    if (chain.root === ZERO) return { refused: "unanchored" }; // 1
    if (chain.invalidated || invalidated.has(state.epoch.toString())) return { refused: "invalidated" }; // 2
    if (lower(state.root) !== chain.root) return { refused: "root_mismatch" }; // 3
    let proof: AgentProof | AbsenceProof;
    try {
      proof = state.prove(reg, k);
    } catch (e) {
      if (e instanceof OpaqueLeafError) return { refused: "opaque" }; // 5 (an opaque leaf has no answerable proof at all)
      return { refused: "proof_invalid" }; // the node's own trees disagree (TreeIntegrityError)
    }
    if (!proofVerifies(proof, { epoch: state.epoch, root: chain.root, registryId: reg, key: k })) return { refused: "proof_invalid" }; // 4
    const value = lower(proof.valueHash);
    const present = value !== ZERO;
    if (present && !proof.leaf) return { refused: "opaque" }; // 5
    if (!roundOk(round)) return { refused: "round_skew" }; // 6

    const answer: Answer = { key: k, registryId: reg, present, valueHash: value, epoch: state.epoch, root: chain.root, drandRound: round, requestId: rid };
    // 7: nothing may be awaited between the gate, the journal write and the signature's creation
    if (!o.gate.allowed()) return { refused: "held" };
    const j = o.journal.record({ epoch: answer.epoch, registryId: reg, key: k, present, valueHash: value, root: chain.root }); // throws: no signature
    if (j !== "ok") return { refused: j };
    const answerSig = await o.account.signTypedData(answerTypedData(answer, domain));
    return { answer, answerSig, proof };
  }

  return { checkEpoch, epochOnChain, markInvalidated, signFor };
}
