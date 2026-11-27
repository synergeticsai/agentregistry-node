import { BaseError, ContractFunctionRevertedError, TransactionNotFoundError, TransactionReceiptNotFoundError, decodeEventLog, decodeFunctionData, encodeFunctionData, erc20Abi, getAddress, type Address, type Hex, type PublicClient } from "viem";
import { FaultVerifierAbi, OperatorStakingAbi, RootAnchorAbi, type TxRecord, type TxSendResult, type TxSender, type TxStore } from "@ar/chain";
import { SparseMerkleTree, ZERO, branchValueHash, verifyProof, type SmtProof } from "@ar/merkle";
// subpath import: the node bundle never pulls in drand.ts's BLS library (@noble/curves)
import { canonicalSignature, hashAnswer, recoverAnswerSigner, type Answer, type AnswerDomain } from "@ar/verify/answer";
import type { PinnedDeployment } from "../deployment.js";
import type { Logger } from "../log.js";
import type { ChallengeRow, NodeStore } from "../store.js";
import { ROOT_TREE_ID, type VerifiedState } from "../sync/trees.js";

/**
 * Watcher fault challenges (P4 Task 15, SECURITY-CRITICAL). A challenge that FaultVerifier judges honest costs the
 * watcher its bond (it goes to the treasury), so nothing is sent unless BOTH gates pass:
 *
 *   1. judge(): the watcher's own reading of the chain (FaultVerifier admission, spec §8.12 "Fault admission", in the
 *      contract's order) and of its OWN tree of the answer's epoch (spec §8.6 predicate with the registry-absent rule, P1
 *      R13). Admission: the recovered signer (canonical signature only) is bound (operatorOfSigner != 0), not retired before
 *      the epoch was anchored (retiredAt == 0 || postedAt <= retiredAt), the (signer, digest) not processed, the epoch
 *      anchored, not invalidated and latestEpoch − epoch <= maxFaultAge. Fault iff answer.root != rootAt(epoch) (no proof
 *      needed), else iff the predicate holds against the own tree, whose root must equal rootAt(epoch) and whose proofs
 *      must verify against it here. Anything else is "inadmissible" (no own tree of that epoch included) or "honest".
 *   2. simulation: eth_call of the EXACT calldata about to be sent (FaultVerifier.challenge through simulateContract,
 *      from the challenger account) must return `true`. A `false` or a revert that judges the answer (AlreadyChallenged,
 *      EpochInvalidated, AnswerTooOld, SignerRetired, UnknownSigner, EpochNotAnchored, InvalidProof) refuses it for good;
 *      any other revert (EnforcedPause, the bond token's allowance or balance, unknown) says nothing about the answer and
 *      keeps the row queued, backed off (P4-R32 I2).
 * Only then the challenge goes to the @ar/chain tx sender under the key "challenge:<signer>:<digest>[:<attempt>]"
 * (crash-safe: nonce and hash persisted before broadcast, receipt first on every later call, so a restart never sends a
 * second transaction).
 *
 * One key in flight per account (P2-R40, P4-R32 I1): the sender takes a fresh nonce from the `pending` count, so no new
 * key (a challenge or an approval) is signed while another key of the account is signed and unresolved (inFlightKey):
 * the new one stays queued ("account_busy"), and retryChallenges() resumes the key in flight first and stops its run
 * while it waits. A key in flight is resolved by the sender (receipt, or a re-broadcast with the SAME nonce after
 * REPLACE_AFTER_SEC) or given up when the sender reports its nonce used by a transaction it does not track: the
 * challenge is then admitted again (no longer admissible → refused; still admissible → a new attempt, a new key, a new
 * nonce), and an approval moves on to the next sequence number. A key whose re-send cannot even be built (the estimate
 * reverts) is given up only once FaultVerifier would no longer admit the challenge (processed, too old, ...).
 *
 * The challenge is persisted in the store's `challenges` table (with its calldata) BEFORE any transaction:
 *  - queued:   judged a fault, not sent: no ETH, no bond (reason "unfunded": the evidence is logged and reported, nothing
 *              is sent), the account busy, FaultVerifier paused, the bond allowance being approved, a transient failure
 *              (backed off: `tries`, `nextAt`). retryChallenges() takes it up again, least recently tried first, always
 *              through admission again (admit(), before any approval), then the simulation gate (queued()).
 *  - sent:     handed to the sender. A row whose transaction was never signed is queued again (every gate once more).
 *  - mined / reverted / refused: final.
 * A second challengeFault() of the same answer (an evidence row, a restart) resumes the row and never re-judges the fault
 * itself (a fault never stops being one); admission is re-read before anything is sent.
 *
 * Bond: bondTerms() (MAIN-T2: FaultVerifier.bondToken() and bond(), one helper; the pinned deployment checks bondToken ==
 * USDC today). When the allowance of the challenger for FaultVerifier is below the bond, the sender approves
 * APPROVE_MULTIPLIER × bond first (key "approve:<seq>", meta "approve_state" keeps the seq and amount so a resumed approval
 * carries the same payload). That approval is the one transaction that can precede the simulation (a challenge without
 * allowance reverts in the bond transfer, so it cannot be simulated first); it moves no funds, and it is only ever sent
 * for a challenge that judge() found a fault and admit() admits at that moment, while FaultVerifier is not paused.
 *
 * Account: CHALLENGER_KEY or, by default, the watcher's signer (main.ts). Fault credit (P4-R30) only goes to a
 * challenger that is the watcher's operator or its signer. Every transaction of this account goes through one sender,
 * and challengeFault() calls are serialised per sender (one approval at a time, one nonce space).
 */

export const APPROVE_MULTIPLIER = 10n;
const APPROVE_META = "approve_state";
const RETRY_BATCH = 20;
const IN_FLIGHT_SCAN = 1_000;
/** the backoff of a row's transient failures: RETRY_BASE_MS × 2^(tries − 1), at most RETRY_MAX_MS */
export const RETRY_BASE_MS = 60_000;
export const RETRY_MAX_MS = 30 * 60_000;
/** a challenge whose nonce was used elsewhere this many times is refused (something else keeps using the account) */
const MAX_ATTEMPTS = 8;
const UINT64_MAX = (1n << 64n) - 1n;
const HEX32 = /^0x[0-9a-f]{64}$/;
const ZERO_ADDRESS = "0x0000000000000000000000000000000000000000";
/** FaultVerifier.challenge reverts that judge the answer itself: final (I2); every other revert is transient */
const FINAL_REVERTS = new Set(["AlreadyChallenged", "EpochInvalidated", "AnswerTooOld", "SignerRetired", "UnknownSigner", "EpochNotAnchored", "InvalidProof"]);

const lower = (h: string) => h.toLowerCase() as Hex;
const nowOf = (ctx: Pick<ChallengeContext, "now">) => ctx.now?.() ?? Date.now();

/** What challengeFault needs (createWatcher builds it). */
export interface ChallengeContext {
  publicClient: PublicClient;
  deployment: PinnedDeployment;
  store: NodeStore;
  /** the sender's TxStore (default store.txs): read to find a challenge's transaction hash */
  txStore: TxStore;
  /** one @ar/chain tx sender for the challenger account */
  sender: TxSender;
  /** the sender's account (CHALLENGER_KEY or the watcher signer) */
  challenger: Address;
  /** the epoch the node holds (the current VerifiedState) */
  verified(): VerifiedState | null;
  log: Logger;
  now?: () => number;
}

/** The watcher's own tree of one epoch: the current VerifiedState, or the stored snapshots of a kept epoch (KEEP_EPOCHS). */
export interface OwnTree {
  epoch: bigint;
  root: Hex;
  rootTree: SparseMerkleTree;
  /** the registry's branch tree, or null when the registry is not in the epoch */
  branch(registryId: Hex): SparseMerkleTree | null;
}

/** The chain's view of one signed answer, plus the watcher's own tree of its epoch. */
export interface FaultView {
  /** the recovered signer; null when the signature is not in FaultVerifier's canonical form or does not recover */
  signer: Address | null;
  digest: Hex;
  /** OperatorStaking.operatorOfSigner(signer) (zero address = unbound) */
  operator: Address;
  retiredAt: bigint;
  /** RootAnchor.anchorAt(epoch) */
  anchor: { root: Hex; postedAt: bigint };
  invalidated: boolean;
  latestEpoch: bigint;
  maxFaultAge: bigint;
  processed: boolean;
  /** FaultVerifier.paused(): no challenge runs, so none is approved or sent; NOT a reason to give a fault up */
  paused: boolean;
  tree: OwnTree | null;
}

export type InadmissibleReason =
  | "bad_answer" | "bad_signature" | "unbound_signer" | "retired_signer" | "processed" | "unanchored" | "invalidated" | "too_old"
  | "no_own_tree" | "own_tree_mismatch" | "own_proof_invalid";
export type FaultReason = "root_mismatch" | "registry_absent" | "value_mismatch" | "absent_but_present" | "honest";

/** FaultVerifier.challenge's proof arguments, built from the watcher's own tree. */
export interface ChallengeProofs {
  actualValueHash: Hex;
  branchProof: SmtProof;
  branchRoot: Hex;
  leafCount: bigint;
  rootProof: SmtProof;
}

export type Judgement = { fault: boolean; reason: FaultReason; proofs: ChallengeProofs } | { inadmissible: InadmissibleReason };

const EMPTY_PROOF: SmtProof = { bitmap: 0n, siblings: [] };

/**
 * The gate-1 verdict on one signed answer (pure; see the module comment). `fault: true` comes with the proofs to send;
 * `fault: false` means FaultVerifier would keep the bond (the answer is honest against the anchored tree).
 */
export function judge(a: Answer, sig: Hex, state: FaultView): Judgement {
  const no = admit(a, sig, state);
  if (no) return { inadmissible: no };
  const anchored = lower(state.anchor.root);
  // fault rule 1: a root that was never anchored for the epoch; the contract evaluates no proof (short-circuit)
  if (lower(a.root) !== anchored) {
    return { fault: true, reason: "root_mismatch", proofs: { actualValueHash: ZERO, branchProof: EMPTY_PROOF, branchRoot: ZERO, leafCount: 0n, rootProof: EMPTY_PROOF } };
  }
  const t = state.tree;
  if (!t || t.epoch !== a.epoch) return { inadmissible: "no_own_tree" };
  if (lower(t.root) !== anchored || t.rootTree.root !== anchored) return { inadmissible: "own_tree_mismatch" };
  const reg = lower(a.registryId);
  const key = lower(a.key);
  const rootProof = t.rootTree.prove(reg);
  const branch = t.branch(reg);
  if (!branch) {
    // registry absent from the anchored root (R13): everything under it is absent, any `present` is false
    if (!verifyProof(anchored, reg, ZERO, rootProof)) return { inadmissible: "own_proof_invalid" };
    const proofs = { actualValueHash: ZERO, branchProof: EMPTY_PROOF, branchRoot: ZERO, leafCount: 0n, rootProof };
    return a.present ? { fault: true, reason: "registry_absent", proofs } : { fault: false, reason: "honest", proofs };
  }
  const actual = branch.get(key) ?? ZERO;
  const branchProof = branch.prove(key);
  const branchRoot = branch.root;
  const leafCount = BigInt(branch.size);
  if (!verifyProof(branchRoot, key, actual, branchProof) || !verifyProof(anchored, reg, branchValueHash(branchRoot, leafCount, a.epoch), rootProof)) {
    return { inadmissible: "own_proof_invalid" };
  }
  const proofs = { actualValueHash: actual, branchProof, branchRoot, leafCount, rootProof };
  const vh = lower(a.valueHash);
  if (a.present) {
    if (vh === ZERO || vh !== actual) return { fault: true, reason: "value_mismatch", proofs };
    return { fault: false, reason: "honest", proofs };
  }
  return actual !== ZERO ? { fault: true, reason: "absent_but_present", proofs } : { fault: false, reason: "honest", proofs };
}

/**
 * FaultVerifier._admit, in its order (the chain half of judge, no tree needed): null when (a, sig) is admissible now,
 * else why not. Admission only ever closes over time (processed, invalidated, too old, retired), so a queued challenge is
 * admitted again right before anything is sent for it, the bond approval included. A pause is not part of it: it ends,
 * and a paused FaultVerifier is checked separately (queued()) before any approval.
 */
export function admit(a: Answer, sig: Hex, state: FaultView): InadmissibleReason | null {
  if (!canonicalSignature(sig) || state.signer === null) return "bad_signature";
  if (/^0x0{40}$/i.test(state.operator)) return "unbound_signer";
  if (state.retiredAt !== 0n && state.anchor.postedAt > state.retiredAt) return "retired_signer";
  if (state.processed) return "processed";
  if (lower(state.anchor.root) === ZERO) return "unanchored";
  if (state.invalidated) return "invalidated";
  if (a.epoch > state.latestEpoch || state.latestEpoch - a.epoch > state.maxFaultAge) return "too_old";
  return null;
}

/**
 * MAIN-T2: the challenge bond's terms, from one place (FaultVerifier.bondToken() and bond(), read together): the token
 * the bond is paid in and its amount in that token's base units. Nothing in the watcher assumes USDC or its decimals; a
 * later stake asset (P7) changes only what these two reads return.
 */
export interface BondTerms { token: Address; amount: bigint }
export async function bondTerms(ctx: Pick<ChallengeContext, "publicClient" | "deployment">): Promise<BondTerms> {
  const fv = ctx.deployment.contracts.FaultVerifier;
  const [token, amount] = await Promise.all([
    ctx.publicClient.readContract({ address: fv, abi: FaultVerifierAbi, functionName: "bondToken", args: [] } as never) as Promise<unknown>,
    ctx.publicClient.readContract({ address: fv, abi: FaultVerifierAbi, functionName: "bond", args: [] } as never) as Promise<unknown>,
  ]);
  return { token: getAddress(token as string), amount: BigInt(amount as bigint) };
}

/** The deployment's answer domain (EIP-712 verifyingContract = the FaultVerifier proxy). */
export const answerDomainOf = (d: PinnedDeployment): AnswerDomain => ({ chainId: d.chainId, faultVerifier: d.contracts.FaultVerifier });

/** A validated copy of an answer (hex lowercased); null when FaultVerifier could not take it. */
export function cleanAnswer(a: unknown): Answer | null {
  if (typeof a !== "object" || a === null) return null;
  const x = a as Record<string, unknown>;
  const h = (v: unknown) => (typeof v === "string" && HEX32.test(v.toLowerCase()) ? lower(v) : null);
  const u = (v: unknown) => (typeof v === "bigint" && v >= 0n && v <= UINT64_MAX ? v : null);
  const out = { key: h(x.key), registryId: h(x.registryId), present: x.present, valueHash: h(x.valueHash), epoch: u(x.epoch), root: h(x.root), drandRound: u(x.drandRound), requestId: h(x.requestId) };
  if (typeof out.present !== "boolean" || Object.values(out).some((v) => v === null)) return null;
  return out as Answer;
}

/**
 * The watcher's own tree of `epoch`: the served VerifiedState when it is that epoch, else the epoch's stored snapshots
 * (the store keeps KEEP_EPOCHS), checked for consistency (every branch is the root tree's leaf). Null when not held.
 */
export function ownTreeAt(ctx: Pick<ChallengeContext, "store" | "verified">, epoch: bigint): OwnTree | null {
  const cur = ctx.verified();
  if (cur && cur.epoch === epoch) {
    return { epoch, root: cur.root, rootTree: cur.rootTree, branch: (reg) => (cur.rootTree.get(lower(reg)) === undefined ? null : cur.branch(reg)) };
  }
  const rootRow = ctx.store.getTree(epoch, ROOT_TREE_ID);
  if (!rootRow) return null;
  let rootTree: SparseMerkleTree;
  try {
    rootTree = SparseMerkleTree.fromSnapshot(rootRow.snapshot);
  } catch {
    return null;
  }
  if (rootTree.root !== lower(rootRow.root)) return null;
  return {
    epoch, root: rootTree.root, rootTree,
    branch(reg) {
      const r = lower(reg);
      const leaf = rootTree.get(r);
      if (leaf === undefined) return null;
      const row = ctx.store.getTree(epoch, r);
      // a branch the root tree commits to but the store lacks: an empty stand-in, so its proofs fail own_proof_invalid
      if (!row) return new SparseMerkleTree();
      try {
        const t = SparseMerkleTree.fromSnapshot(row.snapshot);
        return branchValueHash(t.root, BigInt(t.size), epoch) === leaf ? t : new SparseMerkleTree();
      } catch {
        return new SparseMerkleTree();
      }
    },
  };
}

const read = (ctx: ChallengeContext, address: Address, abi: readonly unknown[], functionName: string, args: readonly unknown[], blockNumber?: bigint) =>
  ctx.publicClient.readContract({ address, abi, functionName, args, ...(blockNumber !== undefined ? { blockNumber } : {}) } as never) as Promise<unknown>;

/** The chain's view of (a, sig) at one block (latest), and the own tree of a.epoch. */
export async function readFaultView(ctx: ChallengeContext, a: Answer, sig: Hex): Promise<FaultView> {
  const domain = answerDomainOf(ctx.deployment);
  const digest = lower(hashAnswer(a, domain));
  const signer = await recoverAnswerSigner(a, sig, domain);
  const tree = ownTreeAt(ctx, a.epoch);
  const c = ctx.deployment.contracts;
  if (!signer) {
    return { signer: null, digest, operator: ZERO_ADDRESS, retiredAt: 0n, anchor: { root: ZERO, postedAt: 0n }, invalidated: false, latestEpoch: 0n, maxFaultAge: 0n, processed: false, paused: false, tree };
  }
  const block = await ctx.publicClient.getBlockNumber({ cacheTime: 0 });
  const [operator, retiredAt, anchor, invalidated, latestEpoch, maxFaultAge, processed, paused] = await Promise.all([
    read(ctx, c.OperatorStaking, OperatorStakingAbi, "operatorOfSigner", [signer], block),
    read(ctx, c.OperatorStaking, OperatorStakingAbi, "retiredAt", [signer], block),
    read(ctx, c.RootAnchor, RootAnchorAbi, "anchorAt", [a.epoch], block),
    read(ctx, c.RootAnchor, RootAnchorAbi, "isInvalidated", [a.epoch], block),
    read(ctx, c.RootAnchor, RootAnchorAbi, "latestEpoch", [], block),
    read(ctx, c.FaultVerifier, FaultVerifierAbi, "maxFaultAge", [], block),
    read(ctx, c.FaultVerifier, FaultVerifierAbi, "isProcessed", [signer, digest], block),
    read(ctx, c.FaultVerifier, FaultVerifierAbi, "paused", [], block),
  ]);
  const an = anchor as { root: Hex; postedAt: bigint | number };
  return {
    signer, digest, operator: getAddress(operator as string), retiredAt: BigInt(retiredAt as bigint), anchor: { root: lower(an.root), postedAt: BigInt(an.postedAt) },
    invalidated: invalidated !== false, latestEpoch: BigInt(latestEpoch as bigint), maxFaultAge: BigInt(maxFaultAge as bigint), processed: processed !== false,
    paused: paused !== false, tree,
  };
}

/** FaultVerifier.challenge calldata for (a, sig) with `p`. */
export function challengeCalldata(a: Answer, sig: Hex, p: ChallengeProofs): Hex {
  return encodeFunctionData({
    abi: FaultVerifierAbi,
    functionName: "challenge",
    args: [a, sig, p.actualValueHash, p.branchProof, p.branchRoot, p.leafCount, p.rootProof],
  } as never);
}

/** The tx sender key of a challenge row's current attempt: "challenge:<signer>:<digest>", then ":<attempt>" from attempt 1. */
export const challengeTxKey = (row: Pick<ChallengeRow, "signer" | "digest" | "attempt">) =>
  `challenge:${row.signer.toLowerCase()}:${row.digest.toLowerCase()}${row.attempt > 0 ? `:${row.attempt}` : ""}`;

export type ChallengeOutcome =
  | { status: "mined"; digest: Hex; hash: Hex; fault: boolean | null }
  | { status: "reverted"; digest: Hex; hash: Hex }
  | { status: "pending"; digest: Hex; reason: string }
  | { status: "unfunded"; digest: Hex }
  | { status: "refused"; digest: Hex; reason: string }
  | { status: "honest"; digest: Hex; reason: FaultReason }
  | { status: "inadmissible"; digest: Hex | null; reason: InadmissibleReason };

const queues = new WeakMap<object, Promise<unknown>>();
/** serialises `fn` per sender (one nonce space; one approval at a time) */
function serial<T>(key: object, fn: () => Promise<T>): Promise<T> {
  const run = (queues.get(key) ?? Promise.resolve()).then(fn);
  queues.set(key, run.catch(() => undefined));
  return run;
}

/**
 * Judges (a, sig) and, only when it is a provable, admissible fault that the simulation confirms, challenges it on
 * FaultVerifier (see the module comment). Never throws for a chain or sender failure of the challenge itself: the
 * outcome says where it stands (and the row is kept for retryChallenges). Throws only when the chain view cannot be read.
 */
export function challengeFault(ctx: ChallengeContext, a: Answer, sig: Hex): Promise<ChallengeOutcome> {
  return serial(ctx.sender, async () => {
    const answer = cleanAnswer(a);
    if (!answer || typeof sig !== "string") return { status: "inadmissible", digest: null, reason: "bad_answer" };
    const domain = answerDomainOf(ctx.deployment);
    const digest = lower(hashAnswer(answer, domain));
    const signer = await recoverAnswerSigner(answer, sig, domain);
    if (!signer) return { status: "inadmissible", digest, reason: "bad_signature" };
    const known = ctx.store.getChallenge(signer, digest);
    if (known) return processRow(ctx, known);

    const view = await readFaultView(ctx, answer, sig);
    const j = judge(answer, sig, view);
    const ev = { digest, signer: view.signer, operator: view.operator, epoch: answer.epoch, requestId: answer.requestId, registryId: answer.registryId, key: answer.key };
    if ("inadmissible" in j) {
      ctx.log.info({ ...ev, reason: j.inadmissible }, "watcher: answer not challengeable; nothing sent");
      return { status: "inadmissible", digest, reason: j.inadmissible };
    }
    if (!j.fault) return { status: "honest", digest, reason: j.reason };
    ctx.log.warn({ ...ev, reason: j.reason }, "FAULT EVIDENCE: a resolver signed a false answer");
    const now = new Date(nowOf(ctx));
    const row: ChallengeRow = {
      digest, signer: view.signer!.toLowerCase() as Address, operator: view.operator.toLowerCase() as Address, epoch: answer.epoch, requestId: answer.requestId,
      data: challengeCalldata(answer, lower(sig), j.proofs), status: "queued", reason: null, hash: null, at: now, attempt: 0, tries: 0, nextAt: now,
    };
    ctx.store.putChallenge(row); // persisted before any transaction
    return processRow(ctx, row);
  });
}

/**
 * Takes up in-flight and queued challenges again (funding arrived, an approval mined, a restart, a backoff over). One
 * key in flight per account (P2-R40): the approval in flight first, then the challenges handed to the sender, then the
 * due queued ones least recently tried first; the run stops as soon as a transaction of the account is waiting.
 */
export function retryChallenges(ctx: ChallengeContext): Promise<ChallengeOutcome[]> {
  return serial(ctx.sender, async () => {
    const out: ChallengeOutcome[] = [];
    const approveKey = `approve:${approveState(ctx).seq}`;
    if (isOut(await ctx.txStore.load(approveKey))) {
      let terms: BondTerms;
      try {
        terms = await bondTerms(ctx);
      } catch (e) {
        ctx.log.warn({ err: e as Error }, "watcher: the bond terms could not be read; the approval in flight is resumed next time");
        return out;
      }
      const r = await ensureAllowance(ctx, terms);
      const busy = await inFlightKey(ctx);
      if (busy) {
        ctx.log.info({ key: busy, reason: r }, "watcher: a transaction of the challenger is still in flight; challenges wait for it");
        return out;
      }
    }
    const seen = new Set<string>();
    const rows = [...ctx.store.challengesIn(["sent"], RETRY_BATCH), ...ctx.store.challengesDue(["queued"], new Date(nowOf(ctx)), RETRY_BATCH)];
    for (const r of rows) {
      const id = `${r.signer}:${r.digest}`;
      if (seen.has(id)) continue;
      seen.add(id);
      const row = ctx.store.getChallenge(r.signer, r.digest); // as it stands now (an earlier row of this run may have moved it)
      if (!row || (row.status !== "sent" && row.status !== "queued")) continue;
      out.push(await processRow(ctx, row));
      const busy = await inFlightKey(ctx);
      if (busy) {
        ctx.log.info({ key: busy }, "watcher: a transaction of the challenger is in flight; the retry run stops (P2-R40)");
        break;
      }
    }
    return out;
  });
}

/**
 * The transaction hash of the challenge of (signer, digest) as far as the watcher knows it NOW (for the watch report,
 * read when the report is built). P4-R30: only this watcher's own sends: a `challenges` row exists only for a challenge
 * this node's sender took, and its hash only ever comes from that sender (never from the chain or the evidence feed). A
 * reverted or refused challenge has none to claim. With `requestId`, a row of another request has none either.
 */
export async function challengeTxOf(ctx: Pick<ChallengeContext, "store" | "txStore">, signer: Address, digest: Hex, requestId?: Hex): Promise<Hex | null> {
  const row = ctx.store.getChallenge(signer, digest);
  if (!row) return null;
  if (requestId !== undefined && lower(row.requestId) !== lower(requestId)) return null;
  if (row.status === "mined") return row.hash;
  if (row.status !== "sent") return null;
  const rec = await ctx.txStore.load(challengeTxKey(row));
  return rec?.hash ?? rec?.pendingHash ?? null;
}

const errText = (e: unknown) => String((e as { shortMessage?: unknown })?.shortMessage ?? (e as Error)?.message ?? e).toLowerCase();
/** a key signed with a nonce and not resolved: it holds the account's nonce space */
const isOut = (r: TxRecord | null) => r !== null && r.status === "pending" && r.nonce !== null;

/** The account's key in flight other than `except` (the current approval, then the sent challenges), or null. */
async function inFlightKey(ctx: ChallengeContext, except?: string): Promise<string | null> {
  const approveKey = `approve:${approveState(ctx).seq}`;
  if (approveKey !== except && isOut(await ctx.txStore.load(approveKey))) return approveKey;
  for (const row of ctx.store.challengesIn(["sent"], IN_FLIGHT_SCAN)) {
    const k = challengeTxKey(row);
    if (k !== except && isOut(await ctx.txStore.load(k))) return k;
  }
  return null;
}

type Save = (o: Partial<ChallengeRow>) => void;

async function processRow(ctx: ChallengeContext, row: ChallengeRow): Promise<ChallengeOutcome> {
  const digest = row.digest;
  const save: Save = (o) => {
    Object.assign(row, { nextAt: new Date(nowOf(ctx)) }, o); // tried now: the least recently tried go first next time
    ctx.store.putChallenge(row);
  };
  switch (row.status) {
    case "mined": return { status: "mined", digest, hash: row.hash!, fault: null };
    case "reverted": return { status: "reverted", digest, hash: row.hash! };
    case "refused": return { status: "refused", digest, reason: row.reason ?? "simulation" };
    case "sent": {
      const rec = await ctx.txStore.load(challengeTxKey(row));
      // signed (and maybe broadcast): resumed receipt-first by the sender, never a second transaction
      if (rec && rec.nonce !== null) return send(ctx, row, save);
      // never signed (a crash before signing, a send that failed early): queued again, through every gate once more
      save({ status: "queued" });
      return queued(ctx, row, save);
    }
    case "queued": return queued(ctx, row, save);
  }
}

/** pending, and when it is next taken up: at once, or (transient) after the row's backoff */
function pend(ctx: ChallengeContext, row: ChallengeRow, save: Save, reason: string, transient: boolean): ChallengeOutcome {
  const tries = transient ? row.tries + 1 : 0;
  const wait = transient ? Math.min(RETRY_BASE_MS * 2 ** Math.min(tries - 1, 16), RETRY_MAX_MS) : 0;
  save({ reason, tries, nextAt: new Date(nowOf(ctx) + wait) });
  return { status: "pending", digest: row.digest, reason };
}

function refuse(ctx: ChallengeContext, row: ChallengeRow, save: Save, reason: string, msg: string): ChallengeOutcome {
  ctx.log.warn({ digest: row.digest, signer: row.signer, operator: row.operator, reason }, msg);
  save({ status: "refused", reason, tries: 0 });
  return { status: "refused", digest: row.digest, reason };
}

/** the answer and signature of a row's calldata (null when it is not a FaultVerifier.challenge call) */
function decodeRow(row: ChallengeRow): { answer: Answer; sig: Hex } | null {
  try {
    const call = decodeFunctionData({ abi: FaultVerifierAbi, data: row.data });
    if (call.functionName !== "challenge") return null;
    const args = call.args as readonly unknown[];
    const answer = cleanAnswer(args[0]);
    return answer && typeof args[1] === "string" ? { answer, sig: args[1] as Hex } : null;
  } catch {
    return null;
  }
}

/**
 * A queued challenge, in this order (nothing is sent before every earlier step passed):
 *   1. admission again (admit(), a fresh chain view): a challenge FaultVerifier would no longer admit is refused for good,
 *      before any approval is sent for it (the fault itself was judged when the row was made, and a fault never stops
 *      being one: the anchored root and the own tree of its epoch do not change); a paused FaultVerifier keeps it queued;
 *   2. funding: ETH and at least one bond of the bond token, else "unfunded" (evidence only); a failed read is transient;
 *   3. one key in flight per account: another key of the account in flight keeps it queued ("account_busy");
 *   4. the bond allowance (an approval of APPROVE_MULTIPLIER × bond when low; the one transaction that may precede the
 *      simulation, since the simulation of a challenge without allowance reverts in the bond transfer);
 *   5. the simulation of the exact calldata (gate 2), then the send.
 */
async function queued(ctx: ChallengeContext, row: ChallengeRow, save: Save): Promise<ChallengeOutcome> {
  const digest = row.digest;
  const call = decodeRow(row);
  if (!call) return refuse(ctx, row, save, "calldata_invalid", "watcher: a stored challenge's calldata is not a FaultVerifier.challenge call; nothing is sent");
  let terms: BondTerms;
  let view: FaultView;
  try {
    [terms, view] = await Promise.all([bondTerms(ctx), readFaultView(ctx, call.answer, call.sig)]);
  } catch (e) {
    return pend(ctx, row, save, `chain read failed: ${errText(e).slice(0, 120)}`, true);
  }
  const no = admit(call.answer, call.sig, view);
  if (no) return refuse(ctx, row, save, `inadmissible:${no}`, "watcher: the queued challenge is no longer admissible; nothing is sent");
  if (view.paused) {
    if (row.reason !== "paused") ctx.log.warn({ digest, operator: row.operator }, "watcher: FaultVerifier is paused; the challenge stays queued (nothing is approved or sent)");
    return pend(ctx, row, save, "paused", true);
  }

  const funds = await funded(ctx, terms);
  if (funds === "unknown") return pend(ctx, row, save, "chain read failed: the challenger's balances", true);
  if (funds !== "ok") {
    if (row.reason !== "unfunded") ctx.log.warn({ digest, operator: row.operator, challenger: ctx.challenger, missing: funds }, "watcher: the challenger account has no ETH or no bond; the fault is reported as evidence only (challenge: unfunded)");
    save({ reason: "unfunded", tries: 0 });
    return { status: "unfunded", digest };
  }
  const busy = await inFlightKey(ctx, challengeTxKey(row));
  if (busy) {
    ctx.log.info({ digest, inFlight: busy }, "watcher: another transaction of the challenger is in flight; the challenge waits (P2-R40)");
    return pend(ctx, row, save, "account_busy", false);
  }
  const allowance = await ensureAllowance(ctx, terms);
  if (allowance === "unfunded") {
    save({ reason: "unfunded", tries: 0 });
    return { status: "unfunded", digest };
  }
  // an approval in flight is waited for (not backed off); a failed read or send is transient
  if (allowance !== "ok") return pend(ctx, row, save, allowance, !allowance.startsWith("approval_pending"));
  const sim = await simulate(ctx, row.data);
  if ("transient" in sim) return pend(ctx, row, save, sim.transient, true);
  if ("refused" in sim) return refuse(ctx, row, save, sim.refused, "watcher: the FaultVerifier.challenge simulation judged the answer; nothing is sent");
  save({ status: "sent", reason: null, tries: 0 }); // before the sender persists anything
  return send(ctx, row, save);
}

/**
 * gate 2: eth_call of exactly `data` (FaultVerifier.challenge, simulateContract) from the challenger. `ok` only when it
 * returns true; `refused` (final) when it returns anything else or reverts with an error that judges the answer
 * (FINAL_REVERTS); `transient` for any other revert (EnforcedPause, the bond token's allowance or balance, an unknown
 * error) or a failed call: it proves nothing about the answer, so it is tried again later and never sent meanwhile.
 */
async function simulate(ctx: ChallengeContext, data: Hex): Promise<{ ok: true } | { refused: string } | { transient: string }> {
  let args: readonly unknown[];
  try {
    const call = decodeFunctionData({ abi: FaultVerifierAbi, data });
    if (call.functionName !== "challenge") return { refused: "not_a_challenge" };
    args = call.args as readonly unknown[];
  } catch {
    return { refused: "calldata_invalid" };
  }
  try {
    const { result } = await ctx.publicClient.simulateContract({
      address: ctx.deployment.contracts.FaultVerifier, abi: FaultVerifierAbi, functionName: "challenge", args, account: ctx.challenger,
    } as never) as { result: unknown };
    return result === true ? { ok: true } : { refused: "simulation_not_fault" };
  } catch (e) {
    const rev = e instanceof BaseError ? e.walk((x) => x instanceof ContractFunctionRevertedError) : null;
    if (rev instanceof ContractFunctionRevertedError) {
      const name = rev.data?.errorName;
      if (name && FINAL_REVERTS.has(name)) return { refused: `simulation_reverted:${name}` };
      return { transient: `simulation_reverted:${name ?? (rev.reason ? `reason ${rev.reason.slice(0, 80)}` : "unknown")}` };
    }
    return { transient: `simulation_failed: ${errText(e).slice(0, 120)}` };
  }
}

/** whether a hash the sender recorded for `key` is known to the node (a receipt or a transaction); unreadable counts as known */
async function anyVersionKnown(ctx: ChallengeContext, key: string): Promise<boolean> {
  const rec = await ctx.txStore.load(key).catch(() => undefined);
  if (rec === undefined) return true;
  const found = async (fn: () => Promise<unknown>) => {
    try {
      return (await fn()) != null;
    } catch (e) {
      return !(e instanceof TransactionReceiptNotFoundError || e instanceof TransactionNotFoundError); // an RPC failure: assume known
    }
  };
  for (const h of [rec?.pendingHash, rec?.hash]) {
    if (!h) continue;
    if (await found(() => ctx.publicClient.getTransactionReceipt({ hash: h }))) return true;
    if (await found(() => ctx.publicClient.getTransaction({ hash: h }))) return true;
  }
  return false;
}

/** FaultVerifier's admission of a row's challenge now: null admissible, a reason, or "unreadable" */
async function admissionOf(ctx: ChallengeContext, row: ChallengeRow): Promise<InadmissibleReason | null | "unreadable"> {
  const call = decodeRow(row);
  if (!call) return "bad_answer";
  try {
    return admit(call.answer, call.sig, await readFaultView(ctx, call.answer, call.sig));
  } catch {
    return "unreadable";
  }
}

async function send(ctx: ChallengeContext, row: ChallengeRow, save: Save): Promise<ChallengeOutcome> {
  const digest = row.digest;
  let r: TxSendResult;
  try {
    r = await ctx.sender.send(challengeTxKey(row), { to: ctx.deployment.contracts.FaultVerifier, data: row.data });
  } catch (e) {
    // the row stays "sent": the sender's record (if any) is resumed receipt-first next time; an unsigned one goes through
    // every gate again. A transaction that cannot even be re-sent any more is given up once FaultVerifier would no
    // longer admit it AND no version of it is known to the node (its nonce then holds the account no more); one of ours
    // that is known (e.g. mined, and the crash hit before the sender recorded it) is never given up.
    const reason = errText(e).includes("insufficient funds") ? "unfunded" : "send_failed";
    ctx.log.warn({ digest, err: e as Error }, "watcher: the challenge could not be sent; it is taken up again later");
    if (!(await anyVersionKnown(ctx, challengeTxKey(row)))) {
      const no = await admissionOf(ctx, row);
      if (no !== null && no !== "unreadable") return refuse(ctx, row, save, `inadmissible:${no}`, "watcher: a challenge that could not be sent is no longer admissible; given up");
    }
    return pend(ctx, row, save, reason, true);
  }
  if (r.state === "waiting") {
    if (r.reason.includes("nonce consumed")) return nonceConsumed(ctx, row, save);
    save({ reason: r.reason, tries: 0 });
    return { status: "pending", digest, reason: r.reason };
  }
  if (r.status === "reverted") {
    ctx.log.error({ digest, hash: r.hash }, "watcher: the challenge transaction reverted (final)");
    save({ status: "reverted", hash: r.hash, reason: null, tries: 0 });
    return { status: "reverted", digest, hash: r.hash };
  }
  save({ status: "mined", hash: r.hash, reason: null, tries: 0 });
  const fault = await challengedFault(ctx, r.hash, digest);
  if (fault === false) ctx.log.error({ digest, hash: r.hash }, "watcher: FaultVerifier judged the challenge honest (the bond went to the treasury)");
  else ctx.log.info({ digest, hash: r.hash, operator: row.operator }, "watcher: fault proven on chain; the operator is slashed and jailed");
  return { status: "mined", digest, hash: r.hash, fault };
}

/**
 * The sender gave the row's key up: its nonce was used by a transaction it does not track (the account is used
 * elsewhere), so this key can never be mined. FaultVerifier's admission decides: no longer admissible → refused (e.g.
 * processed: another watcher was first); still admissible → a new attempt under a new key, through every gate again.
 */
async function nonceConsumed(ctx: ChallengeContext, row: ChallengeRow, save: Save): Promise<ChallengeOutcome> {
  const no = await admissionOf(ctx, row);
  if (no === "unreadable") return pend(ctx, row, save, "chain read failed: admission after a consumed nonce", true);
  if (no !== null) return refuse(ctx, row, save, `inadmissible:${no}`, "watcher: the challenge's nonce was used elsewhere and it is no longer admissible; given up");
  if (row.attempt + 1 >= MAX_ATTEMPTS) return refuse(ctx, row, save, "nonce_consumed", "watcher: the challenge's nonce keeps being used by other transactions of the account; given up");
  ctx.log.warn({ digest: row.digest, key: challengeTxKey(row), attempt: row.attempt + 1 }, "watcher: the challenge's nonce was used by another transaction of the account; challenged again under a new key");
  save({ status: "queued", attempt: row.attempt + 1, reason: "nonce_consumed", tries: 0 });
  return queued(ctx, row, save);
}

/** The `fault` of the Challenged event of `digest` in the receipt of `hash` (null when it cannot be read). */
async function challengedFault(ctx: ChallengeContext, hash: Hex, digest: Hex): Promise<boolean | null> {
  try {
    const receipt = await ctx.publicClient.getTransactionReceipt({ hash });
    for (const log of receipt.logs) {
      if (lower(log.address) !== lower(ctx.deployment.contracts.FaultVerifier)) continue;
      try {
        const ev = decodeEventLog({ abi: FaultVerifierAbi, data: log.data, topics: log.topics }) as { eventName: string; args: { digest?: Hex; fault?: boolean } };
        if (ev.eventName === "Challenged" && lower(ev.args.digest ?? "0x") === digest) return ev.args.fault === true;
      } catch {
        // another event
      }
    }
  } catch {
    // unreadable
  }
  return null;
}

/** "ok" when the challenger holds ETH and at least one bond of the bond token; else what is missing ("unknown": unreadable) */
async function funded(ctx: ChallengeContext, terms: BondTerms): Promise<"ok" | "eth" | "bond" | "unknown"> {
  try {
    const eth = await ctx.publicClient.getBalance({ address: ctx.challenger });
    if (eth === 0n) return "eth";
    if (terms.amount === 0n) return "ok";
    const held = (await read(ctx, terms.token, erc20Abi, "balanceOf", [ctx.challenger])) as bigint;
    return held >= terms.amount ? "ok" : "bond";
  } catch {
    return "unknown";
  }
}

/** meta "approve_state": the current approval's sequence number and amount (seq 0, no amount when missing or corrupt) */
function approveState(ctx: Pick<ChallengeContext, "store">): { seq: number; amount: string | null } {
  const raw = ctx.store.getMeta(APPROVE_META);
  try {
    if (raw) {
      const p = JSON.parse(raw) as { seq?: unknown; amount?: unknown };
      if (typeof p.seq === "number" && Number.isSafeInteger(p.seq) && p.seq >= 0 && (p.amount === null || (typeof p.amount === "string" && /^[0-9]{1,78}$/.test(p.amount)))) {
        return { seq: p.seq, amount: p.amount };
      }
    }
  } catch {
    // corrupt: start from seq 0 again (a final record there moves on to the next seq in ensureAllowance)
  }
  return { seq: 0, amount: null };
}

/**
 * The challenger's bond-token allowance for FaultVerifier is at least one bond ("ok"), else an approval of
 * APPROVE_MULTIPLIER × bond is sent (or resumed) through the sender: "ok" once it is mined and the allowance suffices,
 * else why not. An approval in flight is always resumed first (it holds the account's nonce); one whose nonce another
 * transaction took is given up for the next sequence number (and, once per call, a new approval is sent at once).
 */
async function ensureAllowance(ctx: ChallengeContext, terms: BondTerms, again = true): Promise<"ok" | "unfunded" | string> {
  const bond = terms.amount;
  if (bond === 0n) return "ok";
  const fv = ctx.deployment.contracts.FaultVerifier;
  const token = terms.token;
  const allowance = async () => (await read(ctx, token, erc20Abi, "allowance", [ctx.challenger, fv])) as bigint;
  let st = approveState(ctx);
  let rec = await ctx.txStore.load(`approve:${st.seq}`);
  // a finished approval (or several, after a corrupt state): the next free sequence number
  for (let i = 0; rec && rec.status !== "pending" && i < 1_000; i++) {
    st = { seq: st.seq + 1, amount: null };
    rec = await ctx.txStore.load(`approve:${st.seq}`);
  }
  if (rec && rec.status !== "pending") return "approval_sequence_exhausted";
  if (!isOut(rec)) {
    try {
      if ((await allowance()) >= bond) return "ok";
    } catch (e) {
      return `chain read failed: ${errText(e).slice(0, 120)}`;
    }
  }
  const amount = st.amount !== null && rec?.status === "pending" ? BigInt(st.amount) : bond * APPROVE_MULTIPLIER;
  st.amount = amount.toString();
  ctx.store.setMeta(APPROVE_META, JSON.stringify(st));
  const key = `approve:${st.seq}`;
  const data = encodeFunctionData({ abi: erc20Abi, functionName: "approve", args: [fv, amount] });
  let r: TxSendResult;
  try {
    r = await ctx.sender.send(key, { to: token, data });
  } catch (e) {
    if (errText(e).includes("insufficient funds")) return "unfunded";
    ctx.log.warn({ err: e as Error }, "watcher: the bond approval could not be sent");
    return "approval_failed";
  }
  if (r.state === "waiting") {
    if (!r.reason.includes("nonce consumed")) return `approval_pending: ${r.reason}`;
    // its nonce was used elsewhere: this approval can never be mined; the next sequence number takes over
    ctx.store.setMeta(APPROVE_META, JSON.stringify({ seq: st.seq + 1, amount: null }));
    ctx.log.warn({ key, next: `approve:${st.seq + 1}` }, "watcher: the bond approval's nonce was used by another transaction of the account; given up for a new approval");
    return again ? ensureAllowance(ctx, terms, false) : "approval_pending: given up for a new approval";
  }
  if (r.status === "reverted") return "approval_reverted";
  try {
    return (await allowance()) >= bond ? "ok" : "allowance_low";
  } catch (e) {
    return `chain read failed: ${errText(e).slice(0, 120)}`;
  }
}
