import { agentKey, ZERO } from "@ar/merkle";
import { getAddress, hashTypedData, isAddress, recoverTypedDataAddress, type Address, type Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { committedTier, verifyAgentAbsence, verifyAgentResult, wellFormed, type AgentProof, type ProvenAbsence, type VerifyChecks, type VerifyContext, type VerifyResult } from "./lookup.ts";

/**
 * A resolver's signed answer: FaultVerifier's `Answer` struct (spec §8.6/§8.12), field for field. `present: false` means
 * the agent is absent (valueHash ZERO). `requestId` is 32 random bytes chosen by whoever asked the resolver.
 */
export interface Answer {
  key: Hex;
  registryId: Hex;
  present: boolean;
  valueHash: Hex;
  epoch: bigint;
  root: Hex;
  drandRound: bigint;
  requestId: Hex;
}

/** The EIP-712 domain inputs: the deployment's chain and its FaultVerifier PROXY address. */
export interface AnswerDomain {
  chainId: number;
  faultVerifier: Address;
}

/** Spec §8.12, exactly `Answer(bytes32 key,bytes32 registryId,bool present,bytes32 valueHash,uint64 epoch,bytes32 root,uint64 drandRound,bytes32 requestId)`. */
const ANSWER_TYPES = {
  Answer: [
    { name: "key", type: "bytes32" },
    { name: "registryId", type: "bytes32" },
    { name: "present", type: "bool" },
    { name: "valueHash", type: "bytes32" },
    { name: "epoch", type: "uint64" },
    { name: "root", type: "bytes32" },
    { name: "drandRound", type: "uint64" },
    { name: "requestId", type: "bytes32" },
  ],
} as const;

const IS_HEX32 = /^0x[0-9a-fA-F]{64}$/;
const SIG65 = /^0x[0-9a-fA-F]{130}$/;
const UINT64_MAX = (1n << 64n) - 1n;
/** secp256k1 group order; OpenZeppelin ECDSA (FaultVerifier) rejects s > n/2 and v other than 27/28. */
const SECP256K1_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const SECP256K1_HALF_N = SECP256K1_N >> 1n;

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const lower = (h: string) => h.toLowerCase() as Hex;

function hex32(v: unknown, what: string): Hex {
  if (typeof v !== "string" || !IS_HEX32.test(v)) throw new Error(`${what} is not 32-byte hex`);
  return lower(v);
}

function uint64(v: unknown, what: string): bigint {
  if (typeof v !== "bigint" || v < 0n || v > UINT64_MAX) throw new Error(`${what} is not a uint64 bigint`);
  return v;
}

/** A validated copy of `a` (hex lowercased); throws on anything FaultVerifier could not take. */
function parseAnswer(a: unknown): Answer {
  if (!isObj(a)) throw new Error("answer is not an object");
  if (typeof a.present !== "boolean") throw new Error("present is not a boolean");
  return {
    key: hex32(a.key, "key"),
    registryId: hex32(a.registryId, "registryId"),
    present: a.present,
    valueHash: hex32(a.valueHash, "valueHash"),
    epoch: uint64(a.epoch, "epoch"),
    root: hex32(a.root, "root"),
    drandRound: uint64(a.drandRound, "drandRound"),
    requestId: hex32(a.requestId, "requestId"),
  };
}

function parseDomain(d: unknown): AnswerDomain {
  if (!isObj(d)) throw new Error("domain is not an object");
  if (typeof d.chainId !== "number" || !Number.isSafeInteger(d.chainId) || d.chainId <= 0) throw new Error("chainId is not a positive integer");
  if (typeof d.faultVerifier !== "string" || !isAddress(d.faultVerifier, { strict: false })) throw new Error("faultVerifier is not an address");
  return { chainId: d.chainId, faultVerifier: getAddress(d.faultVerifier) };
}

/**
 * The viem typed-data object of an answer: domain `{ name: "AgentRegistryResolver", version: "1", chainId,
 * verifyingContract: FaultVerifier proxy }` and the exact §8.12 Answer type. Throws on a malformed answer or domain.
 */
export function answerTypedData(a: Answer, d: AnswerDomain) {
  const { chainId, faultVerifier } = parseDomain(d);
  return {
    domain: { name: "AgentRegistryResolver", version: "1", chainId, verifyingContract: faultVerifier },
    types: ANSWER_TYPES,
    primaryType: "Answer" as const,
    message: parseAnswer(a),
  };
}

/** The answer's EIP-712 digest; equals `FaultVerifier.hashAnswer(a)` on the deployment `d`. Throws on malformed input. */
export function hashAnswer(a: Answer, d: AnswerDomain): Hex {
  return hashTypedData(answerTypedData(a, d));
}

const HEX32 = /^0x[0-9a-fA-F]{64}$/;

/**
 * The account of a key string, never echoing it (ruling MAIN-S1; @ar/chain's parsePrivateKeySafe, kept local because this
 * package must not depend on @ar/chain): viem / noble reject an off-curve key with a message ending in the key in decimal,
 * so that error is dropped and a fixed one naming only the argument is thrown (no cause).
 */
function accountOf(privateKey: unknown) {
  const what = "signAnswer: privateKey is not a valid";
  if (typeof privateKey !== "string" || !HEX32.test(privateKey)) throw new Error(`${what} private key: expected 0x followed by 64 hex characters`);
  let account: ReturnType<typeof privateKeyToAccount> | undefined;
  try {
    account = privateKeyToAccount(privateKey as Hex);
  } catch {
    // the library's error ends with the key in decimal: dropped here on purpose
  }
  if (!account) throw new Error(`${what} secp256k1 private key (it must be at least 1 and below the curve order)`);
  return account;
}

/** Signs the answer's EIP-712 digest (65 bytes, v 27/28, low s: the form FaultVerifier recovers). A bad key throws without echoing it. */
export async function signAnswer(a: Answer, d: AnswerDomain, privateKey: Hex): Promise<Hex> {
  return accountOf(privateKey).signTypedData(answerTypedData(a, d));
}

/**
 * True when `sig` is in the only form FaultVerifier's `ECDSA.tryRecover` accepts: 65 bytes r ‖ s ‖ v with v 27 or 28,
 * 0 < r < n and 0 < s ≤ n/2. An answer accepted with any other encoding (v 0/1, high s, 64-byte compact) could not be
 * challenged on chain, so a lying resolver could not be slashed for it.
 */
export function canonicalSignature(sig: unknown): sig is Hex {
  if (typeof sig !== "string" || !SIG65.test(sig)) return false;
  const r = BigInt(sig.slice(0, 66));
  const s = BigInt(`0x${sig.slice(66, 130)}`);
  const v = Number.parseInt(sig.slice(130, 132), 16);
  return (v === 27 || v === 28) && r > 0n && r < SECP256K1_N && s > 0n && s <= SECP256K1_HALF_N;
}

/**
 * The address that signed the answer, or null for a malformed answer, domain or signature, or a signature in a form
 * FaultVerifier would reject (see canonicalSignature). Never throws.
 */
export async function recoverAnswerSigner(a: Answer, sig: Hex, d: AnswerDomain): Promise<Address | null> {
  try {
    if (!canonicalSignature(sig)) return null;
    return getAddress(await recoverTypedDataAddress({ ...answerTypedData(a, d), signature: sig }));
  } catch {
    return null;
  }
}

/** A non-inclusion proof: an AgentProof whose leaf fields are absent or ignored (valueHash ZERO). */
export type AbsenceProof = Omit<AgentProof, "leaf"> & { leaf?: AgentProof["leaf"] | null };

/** One result of a resolver: the signed answer, its proof and (when present) the card. */
export interface ResolverAnswer {
  answer: Answer;
  answerSig: Hex;
  proof: AgentProof | AbsenceProof;
  card?: Record<string, unknown>;
}

/** The client's context: the lookup context plus the deployment and the signer of the selected operator. */
export interface ResolverAnswerContext extends VerifyContext {
  chainId: number;
  /** the FaultVerifier PROXY address (EIP-712 verifyingContract) */
  faultVerifier: Address;
  /** OperatorStaking.signerOf(selected operator), read at a confirmed block */
  expectedSigner: Address;
  /** the requested registry (required here) */
  registryId: Hex;
}

export interface AnswerChecks extends VerifyChecks {
  /** the answer's EIP-712 signature is canonical and recovers to ctx.expectedSigner */
  answerSignature: boolean;
  /** key, registryId, epoch, root, present and valueHash of the answer agree with the proof */
  answerMatchesProof: boolean;
}

/**
 * `ok: true` sets exactly one of `proven` (present: true, the authenticated leaf; ok does NOT mean listed, check
 * `proven.status`) and `absent` (present: false: no such agent at the anchored epoch).
 */
export interface ResolverAnswerResult extends VerifyResult {
  checks: AnswerChecks;
  absent?: ProvenAbsence;
}

const msg = (e: unknown) => (e instanceof Error ? e.message : String(e));

/**
 * Checks one resolver result against the client rules (spec §8.12, plan "Client rules"):
 * - the answer's signature is canonical and from `ctx.expectedSigner` (OperatorStaking.signerOf the selected operator);
 * - `answer.registryId` is the requested registry and `answer.key == agentKey(registryId, NFC(requestedAgentId))`
 *   (both folded into `keyBinding`);
 * - the answer agrees with the proof (`answerMatchesProof`): same key, registry, epoch and root; `present` iff the proof
 *   shows a leaf; for present, the same valueHash; for absent, valueHash ZERO;
 * - the proof itself: `present: true` goes through verifyAgentResult (card signature, leaf value recomputed from the
 *   card at the tier the leaf commits, branch and root proofs, root == rootAt(epoch), not invalidated, registry active);
 *   `present: false` through the non-inclusion path (verifyAgentAbsence).
 * The selection (verifySelection) and the drandRound skew are the caller's to check. Never throws.
 */
export async function verifyResolverAnswer(r: ResolverAnswer, ctx: ResolverAnswerContext): Promise<ResolverAnswerResult> {
  const checks: AnswerChecks = {
    cardSignature: false, keyBinding: false, branchProof: false, rootProof: false, anchored: false, registryActive: false,
    answerSignature: false, answerMatchesProof: false,
  };
  const reasons: string[] = [];
  const fail = (...why: string[]): ResolverAnswerResult => ({ ok: false, checks, reasons: [...reasons, ...why] });
  try {
    if (!isObj(r)) return fail("result is not an object");
    if (!isObj(ctx)) return fail("context is missing");
    if (typeof ctx.registryId !== "string" || !IS_HEX32.test(ctx.registryId)) return fail("context: registryId is not 32-byte hex");
    if (typeof ctx.expectedSigner !== "string" || !isAddress(ctx.expectedSigner, { strict: false })) return fail("context: expectedSigner is not an address");
    let domain: AnswerDomain;
    let a: Answer;
    try {
      domain = parseDomain({ chainId: ctx.chainId, faultVerifier: ctx.faultVerifier });
    } catch (e) {
      return fail(`context: ${msg(e)}`);
    }
    try {
      a = parseAnswer(r.answer);
    } catch (e) {
      return fail(`answer: malformed (${msg(e)})`);
    }
    const wanted = lower(ctx.registryId);

    // Signature: canonical, and from the selected operator's signer.
    const signer = await recoverAnswerSigner(a, r.answerSig, domain);
    if (signer === null) reasons.push("answer signature: malformed or non-canonical signature");
    else if (signer.toLowerCase() !== ctx.expectedSigner.toLowerCase()) reasons.push("answer signature: not signed by the expected signer");
    else checks.answerSignature = true;

    // The answer's own binding to the requested registry and agent.
    let answerBound = true;
    if (a.registryId !== wanted) {
      reasons.push("answer: registryId is not the requested registry");
      answerBound = false;
    }
    if (typeof ctx.requestedAgentId === "string" && wellFormed(ctx.requestedAgentId)) {
      if (agentKey(wanted, ctx.requestedAgentId.normalize("NFC")).toLowerCase() !== a.key) {
        reasons.push("answer: key is not agentKey(registryId, NFC(requestedAgentId))");
        answerBound = false;
      }
    } else answerBound = false; // the proof path reports the malformed agent id

    // The answer agrees with the proof.
    checks.answerMatchesProof = answerMatchesProof(a, r.proof, reasons);

    // The proof: the inclusion path or the non-inclusion path.
    const proofCtx: VerifyContext = { ...ctx, registryId: wanted };
    let proven: VerifyResult["proven"];
    let absent: ProvenAbsence | undefined;
    if (a.present) {
      const tier = committedTier(r.card, r.proof);
      const res = await verifyAgentResult({ trustLevel: tier ?? 0, ...(r.card === undefined ? {} : { card: r.card }), proof: r.proof as AgentProof }, proofCtx);
      Object.assign(checks, res.checks);
      reasons.push(...res.reasons);
      proven = res.proven;
    } else {
      const res = await verifyAgentAbsence(r.proof, proofCtx);
      Object.assign(checks, res.checks);
      reasons.push(...res.reasons);
      absent = res.absent;
    }
    checks.keyBinding &&= answerBound;

    const ok = Object.values(checks).every(Boolean);
    if (ok && a.present && proven) return { ok, checks, reasons, proven };
    if (ok && !a.present && absent) return { ok, checks, reasons, absent };
  } catch (e) {
    reasons.push(`verification failed: ${msg(e)}`);
  }
  if (reasons.length === 0) reasons.push("verification failed");
  return { ok: false, checks, reasons };
}

/** key, registryId, epoch, root, present and valueHash of `a` against the proof's fields. Never throws. */
function answerMatchesProof(a: Answer, proof: unknown, reasons: string[]): boolean {
  if (!isObj(proof)) {
    reasons.push("answer: there is no proof to match");
    return false;
  }
  const same = (v: unknown, h: Hex) => typeof v === "string" && v.toLowerCase() === h;
  let ok = true;
  const check = (cond: boolean, why: string) => {
    if (!cond) {
      reasons.push(why);
      ok = false;
    }
  };
  check(same(proof.key, a.key), "answer: key differs from the proof");
  check(same(proof.registryId, a.registryId), "answer: registryId differs from the proof");
  check(typeof proof.epoch === "string" && proof.epoch === a.epoch.toString(), "answer: epoch differs from the proof");
  check(same(proof.root, a.root), "answer: root differs from the proof");
  const proofValue = typeof proof.valueHash === "string" && IS_HEX32.test(proof.valueHash) ? lower(proof.valueHash) : undefined;
  if (proofValue === undefined) check(false, "answer: the proof has no valueHash");
  else if (a.present) {
    if (proofValue === ZERO) check(false, "answer: present but the proof shows no leaf");
    else check(a.valueHash === proofValue, "answer: present but valueHash differs from the proof");
  } else {
    check(proofValue === ZERO, "answer: present:false but the proof shows a leaf");
    check(a.valueHash === ZERO, "answer: present:false but valueHash is not zero");
  }
  return ok;
}
