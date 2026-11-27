import { getAddress, hashTypedData, isAddress, keccak256, recoverTypedDataAddress, stringToBytes, type Address, type Hex } from "viem";
import { canonicalSignature } from "./answer.ts";
import { wellFormed } from "./lookup.ts";

/**
 * Receipts and reviews (P4 plan "Receipt and review (EIP-712)", spec §11). Browser-safe: no node built-ins.
 *
 * - A Receipt is countersigned by the AGENT on task completion (its owner-verified wallet, or for ERC-8004 / legacy
 *   agents the confirmed `ownerOf`); builders' agents sign `receiptTypedData(r, { chainId })` with `signTypedData`.
 * - A Review is signed by the receipt's caller (the `callerDid` address) over `receiptDigest`, `rating` and
 *   `textHash = keccak256(utf8(text))`; reviewers sign `reviewTypedData(v, { chainId })`.
 * - Both live in one domain `{ name: "AgentRegistryReceipt", version: "1", chainId }` (no verifying contract); the two
 *   type hashes keep a Receipt digest from ever being a Review digest, and the name keeps both apart from Answers
 *   (AgentRegistry) and Measurements (AgentRegistryWatcher).
 *
 * One encoding per receipt: the builders refuse anything outside the rules below, so a signed receipt has one digest.
 *   callerDid  `did:pkh:eip155:<chainId>:<address>` with the domain's chainId; the address all lower-case or EIP-55
 *   agentId    the agent's DID, 1..512 characters, no control characters
 *   taskRef    bytes32 (the agent's own reference of the task; hash anything personal before it goes here)
 *   amount     "" or a canonical decimal integer of the currency's base units (USDC: micro-units), at most 78 digits
 *   currency   "" exactly when amount is "", else 1..16 of [A-Z0-9]
 *   paymentRef "" or `eip155:<chainId>:tx:0x<64 lower-case hex>` with the domain's chainId; it needs a positive
 *              amount (a zero-value Transfer proves nothing: anyone can emit one, transferFrom of 0 needs no allowance)
 *   ts         unix seconds, a non-negative safe integer (a JSON number on the wire)
 */
export interface ReceiptWire {
  callerDid: string;
  agentId: string;
  taskRef: Hex;
  amount: string;
  currency: string;
  paymentRef: string;
  ts: number;
}

export interface Review {
  receiptDigest: Hex;
  /** 1..5 */
  rating: number;
  /** keccak256 of the review text's UTF-8 bytes (reviewTextHash) */
  textHash: Hex;
}

/** The EIP-712 domain inputs: `{ name: "AgentRegistryReceipt", version: "1", chainId }`. */
export interface ReceiptDomain {
  chainId: number;
}

const RECEIPT_TYPES = {
  Receipt: [
    { name: "callerDid", type: "string" },
    { name: "agentId", type: "string" },
    { name: "taskRef", type: "bytes32" },
    { name: "amount", type: "string" },
    { name: "currency", type: "string" },
    { name: "paymentRef", type: "string" },
    { name: "ts", type: "uint64" },
  ],
} as const;

const REVIEW_TYPES = {
  Review: [
    { name: "receiptDigest", type: "bytes32" },
    { name: "rating", type: "uint8" },
    { name: "textHash", type: "bytes32" },
  ],
} as const;

const KEYS = ["agentId", "amount", "callerDid", "currency", "paymentRef", "taskRef", "ts"];
const HEX32 = /^0x[0-9a-fA-F]{64}$/;
const AMOUNT = /^(0|[1-9]\d{0,77})$/;
const CURRENCY = /^[A-Z0-9]{1,16}$/;
const PKH = /^did:pkh:eip155:([1-9]\d{0,15}):(0x[0-9a-fA-F]{40})$/;
const PAYMENT_REF = /^eip155:([1-9]\d{0,15}):tx:(0x[0-9a-f]{64})$/;
// C0 / C1 controls, line / paragraph separators and bidi controls never belong in an identifier
const CONTROL = /[\u0000-\u001f\u007f-\u009f\u200e\u200f\u2028-\u202e\u2066-\u2069\ufeff]/;
const isObj = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

/** Why a receipt is refused, or null when it is well formed for `chainId`. */
function receiptProblem(r: unknown, chainId: number): string | null {
  if (!isObj(r)) return "receipt is not an object";
  const keys = Object.keys(r).sort();
  if (keys.length !== KEYS.length || keys.some((k, i) => k !== KEYS[i])) return "receipt has missing or unknown fields";
  const { callerDid, agentId, taskRef, amount, currency, paymentRef, ts } = r;
  if (typeof callerDid !== "string") return "callerDid is not a string";
  const pkh = PKH.exec(callerDid);
  if (!pkh || Number(pkh[1]) !== chainId) return `callerDid is not did:pkh:eip155:${chainId}:<address>`;
  // all lower-case, or a valid EIP-55 checksum (a mixed-case address with a wrong checksum is a typo)
  if (pkh[2] !== pkh[2]!.toLowerCase() && !isAddress(pkh[2]!, { strict: true })) return "callerDid address has a bad checksum";
  if (typeof agentId !== "string" || agentId.length === 0 || agentId.length > 512 || CONTROL.test(agentId) || !wellFormed(agentId)) return "agentId is not a DID";
  if (typeof taskRef !== "string" || !HEX32.test(taskRef)) return "taskRef is not 32-byte hex";
  if (typeof amount !== "string" || (amount !== "" && !AMOUNT.test(amount))) return "amount is not a canonical decimal integer";
  if (typeof currency !== "string" || (currency !== "" && !CURRENCY.test(currency))) return "currency is not 1..16 of [A-Z0-9]";
  if ((amount === "") !== (currency === "")) return "amount and currency go together";
  if (typeof paymentRef !== "string") return "paymentRef is not a string";
  if (paymentRef !== "") {
    const p = PAYMENT_REF.exec(paymentRef);
    if (!p || Number(p[1]) !== chainId) return `paymentRef is not eip155:${chainId}:tx:<0x lower-case hash>`;
    if (amount === "" || amount === "0") return "a paymentRef needs a positive amount";
  }
  if (typeof ts !== "number" || !Number.isSafeInteger(ts) || ts < 0) return "ts is not unix seconds";
  return null;
}

function parseDomain(d: unknown): ReceiptDomain {
  if (!isObj(d) || typeof d.chainId !== "number" || !Number.isSafeInteger(d.chainId) || d.chainId <= 0) throw new Error("chainId is not a positive integer");
  return { chainId: d.chainId };
}

/** `{ ok: true }` for a well-formed receipt of `chainId`'s domain, else the reason. Never throws. */
export function checkReceipt(r: unknown, d: ReceiptDomain): { ok: true; receipt: ReceiptWire } | { ok: false; reason: string } {
  let chainId: number;
  try { chainId = parseDomain(d).chainId; } catch (e) { return { ok: false, reason: (e as Error).message }; }
  const why = receiptProblem(r, chainId);
  return why ? { ok: false, reason: why } : { ok: true, receipt: r as unknown as ReceiptWire };
}

/** The viem typed-data object of a receipt (sign it with the agent wallet's `signTypedData`). Throws on malformed input. */
export function receiptTypedData(r: ReceiptWire, d: ReceiptDomain) {
  const { chainId } = parseDomain(d);
  const why = receiptProblem(r, chainId);
  if (why) throw new Error(why);
  return {
    domain: { name: "AgentRegistryReceipt", version: "1", chainId },
    types: RECEIPT_TYPES,
    primaryType: "Receipt" as const,
    message: {
      callerDid: r.callerDid, agentId: r.agentId, taskRef: r.taskRef.toLowerCase() as Hex,
      amount: r.amount, currency: r.currency, paymentRef: r.paymentRef, ts: BigInt(r.ts),
    },
  };
}

/** The receipt's EIP-712 digest (the receipt's id here). Throws on malformed input. */
export function hashReceipt(r: ReceiptWire, d: ReceiptDomain): Hex {
  return hashTypedData(receiptTypedData(r, d));
}

/** keccak256 of the review text's UTF-8 bytes, exactly as submitted (nothing trimmed or normalised). */
export function reviewTextHash(text: string): Hex {
  if (typeof text !== "string") throw new Error("text is not a string");
  return keccak256(stringToBytes(text));
}

/** The viem typed-data object of a review (sign it with the caller wallet's `signTypedData`). Throws on malformed input. */
export function reviewTypedData(v: Review, d: ReceiptDomain) {
  const { chainId } = parseDomain(d);
  if (!isObj(v)) throw new Error("review is not an object");
  if (typeof v.receiptDigest !== "string" || !HEX32.test(v.receiptDigest)) throw new Error("receiptDigest is not 32-byte hex");
  if (typeof v.textHash !== "string" || !HEX32.test(v.textHash)) throw new Error("textHash is not 32-byte hex");
  if (typeof v.rating !== "number" || !Number.isInteger(v.rating) || v.rating < 1 || v.rating > 5) throw new Error("rating is not an integer from 1 to 5");
  return {
    domain: { name: "AgentRegistryReceipt", version: "1", chainId },
    types: REVIEW_TYPES,
    primaryType: "Review" as const,
    message: { receiptDigest: v.receiptDigest.toLowerCase() as Hex, rating: v.rating, textHash: v.textHash.toLowerCase() as Hex },
  };
}

/** The review's EIP-712 digest. Throws on malformed input. */
export function hashReview(v: Review, d: ReceiptDomain): Hex {
  return hashTypedData(reviewTypedData(v, d));
}

/** The caller address a well-formed receipt names (checksummed). */
export function receiptCaller(r: ReceiptWire): Address {
  return getAddress(PKH.exec(r.callerDid)![2]!);
}

/**
 * The EOA that signed the receipt, or null for a malformed receipt, domain or signature, or a non-canonical signature
 * (65 bytes, v 27/28, low s). Contract wallets (ERC-1271) need a chain: the API checks those. Never throws.
 */
export async function recoverReceiptSigner(r: ReceiptWire, sig: Hex, d: ReceiptDomain): Promise<Address | null> {
  try {
    if (!canonicalSignature(sig)) return null;
    return getAddress(await recoverTypedDataAddress({ ...receiptTypedData(r, d), signature: sig }));
  } catch {
    return null;
  }
}

/** The EOA that signed the review, or null (as recoverReceiptSigner). Never throws. */
export async function recoverReviewSigner(v: Review, sig: Hex, d: ReceiptDomain): Promise<Address | null> {
  try {
    if (!canonicalSignature(sig)) return null;
    return getAddress(await recoverTypedDataAddress({ ...reviewTypedData(v, d), signature: sig }));
  } catch {
    return null;
  }
}
