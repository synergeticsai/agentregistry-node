/**
 * Wire types and rules of reputation (P4): receipts and reviews (Task 19). The EIP-712 Receipt / Review typed data
 * live in @ar/verify (receipt.ts); these are the API's JSON shapes and the text rules both sides apply.
 * Money follows ruling MAIN-M1: amounts are decimal strings of integer micro-units in `*MicroUsdc` fields.
 */

/** Longest review or response text, in characters (code points). */
export const REVIEW_TEXT_MAX = 2000;
/** A receipt can back a review for this long after its `ts`. */
export const RECEIPT_MAX_AGE_SEC = 30 * 24 * 3600;
/** A receipt's `ts` may be at most this far in the future (clock skew). */
export const RECEIPT_FUTURE_SKEW_SEC = 5 * 60;
/** Reviews per page of GET /api/v1/agents/:id/reviews. */
export const REVIEWS_PAGE_SIZE = 20;

// C0 controls except tab and newline, DEL and C1 controls, bidi marks / embeddings / overrides / isolates, line and
// paragraph separators, the BOM / zero-width no-break space: none belongs in plain review text, and the bidi ones can
// make a rendered review read differently from its signed bytes.
const FORBIDDEN = /[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069\ufeff]/;
const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;

/**
 * Why a review or response text is refused, or null. Plain text only: it is stored and served exactly as given (a
 * review's text is signed, so it is never rewritten) and clients render it as text, never as HTML.
 */
export function reviewTextProblem(text: unknown): string | null {
  if (typeof text !== "string") return "The text must be a string.";
  if (LONE_SURROGATE.test(text)) return "The text holds characters that cannot be stored.";
  if ([...text].length > REVIEW_TEXT_MAX) return `At most ${REVIEW_TEXT_MAX} characters.`;
  if (FORBIDDEN.test(text)) return "The text holds control or direction-changing characters. Use plain text.";
  return null;
}

/** The receipt behind a review, as signed (re-hash it with @ar/verify hashReceipt, amount = amountMicroUsdc ?? ""). */
export interface ReceiptView {
  digest: string;
  callerDid: string;
  /** the agent's DID as signed */
  agentId: string;
  taskRef: string;
  /** the receipt's amount (USDC micro-units), or null when it names none */
  amountMicroUsdc: string | null;
  /** "USDC", or "" when the receipt names no amount */
  currency: string;
  /** `eip155:<chainId>:tx:<hash>`, or null */
  paymentRef: string | null;
  /** unix seconds */
  ts: number;
  /** the payment was verified on chain */
  onChain: boolean;
  agentSigner: string;
  agentSig: string;
}

export interface ReviewResponseView {
  text: string;
  createdAt: string;
}

export interface ReviewView {
  id: string;
  /** the registry agent (uuid) */
  agentId: string;
  /** the reviewer's address (the receipt's caller), lower-case */
  caller: string;
  rating: number;
  text: string;
  textHash: string;
  reviewerSig: string;
  receipt: ReceiptView;
  createdAt: string;
  response: ReviewResponseView | null;
}

/** GET /api/v1/agents/:id/reviews: newest first; hidden reviews are left out and counted. */
export interface ReviewsPage {
  reviews: ReviewView[];
  hiddenCount: number;
  nextCursor: string | null;
}

/** POST /api/v1/agents/:id/reviews */
export interface SubmitReviewBody {
  receipt: { callerDid: string; agentId: string; taskRef: string; amount: string; currency: string; paymentRef: string; ts: number };
  agentSig: string;
  rating: number;
  text: string;
  reviewerSig: string;
}
