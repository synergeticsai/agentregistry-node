import { z } from "zod";

/**
 * P3 billing wire types shared by the web app and the API. Money is integer micro-USD as a decimal string (e.g. "12000000").
 */

/**
 * The KYA meters: L2 is charged per eligible agent of the owner, yearly (`kya.l2` for a person: KYC; `kya.l2.kyb` for a
 * business: KYB, L-R76); a re-verification (the owner holds a valid credential) once.
 */
export type KyaMeter = "kya.l2" | "kya.l2.kyb" | "kya.reverify" | "kya.reverify.kyb" | "kya.owner.kyc" | "kya.owner.kyb" | "kya.owner.kyc.retry" | "kya.owner.kyb.retry";

/**
 * What approving a KYA request will cost the owner (the `billing` member of `POST /api/builder/agents/:id/kya` while
 * billing is on; null when the accounts service did not answer). `qty` units of `meter`: `includedQty` from the plan's
 * included checks, `payableQty` paid; `amountMicro` = what is paid; `sufficient` = the account can pay it now.
 */
export interface KyaBillingQuote {
  meter: KyaMeter;
  qty: number;
  includedQty: number;
  payableQty: number;
  amountMicro: string;
  sufficient: boolean;
}

/**
 * 402 from an issuer's `POST /api/issuer/requests/:id/approve`: the owner's account cannot pay for the check. The request
 * stays pending (`charge_status` awaiting_payment) and the owner is emailed; once topped up, approving again charges once.
 * The issuer is a third party: the owner's balance, billing account and top-up links are only in the owner's email.
 */
export interface KyaPaymentRequiredBody {
  error: "payment_required";
  message: string;
  meter: KyaMeter;
  qty: number;
  /** what the check costs, micro-USD */
  requiredMicro: string;
}

/** `POST /api/admin/kya/:requestId/waive`: a platform admin waives the charge of a pending KYA request. */
export const kyaWaiveSchema = z.object({ reason: z.string().trim().min(3, "Give a reason (it is audited).").max(300) });

/**
 * 402 from a metered lookup (`/api/v1/agents`, and the public gateway with an API key): the account cannot pay for this
 * lookup. Sent with `Retry-After` (seconds until the daily free quota resets). Top up through one of the `topup` links
 * (accounts service), or wait for `quota.resetsAt`.
 */
export interface PaymentRequiredBody {
  error: "payment_required";
  message: string;
  /** what this lookup costs, micro-USD */
  requiredMicro: string;
  /** the account's prepaid credit, micro-USD */
  balanceMicro: string;
  topup: { x402: string; checkout: string };
  /** the key's daily free lookups: used before this request, the limit (-1 = unlimited), when they reset (ISO, UTC midnight) */
  quota: { used: string; limit: string; resetsAt: string };
}

/** 410 from `POST /api/integrator/keys` once billing is on: API keys are created in the accounts service now. */
export interface KeysMovedBody {
  error: "keys_moved";
  message: string;
  /** the accounts service's public origin (ACCOUNTS_PUBLIC_URL), when configured */
  accountsUrl: string | null;
}

/**
 * GET /api/billing/capacity (P3 Task 15A, the "agents quota" view): the signed-in account's plan, its agents.max (null:
 * unlimited, or billing off) and the agents counted against it (registry agents not removed).
 */
export interface AgentsCapacityView { planKey: string | null; limit: number | null; current: number }

/**
 * The 409 `agents_limit` body when one more agent would pass the plan's agents.max (builder setup start or seal,
 * Connector sync, claims). Upgrading the plan raises `limit`.
 */
export interface AgentsLimitBody { error: "agents_limit"; message: string; limit: number; current: number; planKey: string }
