import { z } from "zod";

/**
 * P3 billing wire types shared by the web app and the API. Money is integer micro-USD as a decimal string (e.g. "12000000").
 */

/**
 * The KYA meters (catalog v9, L-V1-KYA): the owner check is charged per owner per year (`kya.owner.kyc` $12 for a person,
 * `kya.owner.kyb` $49 for a company; the plan may include some), a rejected check's retry at provider cost
 * (`kya.owner.kyc.retry` / `kya.owner.kyb.retry`), and a re-verification of an owner holding a valid credential once
 * (`kya.reverify` / `kya.reverify.kyb`). Agents beyond the plan's included ones pay the per-agent meters (kya/agent/fees.ts
 * in the API, not part of this type). `kya.l2` / `kya.l2.kyb`, the old per-agent L2 meters (L-R76), are inactive since v9
 * and stay here only because charges and quotes made before it name them.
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
 * 402 from a metered lookup (`/api/v1/agents`, `/api/lookup` with an API key, and the public gateway with one): the account
 * cannot pay for this lookup. Sent with `Retry-After` (seconds until the monthly included units reset). Top up through one of the `topup` links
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
  /** the account's monthly included lookup units: used before this request, the limit (-1 = unlimited), when they reset (ISO) */
  quota: { used: string; limit: string; resetsAt: string };
}

/**
 * 402 from a metered lookup on a plan without paid overage (catalog v10 `registry.lookups.overage` 0: Individual, Personal
 * Plus): the month's included lookup units are used up and only a bigger plan gives more (no top-up). Sent with
 * `Retry-After` (seconds until the units reset). A lookup is refused whole when its units do not all fit.
 */
export interface PlanLimitBody {
  error: "plan_limit";
  message: string;
  /** where to pick and buy a bigger plan (accounts service): the plans, this account's checkout, the plan suggested */
  upgrade: { plans: string; checkout: string; planKey: string };
  /** the account's monthly included lookup units: used, the limit, when they reset (ISO) */
  quota: { used: string; limit: string; resetsAt: string };
}

/** Where the website manages accounts API keys (Billing → API keys). */
export const API_KEYS_PAGE = "/app/billing/keys";

/**
 * 410 from `POST /api/integrator/keys` wherever the accounts service is configured (owner decision 2026-12-16; before, only
 * while lookups were metered): API keys are created in the accounts service now (Billing → API keys). Existing legacy keys
 * stay listed and revocable.
 */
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
export interface AgentsCapacityView {
  planKey: string | null;
  limit: number | null;
  current: number;
  /** catalog v9 agents.unverified.max and the agents counted against it; absent when the plan has no such limit */
  unverifiedLimit?: number;
  unverified?: number;
}

/**
 * The 409 `agents_limit` body when one more agent would pass the plan's agents.max (builder setup start or seal,
 * Connector sync, claims). Upgrading the plan raises `limit`.
 */
export interface AgentsLimitBody { error: "agents_limit"; message: string; limit: number; current: number; planKey: string }
