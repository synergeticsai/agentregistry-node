import type { Role } from "./roles.js";

/**
 * What a person needs before taking a role, and what they agree to.
 * Sources: Agent Registry lite paper v0.9 and the Node Operator Guide (token edition).
 * Shown when picking roles at signup and again at the top of each setup page.
 * Every `agree` item is a checkbox the setup form requires; the API checks the same ids.
 */
export interface RoleRequirements {
  need: string[];
  agree: Array<{ id: string; text: string }>;
}

export const ROLE_REQUIREMENTS: Record<Role, RoleRequirements> = {
  builder: {
    need: [
      "A domain you control, where you can add a DNS TXT record",
      "An https endpoint where your agent answers",
      "For payments (L2, KYA-verified): a yearly identity check of the owner, $12 for a person (KYC, one a year included on Individual) or $49 for a company (KYB); agents beyond your plan's included ones (3 on Individual) add $5 a month each, or $25 a year each on Business and Enterprise",
    ],
    agree: [
      { id: "accurate-card", text: "The Agent Card describes what my agent does and will not do, accurately" },
    ],
  },
  registry: {
    need: [
      "An existing registry, marketplace or agent database",
      "A server that can run the Connector and reach your records",
      "Somewhere safe to keep the registry's private signing key",
    ],
    agree: [
      { id: "seal-only-own", text: "My registry only seals cards for agents it is responsible for" },
    ],
  },
  resolver: {
    need: [
      "A cloud or data-centre server: 4 vCPU, 16 GB RAM, 200 GB SSD (home connections are not accepted)",
      "1 Gbit/s, a public static IP, 64-bit Linux with Docker",
      "A wallet on Base for payouts and the stake, with its key kept offline",
      "An identity check (business or personal) before testnet; not needed in the sandbox",
      "A $5,000 USDC stake before going live, refundable (founding partners: placed by Synergetics)",
    ],
    agree: [
      { id: "service-levels", text: "I will meet the service levels: 99.5% availability, 95% of replies within 300 ms, 100% correct answers" },
      { id: "stake-penalties", text: "I understand part or all of the stake can be cut for proven cheating; outages only cost a strike" },
      { id: "keys-apart", text: "The node's signing key stays on the server and I will rotate it every 6 months" },
    ],
  },
  watcher: {
    need: [
      "A cloud, data-centre or business server: 2 vCPU, 4 GB RAM, 50 GB SSD",
      "100 Mbit/s and a public IP, 64-bit Linux with Docker",
      "A wallet on Base for payouts and the stake, with its key kept offline",
      "An identity check (business or personal) before testnet; not needed in the sandbox",
      "A $1,000 USDC stake before going live, refundable (founding partners: placed by Synergetics)",
    ],
    agree: [
      { id: "honest-reports", text: "I will report what my watcher measures, without favouring or targeting any operator" },
      { id: "stake-penalties", text: "I understand part or all of the stake can be cut for proven cheating or collusion" },
    ],
  },
  issuer: {
    need: [
      "A legal entity licensed or regulated to run identity checks (KYB / KYC) in your jurisdiction",
      "The ability to revoke a credential the same day if a check turns out to be wrong",
      "An https webhook to receive verification requests (optional at first)",
    ],
    agree: [
      { id: "no-documents", text: "Credentials state only that a check passed, never the documents behind it" },
      { id: "no-self-dealing", text: "I will not verify agents owned by my own organisation" },
      { id: "revoke", text: "I will revoke a credential as soon as it is no longer true" },
    ],
  },
  integrator: {
    need: [
      "A server-side app: API keys must never be put in a browser or mobile app",
      "A rule for which outside agents may act on your systems (minimum trust level)",
    ],
    agree: [
      { id: "fair-use", text: "I will stay within the free-tier limits or move to a paid plan" },
    ],
  },
};

/**
 * Rules for one account holding several roles. Enforced by the API; explained in the UI.
 * From the lite paper (governance, self-dealing) and the operator guide (10% cap, collusion).
 */
export const ROLE_CONFLICTS: Array<{ roles: [Role, Role]; rule: string }> = [
  { roles: ["issuer", "builder"], rule: "An issuer cannot verify agents owned by the same account. Another issuer must do it." },
  { roles: ["watcher", "resolver"], rule: "A watcher's reports about a resolver run by the same account do not count." },
];

export const requiredAgreements = (role: Role) => ROLE_REQUIREMENTS[role].agree.map((a) => a.id);
