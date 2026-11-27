/**
 * The roles a person can take in Agent Registry, from the lite paper and the Node Operator Guide.
 * One account can hold several roles. Admin is not a role people pick: it is granted by script.
 */
export const ROLES = ["builder", "registry", "resolver", "watcher", "issuer", "integrator"] as const;
export type Role = (typeof ROLES)[number];

export const isRole = (v: unknown): v is Role => typeof v === "string" && (ROLES as readonly string[]).includes(v);

/** How a role becomes active once its setup has run. */
export type Approval =
  | "none"      // active as soon as setup completes
  | "identity"  // operator identity check (KYB/KYC); skipped while the network is in sandbox
  | "accreditation"; // admin reviews the organisation before it can issue credentials

export interface RoleInfo {
  id: Role;
  title: string;
  /** one line for buttons and cards */
  tagline: string;
  /** what the role does, two short sentences */
  description: string;
  approval: Approval;
  /** stake from the operator guide, if any */
  stake?: string;
  /** typical running cost from the operator guide, if any */
  runningCost?: string;
  /** Phosphor icon id in the web sprite */
  icon: string;
  /** primary call to action on the home page */
  cta: string;
}

export const ROLE_INFO: Record<Role, RoleInfo> = {
  builder: {
    id: "builder",
    title: "Agent builder",
    tagline: "List your agent once, be found everywhere",
    description: "Publish a signed Agent Card for your agent and prove you own its domain. Add a KYA check so it can make payments.",
    approval: "none",
    icon: "robot",
    cta: "Register your agent",
  },
  registry: {
    id: "registry",
    title: "Registry operator",
    tagline: "Attach your registry as a branch",
    description: "Connect a company, platform or country registry to the tree. You keep your own systems and rules.",
    approval: "none",
    icon: "tree-structure",
    cta: "Connect a registry",
  },
  resolver: {
    id: "resolver",
    title: "Resolver node",
    tagline: "Answer lookups, earn from network fees",
    description: "Keep a copy of every public Agent Card and answer lookups with signed proofs. Paid from the Work Pool.",
    approval: "identity",
    stake: "$5,000",
    runningCost: "$150–250 / month",
    icon: "hard-drives",
    cta: "Run a resolver",
  },
  watcher: {
    id: "watcher",
    title: "Watcher node",
    tagline: "Validate the network, report wrong answers",
    description: "Test resolvers and agents for speed, uptime and correctness. Wrong signed answers you catch are provable faults.",
    approval: "identity",
    stake: "$1,000",
    runningCost: "$30–50 / month",
    icon: "eye",
    cta: "Run a watcher",
  },
  issuer: {
    id: "issuer",
    title: "Credential issuer",
    tagline: "Verify agent owners, issue KYA credentials",
    description: "As an accredited provider, check business or personal identity and issue the credential that makes an agent KYA-verified.",
    approval: "accreditation",
    icon: "certificate",
    cta: "Become an issuer",
  },
  integrator: {
    id: "integrator",
    title: "Integrator",
    tagline: "Check agents before they act on your systems",
    description: "For companies, merchants and payment providers: API keys, lookups, and a policy for which outside agents you accept.",
    approval: "none",
    icon: "plugs",
    cta: "Get an API key",
  },
};

/** Trust levels from the lite paper (section 6). */
export const TRUST_LEVELS = [
  { level: 0, name: "Self-asserted", detail: "A card has been published; nothing has been checked" },
  { level: 1, name: "Domain-verified", detail: "The owner controls the domain or wallet named on the card" },
  { level: 2, name: "KYA-verified", detail: "The owner passed a KYB or KYC check with a regulated provider" },
  { level: 3, name: "Certified", detail: "L2, plus a current security audit and evaluation" },
  { level: 4, name: "Regulated", detail: "L3, plus a bond or insurance, for finance and health" },
] as const;

/** Network stages from the roadmap; the admin moves the network forward. */
export const NETWORK_STAGES = ["sandbox", "testnet", "mainnet-beta", "general-availability"] as const;
export type NetworkStage = (typeof NETWORK_STAGES)[number];

export const REGIONS = ["us-east", "us-west", "eu-west", "eu-central", "ap-south", "ap-southeast"] as const;
export type Region = (typeof REGIONS)[number];

/** Stake per node kind, in USDC (operator guide, section 5). */
export const STAKE_USDC = { resolver: 5000, watcher: 1000 } as const;
