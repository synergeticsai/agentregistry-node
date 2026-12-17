import type { Role } from "./roles.js";

/**
 * Setup plans: the ordered steps the one-click setup runs for each role.
 * The web app renders these before a run starts; the API has one handler per step id
 * (apps/api/src/setup/plans). A test checks the two never drift apart.
 *
 * waitFor: the step cannot finish on its own.
 *   "admin" - an admin approves it in the admin console
 *   "node"  - the operator's node calls the API (or a sandbox shortcut when sandbox tools are on)
 *   "user"  - the user finishes something outside the site (e.g. publishes a DNS record)
 */
export type WaitFor = "admin" | "node" | "user";

export interface SetupStep {
  id: string;
  title: string;
  description: string;
  waitFor?: WaitFor;
}

export const SETUP_PLANS: Record<Role, readonly SetupStep[]> = {
  builder: [
    { id: "card", title: "Draft the Agent Card", description: "Name, purpose, endpoint and skills, in the shared Agent Card format." },
    { id: "identity", title: "Assign the agent ID", description: "A did:web identifier: under your domain once you have proven it there, otherwise a registry-issued one you can switch later." },
    { id: "seal", title: "Seal and publish", description: "The publishing registry signs the card, so any change shows." },
    { id: "domain", title: "Prove your domain (L1)", description: "Publish a DNS TXT record so callers know you control the domain.", waitFor: "user" },
    { id: "live", title: "Listed and searchable", description: "Your agent can be found from anywhere in the tree." },
  ],
  registry: [
    { id: "profile", title: "Create the registry", description: "Name, kind and where it sits in the tree." },
    { id: "keys", title: "Registry signing key", description: "Hosted: an Ed25519 key created and held encrypted by the registry host. External: your own key and controller wallet, proven by signature." },
    { id: "connector", title: "Connector credentials", description: "External registries: a token and config file for the Connector that pushes the cards you sign. Hosted registries need none." },
    { id: "attach", title: "Attach as a branch", description: "Your registry joins the tree under its parent." },
    { id: "sync", title: "First sync", description: "Hosted: live as soon as it is attached. External: finishes with your Connector's first sync; cards then propagate up to the root.", waitFor: "node" },
  ],
  resolver: [
    { id: "apply", title: "Apply", description: "Choose the region your server is in." },
    { id: "kyc", title: "Identity check", description: "Business or personal identity check. Not needed in the sandbox.", waitFor: "admin" },
    { id: "code", title: "One-time setup code", description: "Valid for 24 hours; links your node to this account." },
    { id: "install", title: "Install the node", description: "One command installs the node, creates its signing key and registers it.", waitFor: "node" },
    { id: "certify", title: "Certification", description: "Your node must be synced to the latest epoch and return 20 signed answers that verify against the chain, 95% of them within 1.5 seconds." },
    { id: "stake", title: "Stake", description: "$5,000 in USDC, refundable, staked on chain from your operator address, with the node's signer registered there. Founding partners: placed by Synergetics." },
    { id: "live", title: "Go live", description: "Traffic starts small and grows with your measured quality." },
  ],
  watcher: [
    { id: "apply", title: "Apply", description: "Choose the region your server is in." },
    { id: "kyc", title: "Identity check", description: "Business or personal identity check. Not needed in the sandbox.", waitFor: "admin" },
    { id: "code", title: "One-time setup code", description: "Valid for 24 hours; links your node to this account." },
    { id: "install", title: "Install the node", description: "One command installs the watcher, creates its signing key and registers it.", waitFor: "node" },
    { id: "certify", title: "Certification", description: "Your watcher's own measurements are checked against reference nodes." },
    { id: "stake", title: "Stake", description: "$1,000 in USDC, refundable, staked on chain from your operator address, with the node's signer registered there. Founding partners: placed by Synergetics." },
    { id: "live", title: "Go live", description: "Start testing resolvers and agents and reporting faults." },
  ],
  issuer: [
    { id: "org", title: "Organisation profile", description: "Legal name, website and jurisdiction." },
    { id: "accreditation", title: "Accreditation review", description: "Synergetics reviews the organisation before it can issue credentials.", waitFor: "admin" },
    { id: "did", title: "Issuer identity and key", description: "A DID and signing key for the credentials you issue." },
    { id: "schema", title: "KYA credential", description: "The credential you issue: owner identity-checked, issuer, provider and expiry." },
    { id: "live", title: "Accept requests", description: "Agent owners can now ask you to verify them." },
  ],
  integrator: [
    { id: "key", title: "API key", description: "Where API keys are made in Billing → API keys, create yours there (this step makes none). Otherwise this registry makes one, shown once, for a verified, permanent email address (at most 5 new keys an hour, 10 active). Use it from your servers, never in a browser." },
    { id: "plan", title: "Your key's limits", description: "A free key: 120 lookups a minute, pages of up to 50 results, up to 1,000 results deep; where lookups are metered, 10,000 units a month (1 unit = 1 agent, or up to 10 search results returned) and no overage: upgrade to Business for more. A paid plan's key gets that plan's limits." },
    { id: "policy", title: "Inbound agent policy", description: "The lowest trust level an outside agent needs to act on your systems." },
    { id: "test", title: "Test lookup", description: "A signed lookup against the registry, checked end to end." },
  ],
};

export type StepStatus = "pending" | "running" | "waiting" | "done" | "failed" | "skipped";
export type RunStatus = "running" | "waiting" | "succeeded" | "failed";

/** What GET /api/setup/:role returns. */
export interface SetupRunView {
  role: Role;
  status: RunStatus;
  steps: Array<SetupStep & { status: StepStatus; output?: Record<string, unknown>; error?: string; waitReason?: string }>;
  createdAt: string;
  updatedAt: string;
  sandboxTools: boolean;
}
