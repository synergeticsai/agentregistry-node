import { createHash, sign } from "node:crypto";
import { existsSync, mkdirSync } from "node:fs";
import { join } from "node:path";
import { readCapped, requestTarget } from "./api-client.js";
import { fetchRegistry } from "./hosted.js";
import { KEY_FILES, createKeys, loadKeys } from "./keys.js";
import type { Logger } from "./log.js";
import { openStore } from "./store.js";
import { NODE_PROTOCOL_VERSION, NODE_VERSION, nodeImageVersion } from "./version.js";

/**
 * Node join (MVP A2, open testnet): the node registers with a join token made in the console, instead of a setup code.
 *
 *   ar node join --hub <url> --token <arj_...> --endpoint <https url> --label <name>
 *   or, at the first start of `ar serve`, the environment JOIN_TOKEN (+ PUBLIC_URL, NODE_LABEL): the node compose uses this.
 *
 * What happens: the node makes its Ed25519 key (and EVM signer) in DATA_DIR if it has none, proves possession of the key by
 * signing the join bytes (bound to the token by its hash, the same bytes `ar node register` signs), POSTs them to
 * /api/v1/nodes/join and stores the node id the hub answers with (store meta node_id). From then on the node's signed
 * heartbeat (main.ts, every 60 s) uses that id.
 *
 * Idempotent: a data dir that already has a node id is never joined again (the token is not even sent), so a restart with
 * JOIN_TOKEN still in the environment is harmless. If the answer is lost after the hub spent the token, running the join
 * again with the same token and keys returns the same node (the hub checks the key).
 */

export const JOIN_PATH = "/api/v1/nodes/join";
export const JOIN_TOKEN = /^arj_[A-Za-z0-9_-]{43}$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/** The text the node signs to join (apps/api network/nodes.ts nodeSignerMessage: the token takes the place of the setup code). */
export const joinMessage = (token: string, publicKey: string) => `agentregistry node signer\ncode:${createHash("sha256").update(token).digest("hex")}\ned25519:${publicKey}`;

export class JoinError extends Error {}

/**
 * The join token from the environment: JOIN_TOKEN, or its alias AR_JOIN_TOKEN (the name the run-a-node guide shows for
 * `AR_JOIN_TOKEN=... docker compose up -d`). Both set to different values is refused, never a silent pick; the message
 * names the variables, never a value. Undefined when neither is set (or both are blank).
 */
export function joinTokenFromEnv(env: Record<string, string | undefined>): string | undefined {
  const a = env.JOIN_TOKEN?.trim() || undefined;
  const b = env.AR_JOIN_TOKEN?.trim() || undefined;
  if (a !== undefined && b !== undefined && a !== b) throw new JoinError("JOIN_TOKEN and AR_JOIN_TOKEN are both set with different values: set only one");
  return a ?? b;
}

export interface JoinOptions {
  dir: string;
  passphrase: string | undefined;
  /** the hub's API address (API_URL) */
  hub: string;
  token: string;
  /** where clients reach this node (https; http only where the hub allows it) */
  endpoint: string;
  label: string;
  /** the container image version to report (default: NODE_IMAGE_VERSION of the process, else the software version) */
  imageVersion?: string;
  fetch?: typeof fetch;
  log?: Pick<Logger, "warn">;
}

export type JoinOutcome = { nodeId: string; already: boolean; signerAddress?: string; label?: string };

export async function joinHub(o: JoinOptions): Promise<JoinOutcome> {
  if (!JOIN_TOKEN.test(o.token)) throw new JoinError("the join token must look like arj_ followed by 43 characters (copy it from the console)");
  if (o.label.trim() === "") throw new JoinError("a label is required (a short name for this node)");
  mkdirSync(o.dir, { recursive: true, mode: 0o700 });
  const store = openStore(o.dir);
  try {
    const have = store.getMeta("node_id");
    if (have) return { nodeId: have, already: true };
  } finally {
    store.close();
  }
  const haveKeys = existsSync(join(o.dir, KEY_FILES.ed25519)) && existsSync(join(o.dir, KEY_FILES.signer));
  if (!haveKeys) createKeys(o.dir, o.passphrase);
  const keys = loadKeys(o.dir, o.passphrase, o.log);
  const message = joinMessage(o.token, keys.ed25519.publicKey);
  const body = {
    token: o.token,
    publicKey: keys.ed25519.publicKey,
    version: NODE_VERSION,
    protocolVersion: NODE_PROTOCOL_VERSION,
    imageVersion: o.imageVersion ?? nodeImageVersion(),
    endpoint: o.endpoint,
    label: o.label,
    ed25519Proof: sign(null, Buffer.from(message, "utf8"), keys.ed25519.privateKey).toString("base64url"),
    signerAddress: keys.signer.address,
    signerProof: await keys.signer.account.signMessage({ message }),
  };
  const doFetch = o.fetch ?? fetch;
  let res: Response;
  try {
    res = await doFetch(requestTarget(o.hub, JOIN_PATH).url, {
      method: "POST", headers: { "content-type": "application/json", accept: "application/json" }, body: JSON.stringify(body), redirect: "manual", signal: AbortSignal.timeout(30_000),
    });
  } catch {
    throw new JoinError("the hub could not be reached; check the hub address and the network");
  }
  let json: { nodeId?: unknown; label?: unknown; error?: unknown; message?: unknown } = {};
  try {
    json = JSON.parse(new TextDecoder().decode(await readCapped(res, 1024 * 1024))) ?? {};
  } catch {
    /* not JSON */
  }
  if (res.status >= 300 && res.status < 400) throw new JoinError("the hub answered with a redirect; check the hub address");
  if (!res.ok) {
    const reason = typeof json.error === "string" ? json.error : `http_${res.status}`;
    throw new JoinError(`join refused (${reason}): ${typeof json.message === "string" ? json.message : `the hub answered ${res.status}`}`);
  }
  if (typeof json.nodeId !== "string" || !UUID.test(json.nodeId)) throw new JoinError("the hub's answer holds no node id");
  const after = openStore(o.dir);
  try {
    after.setMeta("key_version", "1");
    after.setMeta("node_id", json.nodeId);
    after.setMeta("joined_via", "token");
  } finally {
    after.close();
  }
  // MVP A3: the hub made the node's registry at join; its credentials come over the node-signed request. Best effort: `ar agent`
  // and `ar serve` ask again when this one could not reach the hub.
  try {
    await fetchRegistry({ dir: o.dir, apiUrl: o.hub, nodeId: json.nodeId, ed25519: keys.ed25519.privateKey, ...(o.fetch ? { fetch: o.fetch } : {}) });
  } catch {
    o.log?.warn({}, "join: the node's registry credentials could not be fetched yet; they are fetched again when the node starts or an agent is added");
  }
  return { nodeId: json.nodeId, already: false, signerAddress: keys.signer.address, ...(typeof json.label === "string" ? { label: json.label } : {}) };
}
