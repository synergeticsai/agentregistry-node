import { closeSync, existsSync, fsyncSync, linkSync, mkdirSync, openSync, readFileSync, unlinkSync, writeSync } from "node:fs";
import { join } from "node:path";
import { randomBytes } from "node:crypto";
import { BaseError, HttpRequestError, TimeoutError, getAddress, isAddress, isHex, type Address, type Hex, type PublicClient } from "viem";
import { z } from "zod";
import { ApiError, apiBase, readCapped } from "./api-client.js";

/**
 * The network's contracts as this node trusts them (P4 Task 9A, SECURITY-CRITICAL): pinned trust-on-first-use.
 *
 *  1. DEPLOYMENT_FILE set (`o.deploymentFile`): that file is the deployment (the deploy output's full format, or a pinned
 *     file); nothing is fetched or written.
 *  2. Else DATA_DIR/deployment.json exists: it is the deployment. The API is never asked again, so a later change of the
 *     API's answer cannot move a pinned node (re-pinning is an operator action: delete the file).
 *  3. Else (first start): GET {API_URL}/api/v1/network/deployment (Task 6), validated, checked on chain (below), then
 *     written to DATA_DIR/deployment.json (mode 0600, create-only).
 * In every case the deployment is checked on chain before it is returned, so a tampered or stale file is refused too
 * (checkDeploymentOnChain):
 *  - its chainId equals the client's chain id and the RPC's eth_chainId;
 *  - RootAnchor.directory() == RegistryDirectory, FaultVerifier.anchor() == RootAnchor, FaultVerifier.staking() == OperatorStaking
 *    (the plan's three links);
 *  - and the rest of the deploy wiring, so USDC and WorkPool are not taken on trust: OperatorStaking.token(),
 *    FaultVerifier.bondToken() and WorkPool.token() == USDC; RegistryDirectory, OperatorStaking, FaultVerifier and WorkPool
 *    have RootAnchor's authority() (one AccessManager);
 *  - the deployment's rootRegistryId is RegistryDirectory.rootId() and that registry isActive() (P4 Task 10; the id is
 *    otherwise taken from the API at the first pin).
 * Any failure throws DeploymentError and nothing is pinned. Reads use `latest` (immutable wiring, not membership).
 * API_URL is platform config: plain fetch with a timeout (not safeFetch).
 */

export const DEPLOYMENT_FILE_NAME = "deployment.json";
/** the deployment answer is a few hundred bytes */
const MAX_ANSWER_BYTES = 64 * 1024;

const CONTRACTS = ["RootAnchor", "RegistryDirectory", "OperatorStaking", "FaultVerifier", "WorkPool", "USDC"] as const;
type ContractName = (typeof CONTRACTS)[number];

export interface PinnedDeployment {
  chainId: number;
  /**
   * MVP A5: `TestSGTX` only in a testnet-profile deployment: then it, not USDC, is OperatorStaking.token().
   * P7: `SGTX` only in an SGTX-pool deployment: then it is OperatorStaking.token() and WorkPool.token(). Never both.
   */
  contracts: Record<ContractName, Address> & { TestSGTX?: Address; SGTX?: Address };
  rootRegistryId: Hex;
}

export class DeploymentError extends Error {
  constructor(readonly code: "invalid" | "unavailable" | "wrong_chain" | "inconsistent", message: string) {
    super(message);
    this.name = "DeploymentError";
  }
}

const address = z.string().refine((v) => isAddress(v, { strict: false }), "not an address").transform((v) => getAddress(v));
/** a contract entry: an address (API / pinned shape) or { address } (the deploy output's shape) */
const entry = z.union([address, z.object({ address }).transform((e) => e.address)]);
const schema = z.object({
  chainId: z.number().int().positive().max(2 ** 53 - 1),
  contracts: z.object({ ...(Object.fromEntries(CONTRACTS.map((n) => [n, entry])) as Record<ContractName, typeof entry>), TestSGTX: entry.optional(), SGTX: entry.optional() })
    .refine((c) => c.TestSGTX === undefined || c.SGTX === undefined, { message: "names both the TEST-ONLY TestSGTX and the real SGTX", path: ["SGTX"] }),
  rootRegistryId: z.string().refine((v) => isHex(v, { strict: true }) && v.length === 66, "not a bytes32").transform((v) => v.toLowerCase() as Hex),
});

function parse(raw: unknown, source: string): PinnedDeployment {
  const r = schema.safeParse(raw);
  if (!r.success) throw new DeploymentError("invalid", `the deployment from ${source} is invalid: ${r.error.issues.map((i) => `${i.path.join(".")} ${i.message}`).join("; ")}`);
  const c = r.data.contracts;
  return {
    chainId: r.data.chainId,
    contracts: {
      RootAnchor: c.RootAnchor, RegistryDirectory: c.RegistryDirectory, OperatorStaking: c.OperatorStaking, FaultVerifier: c.FaultVerifier, WorkPool: c.WorkPool, USDC: c.USDC,
      ...(c.TestSGTX ? { TestSGTX: c.TestSGTX } : {}),
      ...(c.SGTX ? { SGTX: c.SGTX } : {}),
    },
    rootRegistryId: r.data.rootRegistryId,
  };
}

function readFile(path: string): PinnedDeployment {
  let raw: unknown;
  try {
    raw = JSON.parse(readFileSync(path, "utf8"));
  } catch {
    throw new DeploymentError("invalid", `the deployment file ${path} cannot be read as JSON`);
  }
  return parse(raw, path);
}

/**
 * The deployment this node runs on, read locally (no chain check, no API): DEPLOYMENT_FILE when given, else the pinned
 * DATA_DIR/deployment.json; null when neither exists yet. `ar journal export|import` (Task 15B) take the journal's network
 * (chain id, FaultVerifier) from it.
 */
export function localDeployment(dir: string, deploymentFile?: string): PinnedDeployment | null {
  if (deploymentFile) return readFile(deploymentFile);
  const pinned = join(dir, DEPLOYMENT_FILE_NAME);
  return existsSync(pinned) ? readFile(pinned) : null;
}

async function fetchFromApi(apiUrl: string, doFetch: typeof fetch, timeoutMs: number): Promise<PinnedDeployment> {
  const { origin, basePath } = apiBase(apiUrl);
  const url = `${origin}${basePath}/api/v1/network/deployment`;
  let res: Response;
  let body: string;
  try {
    res = await doFetch(url, { headers: { accept: "application/json" }, redirect: "error", signal: AbortSignal.timeout(timeoutMs) });
    body = new TextDecoder().decode(await readCapped(res, MAX_ANSWER_BYTES));
  } catch (err) {
    if (err instanceof ApiError && err.code === "response_too_large") throw new DeploymentError("invalid", "the API's deployment answer is too large");
    throw new DeploymentError("unavailable", `the API at ${origin} did not answer GET /api/v1/network/deployment (within ${timeoutMs} ms)`);
  }
  if (!res.ok) throw new DeploymentError("unavailable", `the API answered ${res.status} to GET /api/v1/network/deployment`);
  let raw: unknown;
  try {
    raw = JSON.parse(body);
  } catch {
    throw new DeploymentError("invalid", "the API's deployment answer is not JSON");
  }
  return parse(raw, "the API");
}

/** Checks that the deployment's contracts are wired to each other on the client's chain. Throws DeploymentError. */
export async function checkDeploymentOnChain(d: PinnedDeployment, publicClient: PublicClient): Promise<void> {
  // MVP A9 (A5 review M3): the TEST-ONLY TestSGTX is never a stake token on Ethereum or Base mainnet, whatever the file or the API says
  if (d.contracts.TestSGTX && (d.chainId === 1 || d.chainId === 8453)) throw new DeploymentError("invalid", `the deployment names the TEST-ONLY TestSGTX on chain ${d.chainId} (a mainnet): refusing it`);
  const clientChain = publicClient.chain?.id;
  if (clientChain !== undefined && clientChain !== d.chainId) throw new DeploymentError("wrong_chain", `the deployment is on chain ${d.chainId}, the node's chain is ${clientChain}`);
  let rpcChain: number;
  try {
    rpcChain = await publicClient.getChainId();
  } catch {
    throw new DeploymentError("unavailable", "the chain RPC did not answer eth_chainId");
  }
  if (rpcChain !== d.chainId) throw new DeploymentError("wrong_chain", `the deployment is on chain ${d.chainId}, the RPC serves chain ${rpcChain}`);

  /** `contract.fn()` (a zero-argument view returning an address) at the deployment's address of `contract` */
  const read = async (contract: ContractName, fn: AddressView): Promise<Address> => {
    try {
      return getAddress(await publicClient.readContract({ address: d.contracts[contract], abi: ADDRESS_VIEWS, functionName: fn }));
    } catch (err) {
      const transport = err instanceof BaseError && err.walk((e) => e instanceof HttpRequestError || e instanceof TimeoutError) !== null;
      if (transport) throw new DeploymentError("unavailable", `the chain RPC did not answer ${contract}.${fn}()`);
      throw new DeploymentError("inconsistent", `${contract}.${fn}() cannot be read at ${d.contracts[contract]}: not the ${contract} contract`);
    }
  };
  const expect = async (contract: ContractName, fn: AddressView, want: Address, wantName: string) => {
    const got = await read(contract, fn);
    if (got !== want) throw new DeploymentError("inconsistent", `${contract}.${fn}() is ${got}, not the deployment's ${wantName} ${want}: refusing an inconsistent deployment`);
  };
  // the three links the plan requires
  await expect("RootAnchor", "directory", d.contracts.RegistryDirectory, "RegistryDirectory");
  await expect("FaultVerifier", "anchor", d.contracts.RootAnchor, "RootAnchor");
  await expect("FaultVerifier", "staking", d.contracts.OperatorStaking, "OperatorStaking");
  // and the rest of the deploy wiring (smartcontracts/scripts/lib/deploy-system.ts), so USDC and WorkPool are not taken
  // on trust either: every token is the deployment's USDC, every contract answers to the same AccessManager
  // MVP A5: a testnet-profile deployment stakes its TEST-ONLY TestSGTX (still checked on chain, never taken on trust)
  // P7: an SGTX-pool deployment stakes and pays the real SGTX; its challenge bond is USDC (default) or SGTX (BOND_TOKEN)
  if (d.contracts.SGTX) {
    await expect("OperatorStaking", "token", d.contracts.SGTX, "SGTX");
    await expect("WorkPool", "token", d.contracts.SGTX, "SGTX");
    const bond = await read("FaultVerifier", "bondToken");
    if (bond !== d.contracts.USDC && bond !== d.contracts.SGTX) throw new DeploymentError("inconsistent", `FaultVerifier.bondToken() is ${bond}, neither the deployment's USDC ${d.contracts.USDC} nor its SGTX ${d.contracts.SGTX}: refusing an inconsistent deployment`);
  } else {
    if (d.contracts.TestSGTX) await expect("OperatorStaking", "token", d.contracts.TestSGTX, "TestSGTX");
    else await expect("OperatorStaking", "token", d.contracts.USDC, "USDC");
    await expect("FaultVerifier", "bondToken", d.contracts.USDC, "USDC");
    await expect("WorkPool", "token", d.contracts.USDC, "USDC");
  }
  const authority = await read("RootAnchor", "authority");
  for (const c of ["RegistryDirectory", "OperatorStaking", "FaultVerifier", "WorkPool"] as const) await expect(c, "authority", authority, "AccessManager (RootAnchor.authority())");
  // the root registry the node anchors its trust in is the directory's root, and active
  const view = async <T>(fn: "rootId" | "isActive", args: readonly unknown[]): Promise<T> => {
    try {
      return (await publicClient.readContract({ address: d.contracts.RegistryDirectory, abi: ROOT_VIEWS, functionName: fn, args } as never)) as T;
    } catch (err) {
      const transport = err instanceof BaseError && err.walk((e) => e instanceof HttpRequestError || e instanceof TimeoutError) !== null;
      if (transport) throw new DeploymentError("unavailable", `the chain RPC did not answer RegistryDirectory.${fn}()`);
      throw new DeploymentError("inconsistent", `RegistryDirectory.${fn}() cannot be read at ${d.contracts.RegistryDirectory}: not the RegistryDirectory contract`);
    }
  };
  const rootId = (await view<string>("rootId", [])).toLowerCase();
  if (rootId !== d.rootRegistryId) throw new DeploymentError("inconsistent", `RegistryDirectory.rootId() is ${rootId}, not the deployment's rootRegistryId ${d.rootRegistryId}: refusing an inconsistent deployment`);
  if ((await view<boolean>("isActive", [d.rootRegistryId])) !== true) throw new DeploymentError("inconsistent", `the root registry ${d.rootRegistryId} is not active in RegistryDirectory`);
}

const ROOT_VIEWS = [
  { type: "function", name: "rootId", stateMutability: "view", inputs: [], outputs: [{ name: "", type: "bytes32" }] },
  { type: "function", name: "isActive", stateMutability: "view", inputs: [{ name: "id", type: "bytes32" }], outputs: [{ name: "", type: "bool" }] },
] as const;

type AddressView = "directory" | "anchor" | "staking" | "token" | "bondToken" | "authority";
const ADDRESS_VIEWS = (["directory", "anchor", "staking", "token", "bondToken", "authority"] as const).map((name) => ({
  type: "function", name, stateMutability: "view", inputs: [], outputs: [{ name: "", type: "address" }],
} as const));

/** Writes the pinned deployment create-only (mode 0600, fsynced); an existing file is never replaced. */
function writePinned(dir: string, d: PinnedDeployment) {
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const target = join(dir, DEPLOYMENT_FILE_NAME);
  const tmp = join(dir, `.${DEPLOYMENT_FILE_NAME}.${randomBytes(6).toString("hex")}.tmp`);
  const fd = openSync(tmp, "wx", 0o600);
  try {
    writeSync(fd, `${JSON.stringify(d, null, 2)}\n`);
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
  try {
    linkSync(tmp, target);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "EEXIST") throw new DeploymentError("invalid", `${target} appeared while pinning: start the node again`);
    throw err;
  } finally {
    try {
      unlinkSync(tmp);
    } catch {
      /* gone */
    }
  }
}

export async function pinDeployment(
  dir: string,
  apiUrl: string,
  publicClient: PublicClient,
  o: { deploymentFile?: string | undefined; fetch?: typeof fetch; timeoutMs?: number } = {},
): Promise<PinnedDeployment> {
  if (o.deploymentFile) {
    const d = readFile(o.deploymentFile);
    await checkDeploymentOnChain(d, publicClient);
    return d;
  }
  const pinned = join(dir, DEPLOYMENT_FILE_NAME);
  if (existsSync(pinned)) {
    const d = readFile(pinned);
    await checkDeploymentOnChain(d, publicClient);
    return d;
  }
  const d = await fetchFromApi(apiUrl, o.fetch ?? fetch, o.timeoutMs ?? 15_000);
  await checkDeploymentOnChain(d, publicClient);
  writePinned(dir, d);
  return d;
}
