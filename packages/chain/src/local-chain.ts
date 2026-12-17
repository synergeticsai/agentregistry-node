import { spawn } from "node:child_process";
import type { ChildProcess, SpawnOptions } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { createConnection, createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { readFileSync } from "node:fs";
import { createPublicClient, createWalletClient, defineChain, http, toHex } from "viem";
import type { Address, Hex } from "viem";
import { mnemonicToAccount, privateKeyToAccount } from "viem/accounts";
import { AccessManagerAbi } from "./abis.ts";
import { loadDeployment } from "./addresses.ts";
import type { Deployment } from "./addresses.ts";

/**
 * Hardhat's well-known development mnemonic. The derived keys are PUBLIC test keys: they are published in every
 * Hardhat/Anvil README and must never hold real funds. LOCAL / SANDBOX USE ONLY.
 */
const HARDHAT_MNEMONIC = "test test test test test test test test test test test junk";
const PARAMS_ROLE = 2n;
const GUARDIAN_ROLE = 3n;
/**
 * SGTX chains: the P7 roles the local governance account (#4) also gets, so tests and the local executor can act as the
 * Timelock / Safes do on a public chain: TOKEN_SYSTEM 7, PAYOUT_ADMIN 8, TGE_UNLOCK 9, PRICE 10, COUNCIL 11, STAKE_ASSIST 12.
 */
const P7_GOVERNANCE_ROLES = [7n, 8n, 9n, 10n, 11n, 12n] as const;
const SMARTCONTRACTS_DIR = join(import.meta.dirname, "..", "..", "..", "smartcontracts");
const IS_WINDOWS = process.platform === "win32";
/**
 * How long startLocalChain waits for the spawned node to answer eth_chainId, unless the caller passes `readyTimeoutMs` or
 * LOCAL_CHAIN_READY_TIMEOUT_MS is set. A cold start under a full serial suite (Windows, npx + compile) has taken > 120 s.
 */
const DEFAULT_READY_TIMEOUT_MS = 240_000;

/** The ready wait: `readyTimeoutMs`, else a positive integer LOCAL_CHAIN_READY_TIMEOUT_MS, else the default. */
export function localChainReadyTimeoutMs(readyTimeoutMs?: number, env: NodeJS.ProcessEnv = process.env): number {
  if (readyTimeoutMs !== undefined) return readyTimeoutMs;
  const raw = env.LOCAL_CHAIN_READY_TIMEOUT_MS?.trim();
  if (raw && /^[1-9]\d*$/.test(raw)) return Number(raw);
  return DEFAULT_READY_TIMEOUT_MS;
}

function hardhatKey(index: number): Hex {
  const k = mnemonicToAccount(HARDHAT_MNEMONIC, { addressIndex: index }).getHdKey().privateKey;
  if (!k) throw new Error("hd key derivation failed");
  return toHex(k);
}

export interface LocalChain {
  rpcUrl: string;
  deployment: Deployment;
  /**
   * Private keys (public Hardhat test keys, accounts #0..#5). `governance` holds PARAMS + GUARDIAN: local only.
   * `attestRelayer` (#5) holds no role: it is a funded account that submits delegated EAS requests (worker ATTEST_RELAYER_KEY).
   */
  accounts: { deployer: Hex; anchorPoster: Hex; distributor: Hex; rootController: Hex; governance: Hex; attestRelayer: Hex };
  /** `stakeToken: "sgtx"` chains only (P7): the hot keys and the Safe stand-ins (funded EOAs, PUBLIC test keys #20..#29) */
  p7?: LocalP7Accounts;
  stop(): Promise<void>;
}

/**
 * The P7 accounts of a local SGTX chain (S6 reserved Hardhat accounts #20..#29). The Safes are plain funded EOAs here:
 * the treasury is the deployer (#0), which ran the genesis batch; `communitySafe` ran the Community batch and holds the
 * sponsor float + reserve. `settlementPoster` holds SETTLEMENT, `emissionsReleaser` EMISSIONS; the governance account
 * (#4) holds PARAMS, GUARDIAN and the P7 roles TOKEN_SYSTEM, PAYOUT_ADMIN, TGE_UNLOCK, PRICE, COUNCIL, STAKE_ASSIST.
 */
export interface LocalP7Accounts {
  settlementPoster: Hex;
  emissionsReleaser: Hex;
  communitySafe: Hex;
  foundationSafe: Hex;
  liquiditySafe: Hex;
  publicSaleSafe: Hex;
  operatorC: Hex;
  operatorD: Hex;
  delegator: Hex;
  keeper: Hex;
}

/** Keys #20..#29 as LocalP7Accounts (deterministic; no chain needed). */
export function localP7Accounts(): LocalP7Accounts {
  const k = (i: number) => hardhatKey(20 + i);
  return {
    settlementPoster: k(0), emissionsReleaser: k(1), communitySafe: k(2), foundationSafe: k(3), liquiditySafe: k(4),
    publicSaleSafe: k(5), operatorC: k(6), operatorD: k(7), delegator: k(8), keeper: k(9),
  };
}

function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = createServer();
    srv.once("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const { port } = srv.address() as { port: number };
      srv.close(() => resolve(port));
    });
  });
}

function portOpen(port: number): Promise<boolean> {
  return new Promise((resolve) => {
    const s = createConnection({ port, host: "127.0.0.1" });
    s.once("connect", () => {
      s.destroy();
      resolve(true);
    });
    s.once("error", () => resolve(false));
  });
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

async function waitFor(check: () => Promise<boolean>, timeoutMs: number, what: string): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (await check()) return;
    await sleep(250);
  }
  throw new Error(`timed out after ${timeoutMs}ms waiting for ${what}`);
}

async function chainIdAnswers(rpcUrl: string): Promise<boolean> {
  try {
    const res = await fetch(rpcUrl, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_chainId", params: [] }),
      signal: AbortSignal.timeout(2_000),
    });
    const j = (await res.json()) as { result?: string };
    return typeof j.result === "string";
  } catch {
    return false;
  }
}

function killTree(child: ChildProcess): void {
  if (child.pid === undefined) return;
  if (IS_WINDOWS) {
    spawn("taskkill", ["/pid", String(child.pid), "/T", "/F"], { stdio: "ignore", windowsHide: true });
    return;
  }
  try {
    process.kill(-child.pid, "SIGKILL");
  } catch {
    child.kill("SIGKILL");
  }
}

function spawnHardhat(args: string[], env: NodeJS.ProcessEnv): ChildProcess {
  const opts: SpawnOptions = {
    cwd: SMARTCONTRACTS_DIR,
    env,
    shell: IS_WINDOWS,
    detached: !IS_WINDOWS,
    windowsHide: true,
    stdio: ["ignore", "pipe", "pipe"],
  };
  // Windows needs a shell for npx.cmd; args are static tokens/numbers, so one command string is safe there.
  return IS_WINDOWS ? spawn(["npx", "hardhat", ...args].join(" "), opts) : spawn("npx", ["hardhat", ...args], opts);
}

function runDeploy(env: NodeJS.ProcessEnv): Promise<void> {
  return new Promise((resolve, reject) => {
    const child = spawnHardhat(["run", "scripts/deploy.ts", "--network", "localhost"], env);
    let out = "";
    const onData = (b: Buffer) => {
      out += b.toString();
      if (out.length > 20_000) out = out.slice(-20_000);
    };
    child.stdout?.on("data", onData);
    child.stderr?.on("data", onData);
    const timer = setTimeout(() => {
      killTree(child);
      reject(new Error(`deploy timed out\n${out}`));
    }, 120_000);
    child.once("error", (e) => {
      clearTimeout(timer);
      reject(e);
    });
    child.once("exit", (code) => {
      clearTimeout(timer);
      if (code === 0) resolve();
      else reject(new Error(`deploy exited with code ${code}\n${out}`));
    });
  });
}

/** The deploy env of a local SGTX chain: STAKE_TOKEN=sgtx with the P7 accounts (addresses only). */
function p7DeployEnv(p7: LocalP7Accounts): NodeJS.ProcessEnv {
  const a = (k: Hex) => privateKeyToAccount(k).address;
  return {
    STAKE_TOKEN: "sgtx",
    SETTLEMENT_POSTER: a(p7.settlementPoster),
    EMISSIONS_RELEASER: a(p7.emissionsReleaser),
    COMMUNITY_SAFE: a(p7.communitySafe),
    FOUNDATION_SAFE: a(p7.foundationSafe),
    LIQUIDITY_SAFE: a(p7.liquiditySafe),
    PUBLIC_SALE_SAFE: a(p7.publicSaleSafe),
  };
}

/**
 * Spawns a private Hardhat node on a free port, deploys the P1 contracts to it and grants PARAMS + GUARDIAN to
 * Hardhat account #4. `profile: "testnet"` (MVP A5): the deploy's testnet profile, TestSGTX (1,000,000 tSGTX minted to the
 * deployer, owner the deployer) is the OperatorStaking stake token with a 1,000 tSGTX minimum. `stakeToken: "sgtx"` (P7b-1):
 * the real SGTX economics (STAKE_TOKEN=sgtx, every P7 contract, V2 upgrades), the genesis and Community batches already run,
 * and the P7 accounts in `p7` (localP7Accounts). LOCAL / SANDBOX ONLY: never points at (or kills) anything but the node it started.
 */
export async function startLocalChain(o: { port?: number; profile?: "testnet"; stakeToken?: "sgtx"; readyTimeoutMs?: number } = {}): Promise<LocalChain> {
  if (o.profile && o.stakeToken) throw new Error("startLocalChain: profile testnet (TestSGTX) and stakeToken sgtx exclude each other");
  const port = o.port ?? (await freePort());
  const rpcUrl = `http://127.0.0.1:${port}`;
  const keys = [0, 1, 2, 3, 4, 5].map(hardhatKey);
  const [deployer, anchorPoster, distributor, rootController, governance, attestRelayer] = keys as [Hex, Hex, Hex, Hex, Hex, Hex];
  const addr = (k: Hex) => privateKeyToAccount(k).address;
  const outDir = mkdtempSync(join(tmpdir(), "ar-chain-"));
  const p7 = o.stakeToken === "sgtx" ? localP7Accounts() : undefined;

  const node = spawnHardhat(["node", "--port", String(port)], process.env);
  let nodeLog = "";
  node.stdout?.on("data", (b: Buffer) => (nodeLog = (nodeLog + b.toString()).slice(-5_000)));
  node.stderr?.on("data", (b: Buffer) => (nodeLog = (nodeLog + b.toString()).slice(-5_000)));
  let exited = false;
  node.once("exit", () => {
    exited = true;
  });

  let stopped: Promise<void> | undefined;
  const stop = (): Promise<void> => {
    stopped ??= (async () => {
      killTree(node);
      await waitFor(async () => !(await portOpen(port)), 30_000, `port ${port} to free`);
      rmSync(outDir, { recursive: true, force: true });
    })();
    return stopped;
  };

  try {
    // A cold start (first compile, slow CI disk) can take well over a minute; on timeout the node's own log is attached.
    await waitFor(
      async () => {
        if (exited) throw new Error(`hardhat node exited early\n${nodeLog}`);
        return chainIdAnswers(rpcUrl);
      },
      localChainReadyTimeoutMs(o.readyTimeoutMs),
      "hardhat node eth_chainId",
    ).catch((e: unknown) => {
      if (e instanceof Error && e.message.startsWith("timed out")) throw new Error(`${e.message}\nhardhat node log (last 5 000 chars):\n${nodeLog}`);
      throw e;
    });

    await runDeploy({
      ...process.env,
      LOCAL_RPC_URL: rpcUrl,
      DEPLOY_OUT_DIR: outDir,
      ANCHOR_POSTER: addr(anchorPoster),
      DISTRIBUTOR: addr(distributor),
      ROOT_CONTROLLER: addr(rootController),
      // MVP A5: `profile: "testnet"` deploys the TEST-ONLY TestSGTX as the stake token (minted to the deployer)
      DEPLOY_PROFILE: o.profile ?? "",
      // P7: the real SGTX economics (Safes are funded EOAs here, #20..#29)
      ...(o.stakeToken === "sgtx" ? p7DeployEnv(p7!) : { STAKE_TOKEN: "" }),
    });
    const deployment = loadDeployment({ file: join(outDir, "31337.json") });

    // Local deploy keeps the deployer as ADMIN, so it can grant governance roles directly (delay 0).
    const chain = defineChain({
      id: deployment.chainId,
      name: "local",
      nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 },
      rpcUrls: { default: { http: [rpcUrl] } },
    });
    const wallet = createWalletClient({ account: privateKeyToAccount(deployer), chain, transport: http(rpcUrl) });
    for (const role of [PARAMS_ROLE, GUARDIAN_ROLE]) {
      await wallet.writeContract({
        address: deployment.contracts.AccessManager.address,
        abi: AccessManagerAbi,
        functionName: "grantRole",
        args: [role, addr(governance), 0],
      });
    }

    if (p7) {
      const roleTx = async (role: bigint) => {
        const h = await wallet.writeContract({ address: deployment.contracts.AccessManager.address, abi: AccessManagerAbi, functionName: "grantRole", args: [role, addr(governance), 0] });
        await pub.waitForTransactionReceipt({ hash: h });
      };
      const pub = createPublicClient({ chain, transport: http(rpcUrl) });
      for (const role of P7_GOVERNANCE_ROLES) await roleTx(role);
      for (const key of Object.values(p7)) {
        await pub.request({ method: "hardhat_setBalance", params: [addr(key), toHex(10n ** 21n)] } as never);
      }
      // the genesis batch (treasury = the deployer here) and the Community Safe's batch, as the Safes would send them
      const raw = JSON.parse(readFileSync(join(outDir, "31337.json"), "utf8")) as { genesisBatch?: { target: Address; data: Hex }[]; communityBatch?: { target: Address; data: Hex }[] };
      const community = createWalletClient({ account: privateKeyToAccount(p7.communitySafe), chain, transport: http(rpcUrl) });
      for (const [w, calls] of [[wallet, raw.genesisBatch ?? []], [community, raw.communityBatch ?? []]] as const) {
        for (const c of calls) {
          const h = await w.sendTransaction({ to: c.target, data: c.data });
          const r = await pub.waitForTransactionReceipt({ hash: h });
          if (r.status !== "success") throw new Error(`local SGTX genesis call to ${c.target} reverted`);
        }
      }
    }

    return {
      rpcUrl,
      deployment,
      accounts: { deployer, anchorPoster, distributor, rootController, governance, attestRelayer },
      ...(p7 ? { p7 } : {}),
      stop,
    };
  } catch (e) {
    await stop().catch(() => undefined);
    throw e;
  }
}
