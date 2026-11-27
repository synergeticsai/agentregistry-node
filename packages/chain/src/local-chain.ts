import { spawn } from "node:child_process";
import type { ChildProcess, SpawnOptions } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { createConnection, createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createWalletClient, defineChain, http, toHex } from "viem";
import type { Hex } from "viem";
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
  stop(): Promise<void>;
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

/**
 * Spawns a private Hardhat node on a free port, deploys the P1 contracts to it and grants PARAMS + GUARDIAN to
 * Hardhat account #4. `profile: "testnet"` (MVP A5): the deploy's testnet profile, TestSGTX (1,000,000 tSGTX minted to the
 * deployer, owner the deployer) is the OperatorStaking stake token with a 1,000 tSGTX minimum. LOCAL / SANDBOX ONLY: never points at (or kills) anything but the node it started.
 */
export async function startLocalChain(o: { port?: number; profile?: "testnet"; readyTimeoutMs?: number } = {}): Promise<LocalChain> {
  const port = o.port ?? (await freePort());
  const rpcUrl = `http://127.0.0.1:${port}`;
  const keys = [0, 1, 2, 3, 4, 5].map(hardhatKey);
  const [deployer, anchorPoster, distributor, rootController, governance, attestRelayer] = keys as [Hex, Hex, Hex, Hex, Hex, Hex];
  const addr = (k: Hex) => privateKeyToAccount(k).address;
  const outDir = mkdtempSync(join(tmpdir(), "ar-chain-"));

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

    return {
      rpcUrl,
      deployment,
      accounts: { deployer, anchorPoster, distributor, rootController, governance, attestRelayer },
      stop,
    };
  } catch (e) {
    await stop().catch(() => undefined);
    throw e;
  }
}
