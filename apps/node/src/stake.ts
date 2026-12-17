import { readFileSync } from "node:fs";
import { createPublicClient, createWalletClient, defineChain, encodeFunctionData, erc20Abi, formatUnits, getAddress, http, parseUnits, type Address, type Hex, type PublicClient } from "viem";
import { OperatorStakingAbi, parsePrivateKeySafe } from "@ar/chain";

/**
 * MVP A5: `ar node stake` stakes the open testnet's fixed minimum of test SGTX (tSGTX) into OperatorStaking as a resolver,
 * from the OPERATOR's own wallet (the wallet linked to the node in the console with SIWE; never the node's signer key).
 * The hub's stake sync (worker `mvp-stake`) then shows the node staked, and active while it is online. Given the node's
 * signer address (its DATA_DIR keys), it also binds that signer to the operator (OperatorStaking.registerSigner, after the
 * stake: the contract takes a signer only from a staked operator): until it is bound the node serves no signed answers.
 *
 * TESTNET ONLY: Base Sepolia (84532) or the local chain (31337); mainnet (8453, 1) and anything else is refused before the
 * RPC is touched, and the RPC must serve CHAIN_ID. Only a stake token whose symbol is tSGTX is staked.
 *
 * Key: OPERATOR_KEY (0x + 64 hex) or OPERATOR_KEY_FILE (a file holding it), parsed so a bad key is never printed. Dry run
 * by default: prints the transactions (approve when the allowance is short, then stake); --yes sends them.
 */
export const STAKE_CHAIN_IDS: readonly number[] = [84532, 31337];
const RESOLVER = 1;

export class StakeError extends Error {}

export interface StakeTx { to: Address; data: Hex; description: string }
export interface StakePlan {
  chainId: number; operator: Address; staking: Address; token: Address; decimals: number;
  minimum: bigint; staked: bigint; balance: bigint; allowance: bigint; amount: bigint;
  /** the node's signer and whether it is already bound to this operator; null when no signer was given */
  signer: { address: Address; bound: boolean } | null;
  txs: StakeTx[];
}

/** Why `ar node stake` must not run on `chainId`, or null. */
export function stakeChainError(chainId: number | undefined): string | null {
  if (chainId === undefined) return "CHAIN_ID is not set";
  if (chainId === 8453 || chainId === 1) return `refusing to stake on chain ${chainId}: mainnet (ar node stake is for the open testnet's test SGTX only)`;
  if (!STAKE_CHAIN_IDS.includes(chainId)) return `refusing to stake on chain ${chainId}: only Base Sepolia (84532) or the local chain (31337)`;
  return null;
}

/** The operator key from OPERATOR_KEY or OPERATOR_KEY_FILE (never echoed). */
export function operatorKey(env: Record<string, string | undefined>): Hex {
  const inline = env.OPERATOR_KEY?.trim();
  const file = env.OPERATOR_KEY_FILE?.trim();
  if (inline && file) throw new StakeError("set OPERATOR_KEY or OPERATOR_KEY_FILE, not both");
  let raw: string;
  if (inline) raw = inline;
  else if (file) {
    try { raw = readFileSync(file, "utf8").trim(); } catch { throw new StakeError(`OPERATOR_KEY_FILE ${file} cannot be read`); }
  } else throw new StakeError("OPERATOR_KEY or OPERATOR_KEY_FILE is required (the operator wallet's key: the wallet you linked to the node)");
  try { parsePrivateKeySafe("OPERATOR_KEY", raw); } catch (e) { throw new StakeError((e as Error).message); }
  return raw as Hex;
}

export function stakeClient(rpcUrl: string, chainId: number): PublicClient {
  const chain = defineChain({ id: chainId, name: `chain-${chainId}`, nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 }, rpcUrls: { default: { http: [rpcUrl] } } });
  return createPublicClient({ chain, transport: http(rpcUrl, { timeout: 15_000 }) }) as PublicClient;
}

/** Reads the chain and plans the transactions that bring the operator's resolver stake to `amount` more (default: up to the minimum). */
export async function planStake(o: { client: PublicClient; chainId: number; staking: Address; testToken?: Address | undefined; key: Hex; amount?: string | undefined; signer?: Address | undefined }): Promise<StakePlan> {
  const why = stakeChainError(o.chainId);
  if (why) throw new StakeError(why);
  const rpc = await o.client.getChainId();
  if (rpc !== o.chainId) throw new StakeError(`the RPC serves chain ${rpc}, CHAIN_ID is ${o.chainId}`);
  const operator = parsePrivateKeySafe("OPERATOR_KEY", o.key).address;
  const staking = getAddress(o.staking);
  const read = <T>(address: Address, abi: unknown, functionName: string, args: unknown[] = []) =>
    o.client.readContract({ address, abi, functionName, args } as never) as Promise<T>;
  const token = getAddress(await read<Address>(staking, OperatorStakingAbi, "token"));
  if (o.testToken && getAddress(o.testToken) !== token) throw new StakeError(`OperatorStaking.token() ${token} is not the deployment's TestSGTX ${getAddress(o.testToken)}`);
  const [symbol, decimals] = await Promise.all([read<string>(token, erc20Abi, "symbol"), read<number>(token, erc20Abi, "decimals")]);
  if (symbol !== "tSGTX") throw new StakeError(`the stake token is ${JSON.stringify(String(symbol).slice(0, 20))}, not the testnet's tSGTX: ar node stake only stakes test SGTX`);
  const [minimum, info, balance, allowance] = await Promise.all([
    read<bigint>(staking, OperatorStakingAbi, "minStake", [RESOLVER]),
    read<{ kind: number; staked: bigint }>(staking, OperatorStakingAbi, "operatorInfo", [operator]),
    read<bigint>(token, erc20Abi, "balanceOf", [operator]),
    read<bigint>(token, erc20Abi, "allowance", [operator, staking]),
  ]);
  if (info.kind !== 0 && info.kind !== RESOLVER) throw new StakeError(`the wallet ${operator} is already staked as a watcher: use another wallet for a resolver node`);
  let amount: bigint;
  if (o.amount !== undefined) {
    if (!/^(0|[1-9][0-9]{0,17})(\.[0-9]{1,18})?$/.test(o.amount.trim())) throw new StakeError("--amount must be an amount of tSGTX (e.g. 1000)");
    amount = parseUnits(o.amount.trim(), Number(decimals));
    if (amount <= 0n) throw new StakeError("--amount must be more than 0");
    if (info.staked + amount < minimum) throw new StakeError(`--amount ${o.amount} leaves the stake below the minimum ${formatUnits(minimum, Number(decimals))} tSGTX`);
  } else {
    amount = info.staked >= minimum ? 0n : minimum - info.staked;
  }
  const plan: StakePlan = { chainId: o.chainId, operator, staking, token, decimals: Number(decimals), minimum, staked: info.staked, balance, allowance, amount, signer: null, txs: [] };
  if (amount > 0n) {
    if (balance < amount) {
      throw new StakeError(`the wallet ${operator} holds ${formatUnits(balance, Number(decimals))} tSGTX and needs ${formatUnits(amount, Number(decimals))}: get test SGTX from the faucet first`);
    }
    if (allowance < amount) {
      plan.txs.push({ to: token, data: encodeFunctionData({ abi: erc20Abi, functionName: "approve", args: [staking, amount] }), description: `approve OperatorStaking to take ${formatUnits(amount, Number(decimals))} tSGTX` });
    }
    plan.txs.push({ to: staking, data: encodeFunctionData({ abi: OperatorStakingAbi, functionName: "stake", args: [RESOLVER, amount] }), description: `stake ${formatUnits(amount, Number(decimals))} tSGTX as a resolver` });
  }
  if (o.signer) {
    const signer = getAddress(o.signer);
    const zero = "0x0000000000000000000000000000000000000000";
    const owner = getAddress(await read<Address>(staking, OperatorStakingAbi, "operatorOfSigner", [signer]));
    if (owner === operator) {
      plan.signer = { address: signer, bound: true };
    } else {
      if (owner !== zero) throw new StakeError(`this node's signer ${signer} is bound to another operator wallet (${owner}): stake from that wallet, or run the node with new keys`);
      if ((await read<bigint>(staking, OperatorStakingAbi, "retiredAt", [signer])) !== 0n) throw new StakeError(`this node's signer ${signer} was retired and can never be bound again: run the node with new keys`);
      const current = getAddress(await read<Address>(staking, OperatorStakingAbi, "signerOf", [operator]));
      plan.signer = { address: signer, bound: false };
      plan.txs.push({ to: staking, data: encodeFunctionData({ abi: OperatorStakingAbi, functionName: "registerSigner", args: [signer] }),
        description: `bind this node's signer ${signer} to the operator wallet (registerSigner): the node serves signed answers once it is bound${current !== zero ? `. It replaces the wallet's current signer ${current}, which is retired for good` : ""}` });
    }
  }
  return plan;
}

/** Sends the plan's transactions in order, waiting for each receipt; returns their hashes. Throws on a revert. */
export async function sendStake(o: { client: PublicClient; rpcUrl: string; key: Hex; plan: StakePlan }): Promise<Hex[]> {
  const account = parsePrivateKeySafe("OPERATOR_KEY", o.key);
  const chain = defineChain({ id: o.plan.chainId, name: `chain-${o.plan.chainId}`, nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 }, rpcUrls: { default: { http: [o.rpcUrl] } } });
  const wallet = createWalletClient({ account, chain, transport: http(o.rpcUrl, { timeout: 30_000 }) });
  const hashes: Hex[] = [];
  for (const tx of o.plan.txs) {
    const hash = await wallet.sendTransaction({ to: tx.to, data: tx.data, account, chain });
    const r = await o.client.waitForTransactionReceipt({ hash, timeout: 180_000 });
    if (r.status !== "success") throw new StakeError(`${tx.description}: the transaction ${hash} reverted`);
    hashes.push(hash);
  }
  return hashes;
}
