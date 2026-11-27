import { createPublicClient, createWalletClient, defineChain, http } from "viem";
import type { Abi, Address, Hex } from "viem";
import { MockUSDCAbi, OperatorStakingAbi } from "./abis.ts";
import type { LocalChain } from "./local-chain.ts";
import { parsePrivateKeySafe } from "./keys.ts";

/**
 * Hardhat's default-mnemonic accounts #6..#15 ("test test test test test test test test test test test junk",
 * m/44'/60'/0'/0/i). These are PUBLIC test keys, printed by every `hardhat node` and in the Hardhat/Anvil docs: they
 * must never hold real funds. LOCAL / SANDBOX USE ONLY (chain 31337); the helpers below refuse any other chain id.
 * Allocation (P3 <-> P4 seam S6): P2 uses #0..#5 (`startLocalChain().accounts`), P4 #6..#15 (here), P3 #16..#18.
 * `hardhat node` funds its 20 default accounts (#0..#19) with 10 000 ETH each, so all of these are funded.
 */
const OPERATORS = {
  resolverA: "0x92db14e403b83dfe3df233f83dfa3a0d7096f21ca9b0d6d6b8d88b2b4ec1564e", // #6  0x976EA74026E726554dB657fA54763abd0C3a0aa9
  resolverB: "0x4bbbf85ce3377467afe5d46f804f221813b2bb87f24d81f60f1fcdbf7cbf4356", // #7  0x14dC79964da2C08b23698B3D3cc7Ca32193d9955
  watcherA: "0xdbda1821b80551c9d65939329250298aa3472ba22feea921c0cf5d620ea67b97", //  #8  0x23618e81E3f5cdF7f54C3d65f7FBc0aBf5B21E8f
  watcherB: "0x2a871d0798f97d79848a013d4936a73bf4cc922c825d33c1cf7073dff6d409c6", //  #9  0xa0Ee7A142d267C1f36714E4a8F75612F20a79720
  reputationRelayer: "0xf214f2b2cd398c806f84e317254e0f0b801d0643303237d97a22a48e01628897", // #10 0xBcd4042DE499D14e55001CcbB24a551F3b954096
} as const satisfies Record<string, Hex>;
const SIGNERS = [
  "0x701b615bbdfb9de65240bc28bd21bbc0d996645a3dd57e7b12bc2bdf6f192c82", // #11 0x71bE63f3384f5fb98995898A86B02Fb2426c5788
  "0xa267530f49f8280200edf313ee7af6b827f2a8bce2897751d06a843f644967b1", // #12 0xFABB0ac9d68B0B445fB7357272Ff202C5651694a
  "0x47c99abed3324a2707c28affff1267e45918ec8c3f20b8aa892e8b065d2942dd", // #13 0x1CBd3b2770909D4e10f157cABC84C7264073C9Ec
  "0xc526ee95bf44d8fc405a158bb884d9d1238d99f0612e9f33d006bb0789009aaa", // #14 0xdF3e18d64BC6A983f673Ab319CCaE4f1a57C7097
  "0x8166f546bab6da521a8369cab06c5d2b9e46670292d85c875ee9ec20e84ffb61", // #15 0xcd3B766CCDd6AE721141F452C550Ca635964ce71
] as const satisfies readonly Hex[];

/**
 * The P4 local test accounts (public Hardhat keys, see above): operators #6..#10 and the answer / measurement signers
 * #11..#15 (signers[i] is the conventional signer of the i-th operator: resolverA, resolverB, watcherA, watcherB, spare).
 */
export function localOperatorKeys(): { resolverA: Hex; resolverB: Hex; watcherA: Hex; watcherB: Hex; reputationRelayer: Hex; signers: Hex[] } {
  return { ...OPERATORS, signers: [...SIGNERS] };
}

const LOCAL_CHAIN_ID = 31337;

function clientsFor(chain: LocalChain, key: Hex) {
  if (chain.deployment.chainId !== LOCAL_CHAIN_ID) throw new Error("local operator helpers only run against the local chain (31337)");
  const c = defineChain({
    id: chain.deployment.chainId,
    name: "local",
    nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 },
    rpcUrls: { default: { http: [chain.rpcUrl] } },
  });
  const transport = http(chain.rpcUrl);
  return {
    pub: createPublicClient({ chain: c, transport }),
    wallet: createWalletClient({ account: parsePrivateKeySafe("operatorKey", key), chain: c, transport }),
  };
}

/** One contract call from `key`, waited for; throws on a revert (estimate or receipt). Test helper: not fee-capped. */
async function call(chain: LocalChain, key: Hex, address: Address, abi: Abi, functionName: string, args: readonly unknown[]): Promise<Hex> {
  const { pub, wallet } = clientsFor(chain, key);
  const hash = await wallet.writeContract({ address, abi, functionName, args } as never);
  const receipt = await pub.waitForTransactionReceipt({ hash });
  if (receipt.status !== "success") throw new Error(`${functionName} reverted (${hash})`);
  return hash;
}

/** MockUSDC.mint(to, amount) on the local chain (open mint), sent from the deployer (#0). Amount in USDC base units (6 decimals). */
export async function mintUsdc(chain: LocalChain, to: Address, amount: bigint): Promise<void> {
  await call(chain, chain.accounts.deployer, chain.deployment.contracts.USDC.address, MockUSDCAbi, "mint", [to, amount]);
}

/**
 * The operator approves OperatorStaking for `amount` USDC and stakes it as `kind` (1 resolver, 2 watcher). The operator
 * must hold the USDC (mintUsdc). `OperatorStaking.minStake(kind)` is the amount that makes `isActive` true.
 */
export async function stakeAs(chain: LocalChain, operatorKey: Hex, kind: 1 | 2, amount: bigint): Promise<void> {
  const staking = chain.deployment.contracts.OperatorStaking.address;
  await call(chain, operatorKey, chain.deployment.contracts.USDC.address, MockUSDCAbi, "approve", [staking, amount]);
  await call(chain, operatorKey, staking, OperatorStakingAbi, "stake", [kind, amount]);
}

/** OperatorStaking.registerSigner(signer) from the (already staked) operator. */
export async function registerSignerAs(chain: LocalChain, operatorKey: Hex, signer: Address): Promise<void> {
  await call(chain, operatorKey, chain.deployment.contracts.OperatorStaking.address, OperatorStakingAbi, "registerSigner", [signer]);
}
