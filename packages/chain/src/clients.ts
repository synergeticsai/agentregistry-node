import { createPublicClient, createWalletClient, defineChain, http, fallback } from "viem";
import type { Account, Hex, PublicClient, WalletClient } from "viem";
import { parsePrivateKeySafe } from "./keys.ts";

/**
 * Public (and, given a key, wallet) clients for one chain. The key is parsed by parsePrivateKeySafe (ruling MAIN-S1): a bad
 * key throws an error naming only `keyName` (the env var it came from; default "privateKey"), never the value.
 */
/**
 * `fallbackUrls`: backup RPC endpoints, tried in order when the main one fails or rate-limits (429, 5xx, timeout). A signed
 * transaction resent to a backup is the same transaction (same hash), so failover never double-sends.
 */
export function createChainClients(o: { rpcUrl: string; chainId: number; privateKey?: Hex; keyName?: string; account?: Account; fallbackUrls?: string[] }): {
  public: PublicClient;
  wallet?: WalletClient;
  account?: Account;
} {
  const chain = defineChain({
    id: o.chainId,
    name: `chain-${o.chainId}`,
    nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 },
    rpcUrls: { default: { http: [o.rpcUrl] } },
  });
  const backups = (o.fallbackUrls ?? []).filter((u) => u && u !== o.rpcUrl);
  const transport = backups.length === 0 ? http(o.rpcUrl) : fallback([o.rpcUrl, ...backups].map((u) => http(u, { timeout: 20_000, retryCount: 0 })), { rank: false, retryCount: 1 });
  const pub = createPublicClient({ chain, transport }) as PublicClient;
  // L-R80: an account whose key lives elsewhere (Azure Key Vault) is used as is
  if (o.account) return { public: pub, wallet: createWalletClient({ account: o.account, chain, transport }), account: o.account };
  if (!o.privateKey) return { public: pub };
  const account = parsePrivateKeySafe(o.keyName ?? "privateKey", o.privateKey);
  return { public: pub, wallet: createWalletClient({ account, chain, transport }), account };
}
