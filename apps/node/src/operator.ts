import { getAddress, type Address } from "viem";

/**
 * OperatorStaking.operatorOfSigner(the node's signer), cached for `cacheMs` (P4 Task 9B; fix round 1 of Task 11, P4-R22
 * m4). It FAILS CLOSED: a failed read gives "unbound" (the resolver then serves no answers), never the last binding seen;
 * only a fresh successful read is cached. `onChainOk` hears whether each read succeeded (/health chainOk).
 */
export function createOperatorLookup(o: { read: () => Promise<string>; cacheMs: number; now?: () => number; onChainOk?: (ok: boolean) => void }): () => Promise<"unbound" | Address> {
  const now = o.now ?? Date.now;
  let cache: { at: number; value: "unbound" | Address } | null = null;
  return async () => {
    if (cache && now() - cache.at < o.cacheMs) return cache.value;
    try {
      const op = await o.read();
      const value = /^0x0{40}$/i.test(op) ? "unbound" : getAddress(op);
      cache = { at: now(), value };
      o.onChainOk?.(true);
      return value;
    } catch {
      cache = null;
      o.onChainOk?.(false);
      return "unbound";
    }
  };
}
