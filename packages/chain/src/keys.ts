import type { Hex, LocalAccount } from "viem";
import { privateKeyToAccount, type PrivateKeyAccount } from "viem/accounts";

const PRIVATE_KEY = /^0x[0-9a-fA-F]{64}$/;

/**
 * A private key setting (0x + 64 hex) parsed into its account, or an error that names the setting only:
 * "<name> is not a valid secp256k1 private key". The curve library's own error for an out-of-range key (0, or ≥ the
 * group order, e.g. 0xff…ff) ends with the key in decimal ("… got 1157…"), so it is never passed on: not its message,
 * not as `cause`. Use this wherever a key from configuration is parsed, so a bad key can never reach a log.
 */
export function parsePrivateKeySafe(name: string, value: string): PrivateKeyAccount {
  if (typeof value !== "string" || !PRIVATE_KEY.test(value)) throw invalidKey(name);
  try {
    return privateKeyToAccount(value as Hex);
  } catch {
    // deliberately drop the original error (it can contain the key): no message, no cause
    throw invalidKey(name);
  }
}

const invalidKey = (name: string) => new Error(`${name} is not a valid secp256k1 private key`);

/** L-R80: a signer given as a private key (dev, stg) or as an account whose key lives elsewhere (Azure Key Vault in prod). */
export type SignerKey = Hex | LocalAccount;
export const asAccount = (k: SignerKey): LocalAccount => (typeof k === "string" ? privateKeyToAccount(k) : k);
