import { hashMessage, hashTypedData, keccak256, recoverAddress, serializeSignature, serializeTransaction, toHex, type Address, type Hex, type LocalAccount, type TransactionSerializable } from "viem";
import { publicKeyToAddress, toAccount } from "viem/accounts";

/**
 * L-R88: an EVM signer whose secp256k1 key never leaves AWS KMS (stg and prod: ANCHOR_POSTER, ROOT_CONTROLLER,
 * HOSTED_CONTROLLER, ATTEST_RELAYER). The key is an asymmetric KMS key ECC_SECG_P256K1, usage SIGN_VERIFY. KMS signs a
 * 32-byte DIGEST (`Sign`, MessageType DIGEST, SigningAlgorithm ECDSA_SHA_256) and answers a DER ECDSA signature;
 * Ethereum needs r || s with a LOW s (EIP-2: s > n/2 -> n - s) and the recovery id, found by recovering the address
 * against the key's public key (`GetPublicKey`, an SPKI DER, read once and cached). A viem custom account: transactions,
 * EIP-191 messages and EIP-712 typed data are hashed locally; only the digest goes to KMS.
 */
const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const HALF_N = N >> 1n;

/** The two KMS calls the signer needs (the AWS SDK adapter is awsKms; tests pass a mock). */
export interface KmsApi {
  /** DER-encoded ECDSA signature of `digest` (MessageType DIGEST, ECDSA_SHA_256) */
  sign(keyId: string, digest: Uint8Array): Promise<Uint8Array>;
  /** the key's public key, SubjectPublicKeyInfo DER */
  getPublicKey(keyId: string): Promise<Uint8Array>;
}

/** DER `SEQUENCE { INTEGER r, INTEGER s }` -> r, s. Throws on anything else. */
export function parseDerSignature(der: Uint8Array): { r: bigint; s: bigint } {
  let i = 0;
  const byte = () => { if (i >= der.length) throw new Error("DER signature truncated"); return der[i++]!; };
  const len = () => {
    const b = byte();
    if (b < 0x80) return b;
    const n = b & 0x7f;
    if (n < 1 || n > 2) throw new Error("DER length form not supported");
    let v = 0;
    for (let k = 0; k < n; k++) v = (v << 8) | byte();
    return v;
  };
  if (byte() !== 0x30) throw new Error("DER signature is not a SEQUENCE");
  const total = len();
  if (total !== der.length - i) throw new Error("DER signature length mismatch");
  const int = () => {
    if (byte() !== 0x02) throw new Error("DER signature member is not an INTEGER");
    const l = len();
    if (l < 1 || l > 33 || i + l > der.length) throw new Error("DER INTEGER length out of range");
    const v = BigInt(toHex(der.slice(i, i + l)));
    i += l;
    return v;
  };
  const r = int();
  const s = int();
  if (i !== der.length) throw new Error("DER signature has trailing bytes");
  return { r, s };
}

/** The 65-byte uncompressed secp256k1 point at the end of an SPKI DER (OID 1.3.132.0.10) -> its Ethereum address. */
export function spkiToAddress(spki: Uint8Array): Address {
  const hex = Buffer.from(spki).toString("hex");
  if (!hex.includes("2b8104000a")) throw new Error("KMS public key is not secp256k1 (ECC_SECG_P256K1)");
  const point = spki.slice(spki.length - 65);
  if (point[0] !== 0x04) throw new Error("KMS public key is not an uncompressed point");
  return publicKeyToAddress(toHex(point));
}

/** r, s from KMS -> a low-s signature whose recovery id gives `address`. */
export async function toEthSignature(digest: Hex, r: bigint, s0: bigint, address: Address): Promise<{ r: Hex; s: Hex; yParity: 0 | 1 }> {
  if (r <= 0n || r >= N || s0 <= 0n || s0 >= N) throw new Error("KMS signature out of range");
  const s = s0 > HALF_N ? N - s0 : s0;
  const hex32 = (n: bigint) => `0x${n.toString(16).padStart(64, "0")}` as Hex;
  for (const yParity of [0, 1] as const) {
    const sig = { r: hex32(r), s: hex32(s), yParity };
    if ((await recoverAddress({ hash: digest, signature: serializeSignature(sig) })).toLowerCase() === address.toLowerCase()) return sig;
  }
  throw new Error("KMS signature does not recover to the key's address (wrong key or digest)");
}

/** A viem account backed by a KMS key (the address is read once from GetPublicKey). */
export async function kmsAccount(keyId: string, kms: KmsApi): Promise<LocalAccount> {
  const address = spkiToAddress(await kms.getPublicKey(keyId));
  const sign = async (digest: Hex) => {
    const { r, s } = parseDerSignature(await kms.sign(keyId, Buffer.from(digest.slice(2), "hex")));
    return toEthSignature(digest, r, s, address);
  };
  return toAccount({
    address,
    async sign({ hash }) { return serializeSignature(await sign(hash)); },
    async signMessage({ message }) { return serializeSignature(await sign(hashMessage(message))); },
    async signTypedData(typed) { return serializeSignature(await sign(hashTypedData(typed as Parameters<typeof hashTypedData>[0]))); },
    async signTransaction(tx, opts) {
      const serializer = opts?.serializer ?? serializeTransaction;
      const sig = await sign(keccak256(await serializer(tx as TransactionSerializable)));
      return serializer(tx as TransactionSerializable, sig);
    },
  });
}

/**
 * The AWS SDK adapter (@aws-sdk/client-kms, loaded when first used). Credentials come from the SDK's default chain: env
 * AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY (an IAM user), or web identity (AWS_ROLE_ARN + AWS_WEB_IDENTITY_TOKEN_FILE,
 * e.g. an AKS workload identity token federated to an AWS IAM role).
 */
export function awsKms(region: string): KmsApi {
  let client: Promise<{ send(cmd: unknown): Promise<any>; mod: any }> | undefined;
  const get = () => (client ??= (async () => {
    const name = "@aws-sdk/client-kms";
    const mod: any = await import(name).catch(() => { throw new Error("SIGNER_BACKEND=awskms needs the @aws-sdk/client-kms package (npm i @aws-sdk/client-kms -w @ar/chain)"); });
    const c = new mod.KMSClient({ region });
    return { send: (cmd: unknown) => c.send(cmd), mod };
  })());
  return {
    async sign(keyId, digest) {
      const { send, mod } = await get();
      const out = await send(new mod.SignCommand({ KeyId: keyId, Message: digest, MessageType: "DIGEST", SigningAlgorithm: "ECDSA_SHA_256" }));
      return new Uint8Array(out.Signature);
    },
    async getPublicKey(keyId) {
      const { send, mod } = await get();
      const out = await send(new mod.GetPublicKeyCommand({ KeyId: keyId }));
      if (out.KeySpec && out.KeySpec !== "ECC_SECG_P256K1") throw new Error(`KMS key ${keyId} is ${out.KeySpec}, not ECC_SECG_P256K1`);
      return new Uint8Array(out.PublicKey);
    },
  };
}
