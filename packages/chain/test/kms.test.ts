import assert from "node:assert/strict";
import { test } from "node:test";
import { keccak256, parseTransaction, recoverMessageAddress, recoverTransactionAddress, recoverTypedDataAddress, type Hex } from "viem";
import { privateKeyToAccount, sign as signHash } from "viem/accounts";
import { kmsAccount, parseDerSignature, spkiToAddress, toEthSignature, type KmsApi } from "../src/index.ts";

/**
 * L-R88: the AWS KMS signer against a mocked KMS holding a real secp256k1 key (Hardhat dev key #1, public): GetPublicKey
 * answers its SPKI DER, Sign answers a DER ECDSA signature of the DIGEST (node's crypto signs the raw digest like KMS).
 * Vectors: the SPKI of a known key gives its known address; DER parsing; low-s; the recovery id.
 */
const PK = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d" as Hex;
const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const ADDRESS = privateKeyToAccount(PK).address; // 0x70997970C51812dc3A010C7d01b50e0d17dc79C8

/** SPKI DER of a secp256k1 public point (id-ecPublicKey + secp256k1). */
const spkiOf = (uncompressed: Hex) => Buffer.concat([Buffer.from("3056301006072a8648ce3d020106052b8104000a034200", "hex"), Buffer.from(uncompressed.slice(2), "hex")]);
/** KMS's answer: a DER ECDSA signature over the 32-byte digest as given (MessageType DIGEST), with KMS's own s */
const kmsSign = async (pk: Hex, digest: Uint8Array) => {
  const sig = await signHash({ hash: `0x${Buffer.from(digest).toString("hex")}`, privateKey: pk });
  return derOf(BigInt(sig.r), BigInt(sig.s));
};

function mockKms(o: { highS?: boolean } = {}): KmsApi & { calls: string[] } {
  const calls: string[] = [];
  let n = 0;
  return {
    calls,
    async getPublicKey(keyId) { calls.push(`get:${keyId}`); return spkiOf(privateKeyToAccount(PK).publicKey); },
    async sign(keyId, digest) {
      calls.push(`sign:${keyId}`);
      assert.equal(digest.length, 32, "only a 32-byte digest is sent");
      // ECDSA over the digest as given (KMS MessageType DIGEST): node's raw signing of a prehashed value
      let der = await kmsSign(PK, digest);
      if (o.highS && n++ % 2 === 0) {
        const { r, s } = parseDerSignature(der);
        der = derOf(r, N - s); // KMS may answer a high s
      }
      return der;
    },
  };
}
function derOf(r: bigint, s: bigint): Buffer {
  const int = (v: bigint) => { let h = v.toString(16); if (h.length % 2) h = `0${h}`; let b = Buffer.from(h, "hex"); if (b[0]! & 0x80) b = Buffer.concat([Buffer.from([0]), b]); return Buffer.concat([Buffer.from([0x02, b.length]), b]); };
  const body = Buffer.concat([int(r), int(s)]);
  return Buffer.concat([Buffer.from([0x30, body.length]), body]);
}

test("vectors: the SPKI of a known key gives its address; DER parsing; refusals", () => {
  assert.equal(spkiToAddress(spkiOf(privateKeyToAccount(PK).publicKey)), ADDRESS);
  assert.equal(ADDRESS, "0x70997970C51812dc3A010C7d01b50e0d17dc79C8");
  // r with a leading 0x00 (high bit set), short s
  assert.deepEqual(parseDerSignature(Buffer.from("3008020300ff01020101", "hex")), { r: 0xff01n, s: 1n });
  assert.throws(() => parseDerSignature(Buffer.from("3108020300ff01020101", "hex")), /not a SEQUENCE/);
  assert.throws(() => parseDerSignature(Buffer.from("3009020300ff0102010100", "hex")), /length mismatch|trailing/);
  assert.throws(() => spkiToAddress(Buffer.concat([Buffer.from("3059301306072a8648ce3d020106082a8648ce3d030107034200", "hex"), Buffer.alloc(65, 4)])), /not secp256k1/);
});

test("kmsAccount: transactions (low-s, recovery id), EIP-191 and EIP-712 recover to the key's address", async () => {
  const kms = mockKms({ highS: true });
  const acct = await kmsAccount("alias/agentregistry-stg-anchor-poster", kms);
  assert.equal(acct.address, ADDRESS);
  const tx = { chainId: 84532, type: "eip1559" as const, nonce: 0, to: "0x000000000000000000000000000000000000dEaD" as Hex, value: 1n, gas: 21000n, maxFeePerGas: 2n, maxPriorityFeePerGas: 1n, data: "0x" as Hex };
  for (let i = 0; i < 4; i++) {
    const raw = await acct.signTransaction!({ ...tx, nonce: i });
    assert.equal((await recoverTransactionAddress({ serializedTransaction: raw as never })).toLowerCase(), ADDRESS.toLowerCase(), `tx ${i}`);
    assert.ok(BigInt(parseTransaction(raw).s!) <= N / 2n, "low-s");
  }
  assert.equal(await recoverMessageAddress({ message: "agent registry", signature: await acct.signMessage!({ message: "agent registry" }) }), ADDRESS);
  const typed = { domain: { name: "AR", version: "1", chainId: 8453 }, types: { Root: [{ name: "root", type: "bytes32" }] }, primaryType: "Root" as const, message: { root: keccak256("0x01") } };
  assert.equal(await recoverTypedDataAddress({ ...typed, signature: await acct.signTypedData!(typed) }), ADDRESS);
  assert.equal(kms.calls.filter((c) => c.startsWith("get:")).length, 1, "the public key is read once");
});

test("a signature of another key or digest never recovers", async () => {
  const digest = keccak256("0xabcd");
  const { r, s } = parseDerSignature(await kmsSign("0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a", Buffer.from(digest.slice(2), "hex")));
  await assert.rejects(toEthSignature(digest, r, s, ADDRESS), /does not recover/);
  await assert.rejects(toEthSignature(digest, 0n, s, ADDRESS), /out of range/);
});
