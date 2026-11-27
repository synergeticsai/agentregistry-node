import { test } from "node:test";
import assert from "node:assert/strict";
import { randomBytes, randomInt } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { concat, encodeAbiParameters, keccak256, toBytes, toHex, type Hex } from "viem";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import {
  checkReceipt, hashReceipt, hashReview, receiptTypedData, recoverReceiptSigner, recoverReviewSigner, reviewTextHash, reviewTypedData,
  type ReceiptWire, type Review,
} from "../src/internal.ts";

/**
 * P4 Task 19: the agent-countersigned Receipt and the reviewer's Review (plan "Receipt and review (EIP-712)"): domain
 * { name: "AgentRegistryReceipt", version: "1", chainId } (no verifyingContract), types
 *   Receipt(string callerDid,string agentId,bytes32 taskRef,string amount,string currency,string paymentRef,uint64 ts)
 *   Review(bytes32 receiptDigest,uint8 rating,bytes32 textHash)
 */

const D = { chainId: 31337 };
const rand32 = (): Hex => toHex(randomBytes(32));
const SECP256K1_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const agent = privateKeyToAccount(generatePrivateKey());
const caller = privateKeyToAccount(generatePrivateKey());
const R: ReceiptWire = {
  callerDid: `did:pkh:eip155:31337:${caller.address}`, agentId: "did:web:acme.example", taskRef: rand32(),
  amount: "2500000", currency: "USDC", paymentRef: `eip155:31337:tx:0x${"ab".repeat(32)}`, ts: 1_800_000_000,
};

/** The digest written out by hand from the plan's type strings (an independent implementation of EIP-712). */
function manualReceiptDigest(r: ReceiptWire, chainId: number): Hex {
  const s = (v: string) => keccak256(toBytes(v));
  const typeHash = s("Receipt(string callerDid,string agentId,bytes32 taskRef,string amount,string currency,string paymentRef,uint64 ts)");
  const structHash = keccak256(encodeAbiParameters(
    [{ type: "bytes32" }, { type: "bytes32" }, { type: "bytes32" }, { type: "bytes32" }, { type: "bytes32" }, { type: "bytes32" }, { type: "bytes32" }, { type: "uint64" }],
    [typeHash, s(r.callerDid), s(r.agentId), r.taskRef as Hex, s(r.amount), s(r.currency), s(r.paymentRef), BigInt(r.ts)],
  ));
  return keccak256(concat(["0x1901", separator(chainId), structHash]));
}
function separator(chainId: number): Hex {
  const s = (v: string) => keccak256(toBytes(v));
  return keccak256(encodeAbiParameters(
    [{ type: "bytes32" }, { type: "bytes32" }, { type: "bytes32" }, { type: "uint256" }],
    [s("EIP712Domain(string name,string version,uint256 chainId)"), s("AgentRegistryReceipt"), s("1"), BigInt(chainId)],
  ));
}

function randomReceipt(): ReceiptWire {
  const who = privateKeyToAccount(generatePrivateKey()).address;
  const paid = randomInt(2) === 1;
  const amount = paid || randomInt(2) === 1 ? String(randomInt(1, 2 ** 40)) : "";
  return {
    callerDid: `did:pkh:eip155:31337:${randomInt(2) ? who : who.toLowerCase()}`,
    agentId: `did:web:agent-${randomBytes(4).toString("hex")}.example`,
    taskRef: rand32(),
    amount,
    currency: amount ? "USDC" : "",
    paymentRef: paid ? `eip155:31337:tx:0x${randomBytes(32).toString("hex")}` : "",
    ts: 1_700_000_000 + randomInt(100_000_000),
  };
}

test("typed data matches the API's digest for 5 random receipts", () => {
  for (let i = 0; i < 5; i++) {
    const r = randomReceipt();
    assert.equal(hashReceipt(r, D), manualReceiptDigest(r, 31337), JSON.stringify(r));
    const td = receiptTypedData(r, D);
    assert.deepEqual(td.domain, { name: "AgentRegistryReceipt", version: "1", chainId: 31337 });
    assert.equal(td.primaryType, "Receipt");
    assert.equal(td.message.ts, BigInt(r.ts));
  }
  // the chain id is in the domain, and the callerDid / paymentRef must name the same chain
  assert.throws(() => hashReceipt(R, { chainId: 8453 }), /callerDid/);
  const r8453 = { ...R, callerDid: R.callerDid.replace(":31337:", ":8453:"), paymentRef: R.paymentRef.replace(":31337:", ":8453:") };
  assert.equal(hashReceipt(r8453, { chainId: 8453 }), manualReceiptDigest(r8453, 8453));
});

test("review digest is the EIP-712 hash of the exact plan type, in the receipt domain", () => {
  const v: Review = { receiptDigest: hashReceipt(R, D), rating: 4, textHash: reviewTextHash("Fast and correct.") };
  const typeHash = keccak256(toBytes("Review(bytes32 receiptDigest,uint8 rating,bytes32 textHash)"));
  const structHash = keccak256(encodeAbiParameters([{ type: "bytes32" }, { type: "bytes32" }, { type: "uint8" }, { type: "bytes32" }], [typeHash, v.receiptDigest, 4, v.textHash]));
  assert.equal(hashReview(v, D), keccak256(concat(["0x1901", separator(31337), structHash])));
  assert.equal(reviewTextHash("Fast and correct."), keccak256(toBytes("Fast and correct.")), "textHash = keccak256(utf8(text))");
  assert.equal(reviewTypedData(v, D).primaryType, "Review");
  // a Review digest is never a Receipt digest: distinct type hashes in one domain
  assert.notEqual(hashReview(v, D), hashReceipt(R, D));
});

test("recover binds every field, the chain and the signer; non-canonical signatures give null", async () => {
  const sig = await agent.signTypedData(receiptTypedData(R, D));
  assert.equal(await recoverReceiptSigner(R, sig, D), agent.address);
  for (const changed of [{ ...R, amount: "2500001" }, { ...R, agentId: "did:web:other.example" }, { ...R, ts: R.ts + 1 }, { ...R, taskRef: rand32() }, { ...R, paymentRef: "" }]) {
    assert.notEqual(await recoverReceiptSigner(changed, sig, D), agent.address);
  }
  assert.equal(await recoverReceiptSigner(R, sig, { chainId: 8453 }), null, "a receipt for chain 31337 is malformed in another chain's domain");
  const r = BigInt(sig.slice(0, 66));
  const s = BigInt(`0x${sig.slice(66, 130)}`);
  const v = Number.parseInt(sig.slice(130), 16);
  const highS = `0x${r.toString(16).padStart(64, "0")}${(SECP256K1_N - s).toString(16).padStart(64, "0")}${(v === 27 ? 28 : 27).toString(16)}` as Hex;
  for (const bad of [highS, sig.slice(0, 130) as Hex, `${sig}00` as Hex, "0x" as Hex, undefined as unknown as Hex]) {
    assert.equal(await recoverReceiptSigner(R, bad, D), null);
  }
  const review: Review = { receiptDigest: hashReceipt(R, D), rating: 5, textHash: reviewTextHash("") };
  const rsig = await caller.signTypedData(reviewTypedData(review, D));
  assert.equal(await recoverReviewSigner(review, rsig, D), caller.address);
  assert.notEqual(await recoverReviewSigner({ ...review, rating: 1 }, rsig, D), caller.address);
  // a receipt signature is not a review signature (domain separation by type)
  assert.notEqual(await recoverReviewSigner(review, sig, D), agent.address);
});

test("malformed receipts and reviews are refused by the builders (one encoding per receipt)", () => {
  const bad: [string, unknown][] = [
    ["not an object", null],
    ["extra field", { ...R, note: "x" }],
    ["caller not did:pkh", { ...R, callerDid: `did:web:${caller.address}` }],
    ["caller on another chain", { ...R, callerDid: `did:pkh:eip155:1:${caller.address}` }],
    ["caller bad checksum", { ...R, callerDid: `did:pkh:eip155:31337:${caller.address.slice(0, 2)}${caller.address.slice(2).split("").map((c) => (/[a-f]/.test(c) ? c.toUpperCase() : /[A-F]/.test(c) ? c.toLowerCase() : c)).join("")}` }],
    ["empty agentId", { ...R, agentId: "" }],
    ["control char in agentId", { ...R, agentId: "did:web:a\u0000.example" }],
    ["taskRef not bytes32", { ...R, taskRef: "0x1234" }],
    ["amount not canonical", { ...R, amount: "007" }],
    ["amount negative", { ...R, amount: "-1" }],
    ["amount decimal", { ...R, amount: "1.5" }],
    ["currency without amount", { ...R, amount: "", currency: "USDC", paymentRef: "" }],
    ["amount without currency", { ...R, currency: "" }],
    ["payment without amount", { ...R, amount: "", currency: "" }],
    ["payment of zero", { ...R, amount: "0" }], // a zero-value Transfer is free for anyone to emit: it proves nothing
    ["payment ref of another chain", { ...R, paymentRef: `eip155:1:tx:0x${"ab".repeat(32)}` }],
    ["payment ref without 0x", { ...R, paymentRef: `eip155:31337:tx:${"ab".repeat(32)}` }],
    ["payment ref upper-case hash", { ...R, paymentRef: `eip155:31337:tx:0x${"AB".repeat(32)}` }],
    ["payment ref not a tx", { ...R, paymentRef: "ap2:mandate:123" }],
    ["ts negative", { ...R, ts: -1 }],
    ["ts fractional", { ...R, ts: 1.5 }],
    ["ts as string", { ...R, ts: "1800000000" }],
  ];
  for (const [why, r] of bad) {
    assert.throws(() => receiptTypedData(r as ReceiptWire, D), Error, why);
    assert.equal(checkReceipt(r, D).ok, false, why);
  }
  assert.equal(checkReceipt(R, D).ok, true);
  assert.equal(checkReceipt({ ...R, amount: "", currency: "", paymentRef: "" }, D).ok, true, "amount and paymentRef are optional");
  assert.equal(checkReceipt({ ...R, amount: "0", paymentRef: "" }, D).ok, true, "a zero amount without a payment is fine");
  for (const v of [{ receiptDigest: "0x12", rating: 3, textHash: rand32() }, { receiptDigest: rand32(), rating: 0, textHash: rand32() }, { receiptDigest: rand32(), rating: 6, textHash: rand32() }, { receiptDigest: rand32(), rating: 2.5, textHash: rand32() }]) {
    assert.throws(() => reviewTypedData(v as Review, D));
  }
});

test("receipt.ts stays browser-safe (no node: built-ins)", () => {
  const src = readFileSync(join(import.meta.dirname, "..", "src", "receipt.ts"), "utf8");
  assert.doesNotMatch(src, /from\s+["']node:/);
  assert.doesNotMatch(src, /\brequire\(/);
});
