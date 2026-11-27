import { BaseError, WaitForTransactionReceiptTimeoutError, encodeAbiParameters, keccak256 } from "viem";
import type { Account, Address, Hex, PublicClient, TransactionReceipt, WalletClient } from "viem";
import { bump, capFees } from "./fees.ts";
import type { Fees } from "./fees.ts";

/**
 * One idempotent transaction, keyed by the caller (e.g. `governance:<actionId>`). Field meanings:
 * - `nonce`: the account nonce reserved for this key the first time it was signed. It is never changed afterwards: a key
 *   never gets a second nonce (every version of its transaction competes for the same nonce, so at most one executes).
 * - `hash`, `maxFeePerGas`, `maxPriorityFeePerGas`: the version a node ACCEPTED (broadcast confirmed). Its fees are the
 *   base of the next +12.5 % replacement (bump only from fees a node accepted, P2-R34).
 * - `pendingHash`: a version signed and persisted but whose broadcast is not confirmed (the crash window). The next send
 *   checks its receipt first and promotes it if a node knows it.
 * - `sentAt`: when the latest version was signed; the REPLACE_AFTER_SEC age gate runs from it (every re-send is gated).
 * - `status`: `pending` until a receipt is seen; then `mined` (success) or `failed` (reverted). Both are final.
 * - `payloadHash`: `txPayloadHash(to, data, value)` of the request the key was first signed for (fix round 1 of Task 3;
 *   a store must persist it). Every later send must carry the same payload: a key always names one transaction. A
 *   re-send of a transaction the node no longer knows is refused when it is missing (fail closed).
 */
export interface TxRecord {
  key: string;
  nonce: bigint | null;
  hash: Hex | null;
  maxFeePerGas: bigint | null;
  maxPriorityFeePerGas: bigint | null;
  sentAt: Date | null;
  pendingHash: Hex | null;
  status: "pending" | "mined" | "failed";
  payloadHash: Hex | null;
}

/** keccak256(abi.encode(to, data, value)) with `to` lower-cased: the identity of a key's transaction payload. */
export const txPayloadHash = (to: Address, data: Hex, value: bigint): Hex =>
  keccak256(encodeAbiParameters([{ type: "address" }, { type: "bytes" }, { type: "uint256" }], [to.toLowerCase() as Address, data, value]));

/** Durable per-key storage. `save` must be durable when it resolves: the sender broadcasts only after it. */
export interface TxStore {
  load(key: string): Promise<TxRecord | null>;
  save(r: TxRecord): Promise<void>;
}

export interface TxLogger {
  info(obj: Record<string, unknown>, msg: string): void;
  warn(obj: Record<string, unknown>, msg: string): void;
  error(obj: Record<string, unknown>, msg: string): void;
}

export interface TxRequest {
  to: Address;
  data: Hex;
  value?: bigint;
  /** Gas limit. Default: the node's estimate at `latest` + 20 % (an estimate that reverts throws before anything is saved). */
  gas?: bigint;
}

export type TxSendResult = { state: "mined"; hash: Hex; status: "success" | "reverted" } | { state: "waiting"; reason: string };

export interface TxSenderOptions {
  publicClient: PublicClient;
  walletClient: WalletClient;
  /** The sending account. One account per job and nonce space (S5); a local account signs locally. */
  account: Account;
  /** The chain the transactions are signed for; the RPC's chain id is checked against it before the first signature. */
  chainId: number;
  store: TxStore;
  /** MAX_FEE_PER_GAS_WEI: undefined = default (unlimited on 31337, 2 gwei elsewhere, as P2's perGasCap); null = unlimited. */
  maxFeePerGasWei?: bigint | null;
  /** MAX_POST_COST_WEI: cap on gasLimit × maxFeePerGas of one transaction. Default 0.002 ETH. */
  maxPostCostWei?: bigint;
  /** REPLACE_AFTER_SEC: a transaction still pending this long after it was signed is replaced (same nonce, +12.5 %). Default 300. */
  replaceAfterSec?: number;
  log: TxLogger;
  /** A leased job's lease check (S4), awaited right before anything is persisted and broadcast; false = do not send. */
  stillLeader?: () => Promise<boolean>;
  /** How long one send waits for a receipt before returning `waiting` (the transaction stays in flight). Default 120 000. */
  receiptTimeoutMs?: number;
  receiptPollMs?: number;
}

export interface TxSender {
  send(key: string, req: TxRequest): Promise<TxSendResult>;
}

const DEFAULT_MAX_POST_COST_WEI = 2_000_000_000_000_000n;
const maxOf = (a: bigint, b: bigint) => (a > b ? a : b);
const higher = (a: Fees, b: Fees): Fees => ({ maxFeePerGas: maxOf(a.maxFeePerGas, b.maxFeePerGas), maxPriorityFeePerGas: maxOf(a.maxPriorityFeePerGas, b.maxPriorityFeePerGas) });
const errText = (err: unknown) => (err instanceof BaseError ? `${err.shortMessage} ${err.details ?? ""}` : String((err as Error)?.message ?? err)).toLowerCase();
const same = (a: string | null | undefined, b: string | null | undefined) => (a ?? "").toLowerCase() === (b ?? "").toLowerCase();

/**
 * A fee-capped, crash-safe transaction sender (seam S5), the generic form of the P2 anchor / directory / kya discipline
 * (P2-R32, R34, R38, R40, R41):
 * - In-flight tracking: a transaction is signed locally with an explicit nonce, `{nonce, pendingHash}` is persisted
 *   (`store.save`) and only then broadcast; a confirmed broadcast becomes `hash` with its fees.
 * - Receipt first: every later `send` for the key reads the receipts of `pendingHash` and `hash` before anything else; a
 *   receipt is final (`mined` / `failed`) and is never re-sent, also when it reverted.
 * - Same nonce only: a key never gets a second nonce. A transaction the node no longer knows is re-sent with its nonce
 *   (if the account has not used it); if the nonce was used by a transaction that is not ours (as far as the record
 *   tells), the sender waits and logs ERROR once instead of re-sending: the caller checks the effect on chain.
 * - Age-gated replacement: still pending REPLACE_AFTER_SEC after signing, it is replaced with the same nonce, the same
 *   payload and at least +12.5 % on both fees over the fees a node accepted. If the caps (MAX_FEE_PER_GAS_WEI,
 *   MAX_POST_COST_WEI) keep it below that, nothing is sent: it waits and logs ERROR once per key and nonce.
 * - "replacement underpriced" from the node is a wait; "already known" means the node has it. Whatever a broadcast error
 *   says, a hash the node knows (receipt or transaction) counts as accepted, checked before any nonce is given back.
 * - A key always names one payload (`payloadHash`): a send with a different request is refused (ERROR + throw); a
 *   dropped transaction is re-sent only when the record's payloadHash proves the request is the original.
 * Calls on one sender are serialised. Callers stop their run on `waiting` (P2-R40), so one account has one key in
 * flight at a time and fresh nonces (taken from the `pending` count) never collide.
 */
export function createTxSender(o: TxSenderOptions): TxSender {
  if (o.account.type === "smart") throw new Error("createTxSender needs an EOA (local or JSON-RPC account), not a smart account");
  const account = o.account;
  const capDeps = { deployment: { chainId: o.chainId }, maxFeePerGasWei: o.maxFeePerGasWei, maxPostCostWei: o.maxPostCostWei ?? DEFAULT_MAX_POST_COST_WEI };
  const replaceAfterMs = (o.replaceAfterSec ?? 300) * 1000;
  const logged = new Set<string>();
  const once = (id: string, level: "warn" | "error", obj: Record<string, unknown>, msg: string) => {
    if (logged.has(id)) return;
    logged.add(id);
    o.log[level](obj, msg);
  };
  let chainChecked = false;
  let queue: Promise<unknown> = Promise.resolve();

  const ageMs = (t: Date | null) => (t ? Date.now() - t.getTime() : Infinity);
  const receiptOf = (hash: Hex) => o.publicClient.getTransactionReceipt({ hash }).catch(() => null);
  const txOf = (hash: Hex) => o.publicClient.getTransaction({ hash }).catch(() => null);
  const estimateFees = async (): Promise<Fees> => {
    const est = await o.publicClient.estimateFeesPerGas();
    return { maxFeePerGas: est.maxFeePerGas, maxPriorityFeePerGas: est.maxPriorityFeePerGas };
  };
  const estimateGas = async (req: TxRequest): Promise<bigint> =>
    req.gas ?? ((await o.publicClient.estimateGas({ account, to: req.to, data: req.data, value: req.value ?? 0n, blockTag: "latest" })) * 6n) / 5n;

  async function checkChain(): Promise<void> {
    if (chainChecked) return;
    const id = await o.publicClient.getChainId();
    if (id !== o.chainId) throw new Error(`the RPC's chain id ${id} is not the configured chain id ${o.chainId}; refusing to sign`);
    chainChecked = true;
  }

  async function sign(req: { to: Address; data: Hex; value: bigint }, nonce: bigint, gas: bigint, fees: Fees): Promise<Hex> {
    const tx = { type: "eip1559", chainId: o.chainId, to: req.to, data: req.data, value: req.value, nonce: Number(nonce), gas, ...fees } as const;
    if (account.type === "local") return account.signTransaction(tx);
    return o.walletClient.signTransaction({ account, chain: null, ...tx } as never);
  }

  /** A receipt for one of our hashes: final. */
  async function finish(rec: TxRecord, receipt: TransactionReceipt): Promise<TxSendResult> {
    const status = receipt.status === "success" ? "mined" : "failed";
    await o.store.save({ ...rec, hash: receipt.transactionHash, pendingHash: null, status });
    if (status === "failed") o.log.warn({ key: rec.key, hash: receipt.transactionHash, nonce: rec.nonce }, "transaction reverted; it is final and never re-sent");
    return { state: "mined", hash: receipt.transactionHash, status: receipt.status };
  }

  async function awaitReceipt(rec: TxRecord): Promise<TxSendResult> {
    const hash = rec.hash!;
    let receipt: TransactionReceipt;
    try {
      // checkReplacement off: a receipt is only ever taken for our own hash, never for whatever else used the nonce
      receipt = await o.publicClient.waitForTransactionReceipt({ hash, checkReplacement: false, pollingInterval: o.receiptPollMs ?? 1_000, timeout: o.receiptTimeoutMs ?? 120_000 });
    } catch (err) {
      if (!(err instanceof WaitForTransactionReceiptTimeoutError)) throw err;
      o.log.info({ key: rec.key, hash, nonce: rec.nonce }, "no receipt yet; the transaction stays in flight");
      return { state: "waiting", reason: "transaction pending" };
    }
    return finish(rec, receipt);
  }

  /**
   * Caps the fees, signs, persists the signed hash, broadcasts, records the accepted version and waits for its receipt.
   * `atLeast` (replacements): if the caps keep the fees below it, nothing is signed or sent.
   */
  async function broadcast(
    rec: TxRecord, payload: { to: Address; data: Hex; value: bigint }, nonce: bigint, gas: bigint, wanted: Fees, kind: "sent" | "replacement" | "resent", atLeast?: Fees,
  ): Promise<TxSendResult> {
    const { fees, capped } = capFees(capDeps, gas, wanted);
    if (atLeast && (fees.maxFeePerGas < atLeast.maxFeePerGas || fees.maxPriorityFeePerGas < atLeast.maxPriorityFeePerGas)) {
      once(`${rec.key}:${nonce}:cap`, "error", { key: rec.key, nonce, hash: rec.hash, needed: atLeast, cap: fees },
        "TX FEE CAP: a stuck transaction cannot be replaced within MAX_FEE_PER_GAS_WEI / MAX_POST_COST_WEI; not sending, waiting");
      return { state: "waiting", reason: "fee cap: the replacement would exceed MAX_FEE_PER_GAS_WEI / MAX_POST_COST_WEI" };
    }
    if (capped) once(`${rec.key}:${nonce}:capped`, "warn", { key: rec.key, nonce, wanted, cap: fees }, "TX FEE CAP: fees lowered by MAX_FEE_PER_GAS_WEI / MAX_POST_COST_WEI; the transaction may be slow to confirm");
    const serializedTransaction = await sign(payload, nonce, gas, fees);
    const hash = keccak256(serializedTransaction);
    if (o.stillLeader && !(await o.stillLeader())) return { state: "waiting", reason: "lost lease" };
    // 1. persisted (signed, broadcast unconfirmed)   2. broadcast   3. promoted to the accepted version
    const pending: TxRecord = { ...rec, nonce, pendingHash: hash, sentAt: new Date(), status: "pending" };
    await o.store.save(pending);
    try {
      await o.publicClient.sendRawTransaction({ serializedTransaction });
    } catch (err) {
      const text = errText(err);
      // Known to the node = accepted, whatever the error says: checked FIRST, before any refusal handling may forget the
      // hash or give the nonce back. A provider can deliver our transaction and still answer with an error (a duplicate
      // delivery of a mined one answers "nonce too low"; a timeout after delivery; an automining dev node that reports a
      // reverted execution as an RPC error).
      const known = text.includes("already known") || text.includes("known transaction") || (await receiptOf(hash)) !== null || (await txOf(hash)) !== null;
      if (!known) {
        const firstSigning = kind === "sent";
        if (text.includes("underpriced") || (firstSigning && text.includes("nonce too low"))) {
          // refused, and the node provably does not know this hash: this version never got out. The first signing of a
          // key can also give its nonce back (no other version of it exists); a later one keeps it.
          await o.store.save(firstSigning ? { ...pending, nonce: null, pendingHash: null, sentAt: null } : { ...pending, pendingHash: null });
          o.log.warn({ key: rec.key, nonce, ...fees }, "node refused the transaction (underpriced / nonce too low); waiting");
          return { state: "waiting", reason: text.includes("underpriced") ? "replacement underpriced" : "nonce too low" };
        }
        throw err; // pendingHash stays: the next send checks whether it reached a node
      }
    }
    const accepted: TxRecord = { ...pending, hash, pendingHash: null, maxFeePerGas: fees.maxFeePerGas, maxPriorityFeePerGas: fees.maxPriorityFeePerGas };
    await o.store.save(accepted);
    o.log.info({ key: rec.key, hash, nonce, gas, ...fees }, `transaction ${kind}`);
    return awaitReceipt(accepted);
  }

  async function fresh(key: string, req: TxRequest): Promise<TxSendResult> {
    const gas = await estimateGas(req); // a reverting call throws here, before anything is persisted
    const [nonce, fees] = await Promise.all([o.publicClient.getTransactionCount({ address: account.address, blockTag: "pending" }), estimateFees()]);
    const rec: TxRecord = {
      key, nonce: null, hash: null, maxFeePerGas: null, maxPriorityFeePerGas: null, sentAt: null, pendingHash: null, status: "pending",
      payloadHash: txPayloadHash(req.to, req.data, req.value ?? 0n),
    };
    return broadcast(rec, { to: req.to, data: req.data, value: req.value ?? 0n }, BigInt(nonce), gas, fees, "sent");
  }

  async function resume(rec: TxRecord, req: TxRequest): Promise<TxSendResult> {
    const nonce = rec.nonce!;
    // the account nonce is read BEFORE the receipts: a nonce used meanwhile by our own transaction shows its receipt below
    const used = BigInt(await o.publicClient.getTransactionCount({ address: account.address, blockTag: "latest" }));
    for (const h of [rec.pendingHash, rec.hash]) {
      if (!h) continue;
      const receipt = await receiptOf(h);
      if (receipt) return finish(rec, receipt);
    }
    if (rec.pendingHash) {
      const ptx = await txOf(rec.pendingHash);
      if (ptx) {
        // the signed version did reach a node (the crash hit between broadcast and promotion): it becomes the accepted one
        rec = { ...rec, hash: rec.pendingHash, pendingHash: null, maxFeePerGas: ptx.maxFeePerGas ?? null, maxPriorityFeePerGas: ptx.maxPriorityFeePerGas ?? null };
        await o.store.save(rec);
      }
      // unknown to the node: it stays recorded (its receipt is checked first next time) until a new version replaces it
    }
    if (rec.hash) {
      const tx = await txOf(rec.hash);
      if (tx) {
        if (tx.blockNumber !== null) {
          const receipt = await receiptOf(rec.hash);
          return receipt ? finish(rec, receipt) : { state: "waiting", reason: "transaction pending" };
        }
        if (!same(tx.to, req.to) || !same(tx.input, req.data) || tx.value !== (req.value ?? 0n)) {
          throw new Error(`tx key ${rec.key} was sent with a different request; a key always names one transaction`);
        }
        if (ageMs(rec.sentAt) < replaceAfterMs) return awaitReceipt(rec);
        const accepted = rec.maxFeePerGas !== null && rec.maxPriorityFeePerGas !== null
          ? { maxFeePerGas: rec.maxFeePerGas, maxPriorityFeePerGas: rec.maxPriorityFeePerGas }
          : { maxFeePerGas: tx.maxFeePerGas ?? 0n, maxPriorityFeePerGas: tx.maxPriorityFeePerGas ?? 0n };
        const needed = bump(accepted);
        o.log.warn({ key: rec.key, hash: rec.hash, nonce, ageSec: Math.round(ageMs(rec.sentAt) / 1000) }, "transaction stuck; replacing it with the same nonce and higher fees");
        // the same payload and gas limit as the version in flight (already simulated; its own effect may be visible on a pending-state node)
        return broadcast(rec, { to: tx.to!, data: tx.input, value: tx.value }, nonce, tx.gas, higher(await estimateFees(), needed), "replacement", needed);
      }
    }
    // nothing of ours is known to the node: dropped, or never accepted
    if (used > nonce) {
      once(`${rec.key}:${nonce}:consumed`, "error", { key: rec.key, nonce, hash: rec.hash, pendingHash: rec.pendingHash, accountNonce: used },
        "TX NONCE CONSUMED: the nonce of this key was used by a transaction it does not track; not re-sending (a key never gets a second nonce). Check the effect on chain");
      return { state: "waiting", reason: "nonce consumed by another transaction; not re-sending" };
    }
    if (ageMs(rec.sentAt) < replaceAfterMs) return { state: "waiting", reason: "transaction not seen by the node yet; re-sent after REPLACE_AFTER_SEC" };
    // the re-send is signed from the caller's request: only when it provably is the key's original payload (sendOne
    // compared it with payloadHash). A record without payloadHash cannot be verified: fail closed.
    if (!rec.payloadHash) {
      once(`${rec.key}:${nonce}:nopayload`, "error", { key: rec.key, nonce, hash: rec.hash, pendingHash: rec.pendingHash },
        "TX PAYLOAD UNKNOWN: the record has no payloadHash, so a re-send of the dropped transaction cannot be checked against the original request; not re-sending");
      return { state: "waiting", reason: "payload hash missing; not re-sending" };
    }
    const est = await estimateFees();
    const wanted = rec.maxFeePerGas !== null && rec.maxPriorityFeePerGas !== null ? higher(est, bump({ maxFeePerGas: rec.maxFeePerGas, maxPriorityFeePerGas: rec.maxPriorityFeePerGas })) : est;
    const gas = await estimateGas(req);
    o.log.warn({ key: rec.key, hash: rec.hash, pendingHash: rec.pendingHash, nonce }, "transaction unknown to the node (dropped or never accepted); re-sending with the same nonce");
    return broadcast(rec, { to: req.to, data: req.data, value: req.value ?? 0n }, nonce, gas, wanted, "resent");
  }

  async function sendOne(key: string, req: TxRequest): Promise<TxSendResult> {
    await checkChain();
    const rec = await o.store.load(key);
    if (rec?.payloadHash && !same(rec.payloadHash, txPayloadHash(req.to, req.data, req.value ?? 0n))) {
      o.log.error({ key, nonce: rec.nonce, hash: rec.hash }, "TX KEY REUSED: a send carries a different request than the one this key was signed for; refused");
      throw new Error(`tx key ${key} was sent with a different request; a key always names one transaction`);
    }
    if (rec && rec.status !== "pending") {
      if (!rec.hash) throw new Error(`tx key ${key} is ${rec.status} without a hash`);
      return { state: "mined", hash: rec.hash, status: rec.status === "mined" ? "success" : "reverted" };
    }
    if (!rec || rec.nonce === null) return fresh(key, req);
    return resume(rec, req);
  }

  return {
    send(key, req) {
      const run = queue.then(() => sendOne(key, req));
      queue = run.catch(() => undefined);
      return run;
    },
  };
}

/** An in-memory TxStore (tests, scripts). Records are copied in and out, as a database would. */
export function createMemoryTxStore(): TxStore {
  const rows = new Map<string, TxRecord>();
  const copy = (r: TxRecord): TxRecord => ({ ...r, sentAt: r.sentAt ? new Date(r.sentAt.getTime()) : null });
  return {
    async load(key) {
      const r = rows.get(key);
      return r ? copy(r) : null;
    },
    async save(r) {
      rows.set(r.key, copy(r));
    },
  };
}
