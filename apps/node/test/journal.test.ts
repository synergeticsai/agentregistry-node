import { after, test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { getAddress, type Address, type PublicClient } from "viem";
import { SparseMerkleTree, ZERO, branchValueHash, type Hex } from "@ar/merkle";
import { drandRound } from "@ar/verify/quicknet";
import { runCli } from "../src/cli.js";
import { DEPLOYMENT_FILE_NAME, type PinnedDeployment } from "../src/deployment.js";
import { createKeys, publicKeys } from "../src/keys.js";
import { createLogger } from "../src/log.js";
import { createAnswerSigner } from "../src/resolver/answer.js";
import { JOURNAL_FORMAT, JournalImportError, createSigningJournal, exportJournal, importJournal, type JournalEntry } from "../src/resolver/journal.js";
import { openStore } from "../src/store.js";
import { VerifiedState } from "../src/sync/trees.js";

/**
 * P4 Task 15B (SECURITY-CRITICAL, ruling P4-R-DS): the signing journal. Two different signed answers for the same
 * (signer, epoch, registry, agent key) is a double sign (100 % slash + ban under the token paper), so every answer is
 * journalled durably before its signature exists, a conflicting one is refused (SIGN REFUSED CONFLICT), the journal
 * survives restarts and moves between hosts by export / import (EIP-3076 style), and a journal that cannot be written
 * means no signature.
 */

const dirs: string[] = [];
const tmp = () => { const d = mkdtempSync(join(tmpdir(), "ar-node-journal-")); dirs.push(d); return d; };
after(() => { for (const d of dirs) rmSync(d, { recursive: true, force: true }); });

const H = (c: string) => `0x${c.repeat(64 / c.length)}` as Hex;
const SIGNER = "0x00000000000000000000000000000000000000B2" as Address;
const OTHER_SIGNER = "0x00000000000000000000000000000000000000B3" as Address;
const NETWORK = { chainId: 31337, faultVerifier: "0x00000000000000000000000000000000000000d4" as Address };
const REG = H("01");
const K = H("0a");
const entry = (o: Partial<JournalEntry> = {}): JournalEntry => ({ epoch: 10n, registryId: REG, key: K, present: false, valueHash: ZERO, root: H("aa"), ...o });

function logSpy() {
  const lines: string[] = [];
  return { lines, log: createLogger("debug", (l) => lines.push(l)) };
}

// ------------------------------------------------------------------------------------------------ journal

test("record: the first answer is journalled, the same answer again is fine, a different one is refused and counted", () => {
  const store = openStore(tmp());
  const { lines, log } = logSpy();
  const j = createSigningJournal({ store, signer: SIGNER, log });
  assert.equal(j.size(), 0);
  assert.equal(j.record(entry()), "ok");
  assert.equal(j.record(entry()), "ok", "an identical re-sign is allowed");
  assert.equal(j.size(), 1);
  // same (epoch, registry, key): another value, another presence, another root are all conflicts
  assert.equal(j.record(entry({ present: true, valueHash: H("bb") })), "conflict");
  assert.equal(j.record(entry({ root: H("cc") })), "conflict");
  assert.equal(j.record(entry({ present: true })), "conflict");
  assert.equal(j.conflicts(), 3);
  assert.equal(j.size(), 1, "a refused answer is never written");
  const refusals = lines.filter((l) => l.includes("SIGN REFUSED CONFLICT"));
  assert.equal(refusals.length, 3);
  assert.equal(JSON.parse(refusals[0]!).level, "error");
  // other epochs, registries, keys and signers are other slots
  assert.equal(j.record(entry({ epoch: 11n, present: true, valueHash: H("bb") })), "ok");
  assert.equal(j.record(entry({ key: H("0b"), present: true, valueHash: H("bb") })), "ok");
  assert.equal(createSigningJournal({ store, signer: OTHER_SIGNER, log }).record(entry({ present: true, valueHash: H("bb") })), "ok");
  assert.equal(j.size(), 3, "size counts this signer's entries");
  store.close();
});

test("restart: the journal survives the store being closed and opened again, and keeps refusing", () => {
  const dir = tmp();
  let store = openStore(dir);
  createSigningJournal({ store, signer: SIGNER }).record(entry());
  store.close();
  store = openStore(dir);
  const j = createSigningJournal({ store, signer: SIGNER });
  assert.equal(j.size(), 1);
  assert.equal(j.record(entry({ present: true, valueHash: H("bb") })), "conflict");
  assert.equal(j.record(entry()), "ok");
  store.close();
});

test("prune: entries below the horizon go, the floor rises (never falls), and nothing below it is ever signed", () => {
  const dir = tmp();
  let store = openStore(dir);
  let j = createSigningJournal({ store, signer: SIGNER });
  for (const e of [5n, 6n, 7n, 8n]) assert.equal(j.record(entry({ epoch: e })), "ok");
  assert.equal(j.floor(), 0n);
  assert.equal(j.prune(7n), 2);
  assert.equal(j.size(), 2);
  assert.equal(j.floor(), 7n);
  assert.equal(j.record(entry({ epoch: 6n })), "below_floor", "a pruned epoch can never be signed again");
  assert.equal(j.prune(3n), 0, "a lower horizon changes nothing");
  assert.equal(j.floor(), 7n);
  store.close();
  store = openStore(dir);
  j = createSigningJournal({ store, signer: SIGNER });
  assert.equal(j.floor(), 7n, "the floor survives a restart");
  assert.equal(j.record(entry({ epoch: 6n })), "below_floor");
  assert.equal(j.record(entry({ epoch: 7n })), "ok");
  store.close();
});

test("a large epoch (50k entries): record() stays fast (the epoch's root is one key probe, never a scan) and another root is still refused", () => {
  // fix r1 I1: every new slot checks the epoch's pinned root; a scan of the epoch's rows made each /resolve of a new
  // (random, absent) DID cost O(rows in the epoch) on the event loop: an unauthenticated DoS
  const store = openStore(tmp());
  const { lines, log } = logSpy();
  const j = createSigningJournal({ store, signer: SIGNER, log });
  const s = SIGNER.toLowerCase();
  const ins = store.db.prepare("INSERT INTO sign_journal (signer, epoch, registry_id, key, present, value_hash, root, at) VALUES (?, ?, ?, ?, 0, ?, ?, 0)");
  store.transaction(() => {
    for (let i = 0; i < 50_000; i++) ins.run(s, 10n, REG, `0x${i.toString(16).padStart(64, "0")}`, ZERO, H("aa"));
  });
  const keyOf = (i: number) => `0x${i.toString(16).padStart(64, "f")}` as Hex;
  const time = (epoch: bigint, from: number) => {
    const t0 = performance.now();
    for (let i = 0; i < 20; i++) assert.equal(j.record(entry({ epoch, key: keyOf(from + i) })), "ok");
    return performance.now() - t0;
  };
  const small = time(11n, 1_000); // an epoch with (almost) nothing in it
  const large = time(10n, 2_000); // the 50k-entry epoch
  assert.ok(large < small * 3 + 250, `20 records in a 50k-entry epoch took ${large.toFixed(0)} ms, in an empty one ${small.toFixed(0)} ms`);
  // the pin still holds: a new key of the large epoch with another root is a conflict, and the log names the pinned root
  assert.equal(j.record(entry({ epoch: 10n, key: keyOf(3_000), root: H("cc") })), "conflict");
  assert.equal(j.record(entry({ epoch: 11n, key: keyOf(3_001), root: H("cc") })), "conflict");
  const refusal = JSON.parse(lines.find((l) => l.includes("SIGN REFUSED CONFLICT"))!);
  assert.equal(refusal.journalled.root, H("aa"));
  assert.equal(j.conflicts(), 2);
  store.close();
});

test("a store from before the journal is upgraded (schema version 2) and a newer one is refused", () => {
  const dir = tmp();
  const store = openStore(dir);
  assert.equal(store.getMeta("schema_version"), "2");
  store.setMeta("schema_version", "3");
  store.close();
  assert.throws(() => openStore(dir), /newer than this node/);
});

// ------------------------------------------------------------------------------------------------ export / import

test("export -> import on a new host keeps the protection; the format is the documented interchange format", () => {
  const a = openStore(tmp());
  const ja = createSigningJournal({ store: a, signer: SIGNER });
  ja.record(entry());
  ja.record(entry({ epoch: 11n, key: H("0b"), present: true, valueHash: H("bb") }));
  ja.prune(9n);
  const file = exportJournal(a, SIGNER, NETWORK);
  assert.equal(file.format, JOURNAL_FORMAT);
  assert.equal(file.version, 1);
  assert.equal(file.metadata.signer, getAddress(SIGNER));
  assert.equal(file.metadata.chainId, 31337);
  assert.equal(file.metadata.faultVerifier.toLowerCase(), NETWORK.faultVerifier);
  assert.equal(file.metadata.floorEpoch, "9");
  assert.equal(file.entries.length, 2);
  assert.deepEqual(file.entries[0], { epoch: "10", registryId: REG, key: K, present: false, valueHash: ZERO, root: H("aa") });
  // JSON round trip, as a file moved between hosts
  const moved = JSON.parse(JSON.stringify(file)) as unknown;

  const b = openStore(tmp());
  assert.deepEqual(importJournal(b, moved, { signer: SIGNER, network: NETWORK }), { added: 2, same: 0, node: "none" });
  const jb = createSigningJournal({ store: b, signer: SIGNER });
  assert.equal(jb.size(), 2);
  assert.equal(jb.floor(), 9n);
  assert.equal(jb.record(entry({ present: true, valueHash: H("cc") })), "conflict", "the new host refuses what the old one would have");
  assert.equal(jb.record(entry()), "ok");
  assert.equal(jb.record(entry({ epoch: 8n })), "below_floor");
  // importing the same file again: everything is already there
  assert.deepEqual(importJournal(b, moved, { signer: SIGNER, network: NETWORK }), { added: 0, same: 2, node: "none" });
  a.close();
  b.close();
});

test("the export carries the node's id and key version; an import restores them into an unregistered data dir only", () => {
  // fix r1 M6: node_id and key_version live in node.db meta; a new host that imports the journal must be able to start
  const NODE_ID = "6b1f0d4e-2f43-4b8a-9d55-3f1d8c2a7e10";
  const a = openStore(tmp());
  a.setMeta("node_id", NODE_ID);
  a.setMeta("key_version", "3");
  createSigningJournal({ store: a, signer: SIGNER }).record(entry());
  const file = exportJournal(a, SIGNER, NETWORK);
  assert.equal(file.metadata.nodeId, NODE_ID);
  assert.equal(file.metadata.keyVersion, 3);
  const moved = JSON.parse(JSON.stringify(file)) as Record<string, any>;
  const imp = (st: ReturnType<typeof openStore>, raw: unknown = moved) => importJournal(st, raw, { signer: SIGNER, network: NETWORK });

  // a new host (no node id yet): both are restored
  const b = openStore(tmp());
  assert.deepEqual(imp(b), { added: 1, same: 0, node: "restored" });
  assert.equal(b.getMeta("node_id"), NODE_ID);
  assert.equal(b.getMeta("key_version"), "3");
  // the same node with an older key version: raised; never lowered
  b.setMeta("key_version", "2");
  assert.equal(imp(b).node, "same");
  assert.equal(b.getMeta("key_version"), "3");
  b.setMeta("key_version", "5");
  imp(b);
  assert.equal(b.getMeta("key_version"), "5");
  // a data dir registered as another node: its identity is never replaced (the journal still merges)
  const c = openStore(tmp());
  c.setMeta("node_id", "11111111-2222-4333-8444-555555555555");
  c.setMeta("key_version", "1");
  assert.deepEqual(imp(c), { added: 1, same: 0, node: "other" });
  assert.equal(c.getMeta("node_id"), "11111111-2222-4333-8444-555555555555");
  assert.equal(c.getMeta("key_version"), "1");
  // an export of an unregistered data dir has neither; importing it changes no identity
  const unregistered = openStore(tmp());
  const plain = exportJournal(unregistered, SIGNER, NETWORK);
  unregistered.close();
  assert.equal("nodeId" in plain.metadata, false);
  const d = openStore(tmp());
  assert.equal(imp(d, JSON.parse(JSON.stringify(plain))).node, "none");
  assert.equal(d.getMeta("node_id"), null);
  // malformed identity fields refuse the whole file
  for (const meta of [{ nodeId: "not-a-uuid" }, { nodeId: NODE_ID.toUpperCase() }, { keyVersion: 0 }, { keyVersion: "3" }, { keyVersion: 1.5 }]) {
    const e = openStore(tmp());
    assert.throws(() => imp(e, { ...moved, metadata: { ...moved.metadata, ...meta } }), JournalImportError, JSON.stringify(meta));
    assert.equal(e.getMeta("node_id"), null);
    assert.equal(createSigningJournal({ store: e, signer: SIGNER }).size(), 0);
    e.close();
  }
  for (const st of [a, b, c, d]) st.close();
});

test("import merges conservatively: a conflicting entry refuses the whole import and nothing is dropped or written", () => {
  const b = openStore(tmp());
  const jb = createSigningJournal({ store: b, signer: SIGNER });
  jb.record(entry({ epoch: 20n }));
  jb.prune(15n);
  const fileOf = (entries: unknown[], meta: Record<string, unknown> = {}) => ({
    format: JOURNAL_FORMAT, version: 1,
    metadata: { signer: SIGNER, chainId: NETWORK.chainId, faultVerifier: NETWORK.faultVerifier, floorEpoch: "0", exportedAt: new Date().toISOString(), ...meta },
    entries,
  });
  const wire = (e: JournalEntry) => ({ ...e, epoch: e.epoch.toString() });
  const conflicting = fileOf([wire(entry({ epoch: 30n })), wire(entry({ epoch: 20n, present: true, valueHash: H("bb") }))]);
  assert.throws(() => importJournal(b, conflicting, { signer: SIGNER, network: NETWORK }), (e: unknown) => e instanceof JournalImportError && /conflict/i.test((e as Error).message));
  assert.equal(jb.size(), 1, "the non-conflicting entry of a refused file is not written either");
  assert.equal(jb.record(entry({ epoch: 20n })), "ok", "the local entry is still there");
  // a file that holds two different answers for one slot is refused
  assert.throws(() => importJournal(b, fileOf([wire(entry({ epoch: 31n })), wire(entry({ epoch: 31n, root: H("cc") }))]), { signer: SIGNER, network: NETWORK }), JournalImportError);
  // another signer's or another network's journal is refused
  assert.throws(() => importJournal(b, fileOf([wire(entry({ epoch: 32n }))], { signer: OTHER_SIGNER }), { signer: SIGNER, network: NETWORK }), /signer/);
  assert.throws(() => importJournal(b, fileOf([wire(entry({ epoch: 32n }))], { chainId: 8453 }), { signer: SIGNER, network: NETWORK }), /network|chain/);
  assert.throws(() => importJournal(b, fileOf([wire(entry({ epoch: 32n }))], { faultVerifier: "0x00000000000000000000000000000000000000d5" }), { signer: SIGNER, network: NETWORK }), /network|FaultVerifier/i);
  // malformed files and entries are refused
  for (const bad of [null, "x", {}, { ...fileOf([]), format: "other" }, { ...fileOf([]), version: 2 }, fileOf([{ ...wire(entry()), epoch: "-1" }]),
    fileOf([{ ...wire(entry()), valueHash: "0x12" }]), fileOf([{ ...wire(entry()), present: "yes" }]), fileOf([], { floorEpoch: "1.5" })]) {
    assert.throws(() => importJournal(b, bad, { signer: SIGNER, network: NETWORK }), JournalImportError, JSON.stringify(bad)?.slice(0, 80));
  }
  assert.equal(jb.size(), 1);
  // a higher imported floor is taken; a lower one never lowers the local floor
  importJournal(b, fileOf([], { floorEpoch: "18" }), { signer: SIGNER, network: NETWORK });
  assert.equal(jb.floor(), 18n);
  importJournal(b, fileOf([], { floorEpoch: "3" }), { signer: SIGNER, network: NETWORK });
  assert.equal(jb.floor(), 18n);
  b.close();
});

// ------------------------------------------------------------------------------------------------ the signer

const deployment = { chainId: 31337, contracts: { RootAnchor: "0x00000000000000000000000000000000000000c3", FaultVerifier: NETWORK.faultVerifier } } as unknown as PinnedDeployment;

/** a fake RootAnchor whose root of every epoch is `chain.root` (settable: a reorg / re-anchoring changes it) */
function fakeChain() {
  const chain = { root: ZERO as Hex, reads: 0 };
  const publicClient = {
    readContract: async (a: { functionName: string }) => {
      chain.reads++;
      return a.functionName === "rootAt" ? chain.root : false;
    },
  } as unknown as PublicClient;
  return { chain, publicClient };
}

/** a real epoch state: registry REG holds `others` (so K is absent: a signed non-inclusion answer, no leaf needed) */
function stateOf(epoch: bigint, others: Hex[]): VerifiedState {
  const branch = new SparseMerkleTree();
  for (const k of others) branch.set(k, H("ee"));
  const rootTree = new SparseMerkleTree();
  rootTree.set(REG, branchValueHash(branch.root, BigInt(branch.size), epoch));
  return new VerifiedState(epoch, rootTree.root, rootTree, new Map([[REG, branch]]), { chainId: 31337, contract: deployment.contracts.RootAnchor, txHash: null }, { getLeaf: () => null });
}

const round = () => drandRound(Date.now() / 1000);
/** a gate that always allows (the gate itself is tested in signing-gate.test.ts) */
const OPEN = { allowed: () => true };
const rid = () => H(Math.floor(Math.random() * 16).toString(16));

test("signFor journals before signing; after a restart a conflicting answer (re-anchored root) is refused and never signed", async () => {
  const dir = tmp();
  const { chain, publicClient } = fakeChain();
  let signatures = 0;
  const account = { signTypedData: async () => { signatures++; return "0x01" as Hex; } };
  const s1 = stateOf(10n, [H("0c")]);
  chain.root = s1.root;
  let store = openStore(dir);
  let journal = createSigningJournal({ store, signer: SIGNER });
  let signer = createAnswerSigner({ publicClient, deployment, account, cacheMs: 0, journal, gate: OPEN });
  const r1 = await signer.signFor(s1, REG, K, round(), rid());
  assert.ok("answer" in r1, "refused" in r1 ? r1.refused : "");
  assert.equal(r1.answer.present, false);
  assert.equal(journal.size(), 1, "journalled");
  assert.ok("answer" in (await signer.signFor(s1, REG, K, round(), rid())), "the same answer again (another request) is signed");
  assert.equal(signatures, 2);
  store.close();

  // the node restarts; epoch 10 now has another root (a reorg re-anchored it) and the node rebuilt its state from it
  store = openStore(dir);
  journal = createSigningJournal({ store, signer: SIGNER });
  signer = createAnswerSigner({ publicClient, deployment, account, cacheMs: 0, journal, gate: OPEN });
  const s2 = stateOf(10n, [H("0d")]);
  chain.root = s2.root;
  assert.deepEqual(await signer.signFor(s2, REG, K, round(), rid()), { refused: "conflict" });
  assert.equal(signatures, 2, "nothing was signed");
  assert.equal(journal.conflicts(), 1);
  store.close();
});

test("an answer signer cannot be built without a journal and a gate (no unprotected signer)", () => {
  // fix r1 M3: both are required; a caller that leaves one out gets an error, never a signer that skips the protection
  const { publicClient } = fakeChain();
  const account = { signTypedData: async () => "0x01" as Hex };
  const store = openStore(tmp());
  const journal = createSigningJournal({ store, signer: SIGNER });
  const build = (o: Record<string, unknown>) => () => createAnswerSigner({ publicClient, deployment, account, ...o } as unknown as Parameters<typeof createAnswerSigner>[0]);
  assert.throws(build({ gate: OPEN }), /journal/);
  assert.throws(build({ journal }), /gate/);
  assert.throws(build({}), /journal/);
  assert.throws(build({ journal: {}, gate: OPEN }), /journal/);
  assert.throws(build({ journal, gate: {} }), /gate/);
  assert.doesNotThrow(build({ journal, gate: OPEN }));
  store.close();
});

test("journal write failure = no signature (fail closed)", async () => {
  const dir = tmp();
  const { chain, publicClient } = fakeChain();
  let signatures = 0;
  const account = { signTypedData: async () => { signatures++; return "0x01" as Hex; } };
  const s = stateOf(10n, [H("0c")]);
  chain.root = s.root;
  const store = openStore(dir);
  const journal = createSigningJournal({ store, signer: SIGNER });
  const signer = createAnswerSigner({ publicClient, deployment, account, cacheMs: 0, journal, gate: OPEN });
  store.close(); // the database is gone: every journal write throws
  await assert.rejects(signer.signFor(s, REG, K, round(), rid()));
  assert.equal(signatures, 0);
  // a journal whose write throws for any other reason (disk full, I/O error) also stops the signature
  const store2 = openStore(tmp());
  const failing = createSigningJournal({ store: store2, signer: SIGNER });
  store2.db.exec("CREATE TRIGGER no_writes BEFORE INSERT ON sign_journal BEGIN SELECT RAISE(ABORT, 'disk I/O error'); END;");
  const signer2 = createAnswerSigner({ publicClient, deployment, account, cacheMs: 0, journal: failing, gate: OPEN });
  await assert.rejects(signer2.signFor(s, REG, K, round(), rid()), /disk I\/O error/);
  assert.equal(signatures, 0);
  store2.close();
});

test("the signing gate: held -> refused before any chain read; closing it mid-request stops the signature", async () => {
  const { chain, publicClient } = fakeChain();
  let signatures = 0;
  const account = { signTypedData: async () => { signatures++; return "0x01" as Hex; } };
  const s = stateOf(10n, [H("0c")]);
  chain.root = s.root;
  const store = openStore(tmp());
  const journal = createSigningJournal({ store, signer: SIGNER });
  let open = false;
  const signer = createAnswerSigner({ publicClient, deployment, account, cacheMs: 0, journal, gate: { allowed: () => open } });
  assert.deepEqual(await signer.signFor(s, REG, K, round(), rid()), { refused: "held" });
  assert.equal(chain.reads, 0, "no chain read while held");
  open = true;
  assert.ok("answer" in (await signer.signFor(s, REG, K, round(), rid())));
  // the gate closes while the guard sequence waits on the chain (a duplicate instance appeared)
  const closing = { readContract: async (a: { functionName: string }) => { open = false; return a.functionName === "rootAt" ? chain.root : false; } } as unknown as PublicClient;
  const signer2 = createAnswerSigner({ publicClient: closing, deployment, account, cacheMs: 0, journal, gate: { allowed: () => open } });
  open = true;
  assert.deepEqual(await signer2.signFor(s, REG, H("0f"), round(), rid()), { refused: "held" });
  assert.equal(signatures, 1);
  assert.equal(journal.size(), 1, "a held answer is not journalled either");
  store.close();
});

// ------------------------------------------------------------------------------------------------ CLI

function hostDir(): string {
  const dir = tmp();
  createKeys(dir);
  const d = { chainId: 31337, contracts: Object.fromEntries(["RootAnchor", "RegistryDirectory", "OperatorStaking", "FaultVerifier", "WorkPool", "USDC"].map((n, i) => [n, `0x${(i + 1).toString(16).padStart(40, "0")}`])), rootRegistryId: H("09") };
  d.contracts.FaultVerifier = NETWORK.faultVerifier;
  writeFileSync(join(dir, DEPLOYMENT_FILE_NAME), JSON.stringify(d));
  return dir;
}
async function ar(dir: string, args: string[]) {
  const out: string[] = [];
  const err: string[] = [];
  const code = await runCli(args, { env: { DATA_DIR: dir }, out: (s) => out.push(s), err: (s) => err.push(s) });
  return { code, out: out.join("\n"), err: err.join("\n") };
}

test("ar journal export | import: moving a node to a new host keeps its journal", async () => {
  const oldHost = hostDir();
  const signer = publicKeys(oldHost).signerAddress;
  let store = openStore(oldHost);
  const j = createSigningJournal({ store, signer });
  j.record(entry());
  j.record(entry({ epoch: 12n, present: true, valueHash: H("bb") }));
  store.close();
  const file = join(tmp(), "journal.json");
  const ex = await ar(oldHost, ["journal", "export", "--out", file]);
  assert.equal(ex.code, 0, ex.err);
  const doc = JSON.parse(readFileSync(file, "utf8"));
  assert.equal(doc.format, JOURNAL_FORMAT);
  assert.equal(doc.entries.length, 2);
  assert.equal((await ar(oldHost, ["journal", "export", "--out", file])).code, 1, "never overwrites a file");

  // the new host: the same keys (copied), an empty store
  const newHost = tmp();
  for (const f of ["ed25519.json", "signer.json"]) writeFileSync(join(newHost, f), readFileSync(join(oldHost, f)), { mode: 0o600 });
  const im = await ar(newHost, ["journal", "import", "--in", file]);
  assert.equal(im.code, 0, im.err);
  assert.match(im.out, /2 entries added/);
  store = openStore(newHost);
  const jn = createSigningJournal({ store, signer });
  assert.equal(jn.record(entry({ present: true, valueHash: H("cc") })), "conflict");
  assert.equal(jn.record(entry({ epoch: 12n, present: true, valueHash: H("bb") })), "ok");
  store.close();

  // a host with other keys refuses the file
  const stranger = hostDir();
  const no = await ar(stranger, ["journal", "import", "--in", file]);
  assert.equal(no.code, 1);
  assert.match(no.err, /signer/);
});
