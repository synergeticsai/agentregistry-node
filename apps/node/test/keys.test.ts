import { after, test } from "node:test";
import assert from "node:assert/strict";
import { createPublicKey, sign as edSign, verify as edVerify } from "node:crypto";
import { chmodSync, copyFileSync, existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { inspect } from "node:util";
import { verifyMessage, type Hex } from "viem";
import {
  KEY_FILES, abandonRotation, confirmEd25519, confirmSigner, createKeys, loadKeys, publicKeys, rotateEd25519, rotateSigner,
} from "../src/keys.js";

/**
 * P4 Task 9A: operator-held node keys. ed25519.json (request signing) and signer.json (secp256k1, the EVM signer) are
 * written mode 0600; with NODE_KEY_PASSPHRASE their contents are scrypt + AES-256-GCM encrypted. The file mode is only
 * asserted on POSIX: Windows has no POSIX permission bits (chmod there only toggles read-only).
 */

const POSIX = process.platform !== "win32";
const PASS = "correct horse battery staple";
const dirs: string[] = [];
const tmp = () => { const d = mkdtempSync(join(tmpdir(), "ar-node-keys-")); dirs.push(d); return d; };
after(() => { for (const d of dirs) rmSync(d, { recursive: true, force: true }); });

/** collects the logger's warnings */
function recorder() {
  const lines: string[] = [];
  const log = { warn: (obj: Record<string, unknown>, msg: string) => { lines.push(`${msg} ${JSON.stringify(obj)}`); } };
  return { log, lines };
}

/** the raw secret material of loaded keys (seed as base64url / hex, signer key as hex), to search files and logs for */
function secretsOf(dir: string, passphrase?: string) {
  const k = loadKeys(dir, passphrase);
  const seed = Buffer.from(k.ed25519.privateKey.export({ format: "der", type: "pkcs8" }).subarray(-32));
  return { k, needles: [seed.toString("base64url"), seed.toString("hex"), seed.toString("base64")] };
}

function signsAndVerifies(dir: string, passphrase?: string) {
  const k = loadKeys(dir, passphrase);
  const msg = Buffer.from("hello node", "utf8");
  const sig = edSign(null, msg, k.ed25519.privateKey);
  const pub = createPublicKey({ key: Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), Buffer.from(k.ed25519.publicKey, "base64url")]), format: "der", type: "spki" });
  assert.ok(edVerify(null, msg, pub, sig), "the Ed25519 private key matches the stored public key");
  return k;
}
test("keys files are 0600 and encrypted with a passphrase", async () => {
  // unencrypted (no passphrase): readable JSON, mode 0600, and a warning on load
  const plain = tmp();
  const created = createKeys(plain);
  assert.match(created.ed25519PublicKey, /^[A-Za-z0-9_-]{43}$/);
  assert.match(created.signerAddress, /^0x[0-9a-fA-F]{40}$/);
  for (const f of [KEY_FILES.ed25519, KEY_FILES.signer]) {
    assert.ok(existsSync(join(plain, f)), f);
    if (POSIX) assert.equal(statSync(join(plain, f)).mode & 0o777, 0o600, `${f} is mode 0600`);
  }
  const rec = recorder();
  const k = loadKeys(plain, undefined, rec.log);
  assert.equal(k.ed25519.publicKey, created.ed25519PublicKey);
  assert.equal(k.signer.address, created.signerAddress);
  assert.equal(rec.lines.length, 1, "one warning when NODE_KEY_PASSPHRASE is unset");
  assert.match(rec.lines[0]!, /NODE_KEY_PASSPHRASE/);
  signsAndVerifies(plain);
  const sig = await k.signer.account.signMessage({ message: "hi" });
  assert.ok(await verifyMessage({ address: k.signer.address, message: "hi", signature: sig }), "the signer key matches its address");
  assert.deepEqual(publicKeys(plain), { ed25519PublicKey: created.ed25519PublicKey, signerAddress: created.signerAddress, encrypted: false, pending: { ed25519PublicKey: null, signerAddress: null } });

  // keys never show up when the loaded object is logged or inspected
  const plainSecrets = secretsOf(plain);
  const printed = `${JSON.stringify(plainSecrets.k)} ${inspect(plainSecrets.k, { depth: 10, showHidden: true })}`;
  for (const n of plainSecrets.needles) assert.ok(!printed.includes(n), "the Ed25519 seed is not printable");
  assert.ok(!/0x[0-9a-f]{64}/i.test(printed.replace(/0x04[0-9a-f]{128}/gi, "")), "no 32-byte hex secret is printable");

  // never overwritten
  assert.throws(() => createKeys(plain), /already exist/);

  // encrypted: no secret in the files, wrong / missing passphrase refused, right one loads, no warning
  const enc = tmp();
  const ec = createKeys(enc, PASS);
  for (const f of [KEY_FILES.ed25519, KEY_FILES.signer]) {
    if (POSIX) assert.equal(statSync(join(enc, f)).mode & 0o777, 0o600, `${f} is mode 0600`);
    const body = JSON.parse(readFileSync(join(enc, f), "utf8"));
    assert.equal(body.encrypted.kdf, "scrypt");
    assert.equal(body.encrypted.cipher, "aes-256-gcm");
    assert.equal(body.privateKey, undefined);
  }
  const encSecrets = secretsOf(enc, PASS);
  const raw = readFileSync(join(enc, KEY_FILES.ed25519), "utf8") + readFileSync(join(enc, KEY_FILES.signer), "utf8");
  for (const n of encSecrets.needles) assert.ok(!raw.includes(n), "the Ed25519 seed is not in the encrypted files");
  assert.ok(!/0x[0-9a-f]{64}/i.test(raw), "the signer key is not in the encrypted files");
  assert.deepEqual(publicKeys(enc), { ed25519PublicKey: ec.ed25519PublicKey, signerAddress: ec.signerAddress, encrypted: true, pending: { ed25519PublicKey: null, signerAddress: null } });
  assert.throws(() => loadKeys(enc), /NODE_KEY_PASSPHRASE/);
  assert.throws(() => loadKeys(enc, "not the passphrase"), /passphrase/);
  const rec2 = recorder();
  const ek = loadKeys(enc, PASS, rec2.log);
  assert.equal(ek.ed25519.publicKey, ec.ed25519PublicKey);
  assert.equal(ek.signer.address, ec.signerAddress);
  assert.equal(rec2.lines.length, 0, "no warning with a passphrase");
  signsAndVerifies(enc, PASS);

  // a passphrase set over plaintext files is refused (fail closed), and a tampered ciphertext / public field is refused
  assert.throws(() => loadKeys(plain, PASS), /not encrypted/);
  const file = join(enc, KEY_FILES.ed25519);
  const original = readFileSync(file, "utf8");
  const body = JSON.parse(original);
  const flip = (s: string) => { const b = Buffer.from(s, "base64url"); b[0] = b[0]! ^ 1; return b.toString("base64url"); };
  writeFileSync(file, JSON.stringify({ ...body, encrypted: { ...body.encrypted, data: flip(body.encrypted.data) } }));
  if (POSIX) chmodSync(file, 0o600);
  assert.throws(() => loadKeys(enc, PASS), /passphrase|corrupt/);
  writeFileSync(file, JSON.stringify({ ...body, publicKey: plainSecrets.k.ed25519.publicKey }));
  if (POSIX) chmodSync(file, 0o600);
  assert.throws(() => loadKeys(enc, PASS), /passphrase|corrupt/, "the public key is bound to the ciphertext");
  writeFileSync(file, JSON.stringify({ ...body, encrypted: { ...body.encrypted, N: 2 ** 30 } }));
  if (POSIX) chmodSync(file, 0o600);
  assert.throws(() => loadKeys(enc, PASS), /scrypt|key file/, "absurd scrypt parameters are refused before deriving");
  writeFileSync(file, original);
  if (POSIX) chmodSync(file, 0o600);
  assert.equal(loadKeys(enc, PASS).ed25519.publicKey, ec.ed25519PublicKey);

  // a key file other users can read is refused (POSIX only)
  if (POSIX) {
    chmodSync(join(plain, KEY_FILES.signer), 0o644);
    assert.throws(() => loadKeys(plain), /0600|other users/);
    chmodSync(join(plain, KEY_FILES.signer), 0o600);
  }
  // a plaintext file whose private key does not match its public key is refused
  const sf = join(plain, KEY_FILES.signer);
  const sbody = JSON.parse(readFileSync(sf, "utf8"));
  writeFileSync(sf, JSON.stringify({ ...sbody, address: "0x" + "11".repeat(20) }));
  if (POSIX) chmodSync(sf, 0o600);
  assert.throws(() => loadKeys(plain), /does not match/);
});

test("rotation keeps the previous key until confirmed", () => {
  for (const passphrase of [undefined, PASS]) {
    const dir = tmp();
    const created = createKeys(dir, passphrase);

    // Ed25519: a pending key next to the current one; requests keep using the current key
    const r1 = rotateEd25519(dir, passphrase);
    assert.notEqual(r1.publicKey, created.ed25519PublicKey);
    assert.ok(existsSync(join(dir, KEY_FILES.ed25519Pending)));
    if (POSIX) assert.equal(statSync(join(dir, KEY_FILES.ed25519Pending)).mode & 0o777, 0o600);
    let k = loadKeys(dir, passphrase);
    assert.equal(k.ed25519.publicKey, created.ed25519PublicKey, "the current key is unchanged");
    assert.equal(k.pending.ed25519?.publicKey, r1.publicKey, "the pending key is loaded too (to recover a lost confirmation)");
    assert.equal(rotateEd25519(dir, passphrase).publicKey, r1.publicKey, "rotating again re-offers the same pending key");
    assert.throws(() => confirmEd25519(dir, created.ed25519PublicKey, passphrase), /pending/, "confirming a key that is not the pending one is refused");
    confirmEd25519(dir, r1.publicKey, passphrase);
    k = loadKeys(dir, passphrase);
    assert.equal(k.ed25519.publicKey, r1.publicKey, "confirmed: the new key is current");
    assert.equal(k.pending.ed25519, null);
    assert.ok(!existsSync(join(dir, KEY_FILES.ed25519Pending)));
    assert.throws(() => confirmEd25519(dir, r1.publicKey, passphrase), /no pending/);

    // signer: the same, independently
    const s1 = rotateSigner(dir, passphrase);
    assert.notEqual(s1.address, created.signerAddress);
    k = loadKeys(dir, passphrase);
    assert.equal(k.signer.address, created.signerAddress, "the current signer stays until the chain binds the new one");
    assert.equal(k.pending.signer?.address, s1.address);
    assert.equal(publicKeys(dir).pending.signerAddress, s1.address);
    assert.throws(() => confirmSigner(dir, created.signerAddress, passphrase), /pending/);
    confirmSigner(dir, s1.address.toLowerCase(), passphrase);
    k = loadKeys(dir, passphrase);
    assert.equal(k.signer.address, s1.address);
    assert.equal(k.pending.signer, null);

    // abandoning a rotation drops the pending key and keeps the current one
    const r2 = rotateEd25519(dir, passphrase);
    abandonRotation(dir, "ed25519");
    k = loadKeys(dir, passphrase);
    assert.equal(k.ed25519.publicKey, r1.publicKey);
    assert.equal(k.pending.ed25519, null);
    assert.notEqual(rotateEd25519(dir, passphrase).publicKey, r2.publicKey, "a fresh rotation after abandoning makes a new key");
  }
  // rotation needs existing keys, and the same passphrase as the current files
  assert.throws(() => rotateEd25519(tmp()), /no node keys/);
  const enc = tmp();
  createKeys(enc, PASS);
  assert.throws(() => rotateSigner(enc), /NODE_KEY_PASSPHRASE/);
  assert.throws(() => rotateSigner(enc, "another passphrase!"), /passphrase/);
});

test("signer key hex never appears in a loaded object", () => {
  const dir = tmp();
  createKeys(dir);
  const raw = JSON.parse(readFileSync(join(dir, KEY_FILES.signer), "utf8")).privateKey as Hex;
  const k = loadKeys(dir);
  const printed = `${JSON.stringify(k)} ${inspect(k, { depth: 10, showHidden: true })} ${String(k.signer)}`;
  assert.ok(!printed.toLowerCase().includes(raw.slice(2).toLowerCase()));
});

// ---------------------------------------------------------------- fix round 1

/** copies a key file into a fresh key dir as its signer.json and loads it, to prove the file still holds its key */
function signerIn(file: string, passphrase?: string) {
  const d = tmp();
  createKeys(d, passphrase);
  rmSync(join(d, KEY_FILES.signer));
  copyFileSync(file, join(d, KEY_FILES.signer));
  if (POSIX) chmodSync(join(d, KEY_FILES.signer), 0o600);
  return loadKeys(d, passphrase).signer;
}

test("confirming a signer rotation archives the old signer key", () => {
  for (const passphrase of [undefined, PASS]) {
    const dir = tmp();
    const created = createKeys(dir, passphrase);
    const oldBytes = readFileSync(join(dir, KEY_FILES.signer), "utf8");
    const s1 = rotateSigner(dir, passphrase).address;
    confirmSigner(dir, s1, passphrase);
    assert.equal(loadKeys(dir, passphrase).signer.address, s1);
    // the old signer (a funded EVM account) is kept, byte for byte, as signer.<address>.<time>.json, mode 0600
    const archived = readdirSync(dir).filter((f) => f.startsWith(`signer.${created.signerAddress}.`) && f.endsWith(".json"));
    assert.equal(archived.length, 1, readdirSync(dir).join(","));
    const file = join(dir, archived[0]!);
    assert.equal(readFileSync(file, "utf8"), oldBytes, "same content, same encryption");
    if (POSIX) assert.equal(statSync(file).mode & 0o777, 0o600);
    assert.equal(signerIn(file, passphrase).address, created.signerAddress, "the archived file still loads the old key");
    // a second rotation archives the second signer too; nothing is ever deleted
    const s2 = rotateSigner(dir, passphrase).address;
    confirmSigner(dir, s2, passphrase);
    assert.equal(readdirSync(dir).filter((f) => /^signer\.0x[0-9a-fA-F]{40}\..+\.json$/.test(f)).length, 2);
    assert.ok(readdirSync(dir).some((f) => f.startsWith(`signer.${s1}.`)));
    assert.equal(loadKeys(dir, passphrase).signer.address, s2);
    // the Ed25519 key is not archived (it stops authenticating once the API rotated it)
    const e1 = rotateEd25519(dir, passphrase).publicKey;
    confirmEd25519(dir, e1, passphrase);
    assert.ok(!readdirSync(dir).some((f) => f.startsWith("ed25519.") && f !== KEY_FILES.ed25519), readdirSync(dir).join(","));
  }
  // a confirmation retried after a crash between archiving and promoting does not archive the same key twice
  const dir = tmp();
  const created = createKeys(dir);
  const s1 = rotateSigner(dir).address;
  copyFileSync(join(dir, KEY_FILES.signer), join(dir, `signer.${created.signerAddress}.crashed.json`));
  confirmSigner(dir, s1);
  assert.deepEqual(readdirSync(dir).filter((f) => f.startsWith(`signer.${created.signerAddress}.`)), [`signer.${created.signerAddress}.crashed.json`]);
});

test("confirm refuses a pending key that does not decrypt or derive", () => {
  // encrypted: a corrupt ciphertext, or no / the wrong passphrase, never replaces the working key
  const enc = tmp();
  const ec = createKeys(enc, PASS);
  const s1 = rotateSigner(enc, PASS).address;
  const pf = join(enc, KEY_FILES.signerPending);
  const original = readFileSync(pf, "utf8");
  const body = JSON.parse(original);
  const flip = (s: string) => { const b = Buffer.from(s, "base64url"); b[0] = b[0]! ^ 1; return b.toString("base64url"); };
  writeFileSync(pf, JSON.stringify({ ...body, encrypted: { ...body.encrypted, data: flip(body.encrypted.data) } }));
  if (POSIX) chmodSync(pf, 0o600);
  const currentBytes = readFileSync(join(enc, KEY_FILES.signer), "utf8");
  assert.throws(() => confirmSigner(enc, s1, PASS), /corrupt|passphrase/);
  // (loadKeys would refuse the corrupt pending file too: compare the current file directly)
  assert.equal(readFileSync(join(enc, KEY_FILES.signer), "utf8"), currentBytes, "the current signer is untouched");
  assert.equal(publicKeys(enc).signerAddress, ec.signerAddress);
  assert.ok(existsSync(pf), "the pending file stays for inspection");
  writeFileSync(pf, original);
  if (POSIX) chmodSync(pf, 0o600);
  assert.throws(() => confirmSigner(enc, s1), /NODE_KEY_PASSPHRASE/);
  assert.throws(() => confirmSigner(enc, s1, "not the passphrase"), /passphrase/);
  assert.equal(loadKeys(enc, PASS).signer.address, ec.signerAddress);
  assert.ok(!readdirSync(enc).some((f) => /^signer\.0x/.test(f)), "nothing archived by a refused confirmation");
  confirmSigner(enc, s1, PASS);
  assert.equal(loadKeys(enc, PASS).signer.address, s1);

  // plaintext: a pending Ed25519 file whose seed does not derive its public key is refused
  const plain = tmp();
  const pc = createKeys(plain);
  const e1 = rotateEd25519(plain).publicKey;
  const ef = join(plain, KEY_FILES.ed25519Pending);
  const ebody = JSON.parse(readFileSync(ef, "utf8"));
  writeFileSync(ef, JSON.stringify({ ...ebody, privateKey: Buffer.alloc(32, 7).toString("base64url") }));
  if (POSIX) chmodSync(ef, 0o600);
  assert.throws(() => confirmEd25519(plain, e1), /does not match/);
  assert.equal(publicKeys(plain).ed25519PublicKey, pc.ed25519PublicKey, "the current key is untouched");
  assert.ok(existsSync(ef));
});

test("stale key temp files are swept at load", () => {
  const dir = tmp();
  createKeys(dir);
  const old = Date.now() / 1000 - 3600;
  const stale = [".ed25519.json.0123456789ab.tmp", ".signer.json.abcdef012345.tmp", ".signer.pending.json.000000000000.tmp", ".ed25519.pending.json.ffffffffffff.tmp"];
  const plant = (d: string, f: string) => { writeFileSync(join(d, f), "key material"); utimesSync(join(d, f), old, old); };
  for (const f of stale) plant(dir, f);
  // a fresh temp file may belong to a key operation running right now: it is left alone; unrelated files too
  writeFileSync(join(dir, ".signer.json.111111111111.tmp"), "x");
  plant(dir, "notes.tmp");
  loadKeys(dir);
  const left = readdirSync(dir);
  for (const f of stale) assert.ok(!left.includes(f), `${f} was swept`);
  assert.ok(left.includes(".signer.json.111111111111.tmp") && left.includes("notes.tmp"), left.join(","));
  // rotation and creation sweep too
  for (const f of stale) plant(dir, f);
  rotateSigner(dir);
  assert.ok(!readdirSync(dir).some((f) => stale.includes(f)), "rotate sweeps");
  const fresh = tmp();
  plant(fresh, stale[0]!);
  createKeys(fresh);
  assert.ok(!readdirSync(fresh).includes(stale[0]!), "create sweeps");
  // the operations themselves leave no temp file behind
  assert.deepEqual(readdirSync(fresh).filter((f) => f.endsWith(".tmp")), []);
});
