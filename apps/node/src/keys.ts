import {
  createCipheriv, createDecipheriv, createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes, scryptSync, type KeyObject,
} from "node:crypto";
import {
  closeSync, existsSync, fchmodSync, fsyncSync, linkSync, lstatSync, mkdirSync, openSync, readFileSync, readdirSync, renameSync, statSync, unlinkSync, writeSync,
} from "node:fs";
import { join } from "node:path";
import { getAddress, isAddress, type Address } from "viem";
import { generatePrivateKey, type PrivateKeyAccount } from "viem/accounts";
import { parsePrivateKeySafe } from "@ar/chain";

/**
 * The node's operator-held keys (P4 Task 9A, SECURITY-CRITICAL). Not platform custody: P2's KEY_ENCRYPTION_KEY rule does
 * not apply. Two keys, one file each, in the data directory (/data):
 *   ed25519.json  the Ed25519 key that signs API requests (SYNERGETICS-IDENTITY-V1, api-client.ts)
 *   signer.json   the secp256k1 key of the EVM signer (answers, measurements, transactions)
 *
 * Files are written mode 0600 (new temp file opened with that mode, fsynced, then linked / renamed into place; never
 * overwritten by createKeys). On POSIX a key file that group or others can access is refused on load, as ssh does. On
 * Windows there are no POSIX permission bits: the mode is best effort and not checked (the volume's ACLs apply).
 *
 * File format (JSON, version 1):
 *   plain:     { v: 1, type, <publicId>, privateKey }
 *   encrypted: { v: 1, type, <publicId>, encrypted: { kdf: "scrypt", N, r, p, salt, cipher: "aes-256-gcm", iv, tag, data } }
 * where type is "ed25519" (publicId field `publicKey`: the raw 32-byte public key, base64url; privateKey: the raw 32-byte
 * seed, base64url) or "secp256k1" (publicId field `address`, EIP-55; privateKey: 0x hex). With NODE_KEY_PASSPHRASE the
 * whole plain JSON is encrypted with AES-256-GCM under scrypt(passphrase, salt) (N=2^17, r=8, p=1: about 128 MiB and a
 * fraction of a second, once at start), and the public id is bound to the ciphertext as additional authenticated data.
 * The public id stays readable without the passphrase (publicKeys(), for `ar keys show`). On load the private key must
 * derive to the stated public id, or the file is refused. With a passphrase set, an unencrypted key file is refused
 * (fail closed); without one, an encrypted file is refused and an unencrypted one loads with a warning.
 *
 * Rotation keeps the previous key until it is confirmed:
 *   rotateEd25519 / rotateSigner   write the NEW key as ed25519.pending.json / signer.pending.json (or return the pending
 *                                  key already there: a crash between rotating and confirming re-offers the same key).
 *                                  The current key stays the one in use.
 *   confirmEd25519(dir, publicKey, passphrase)
 *                                  after the API accepted the new key (POST /api/v1/nodes/keys returned its keyVersion):
 *                                  the pending file atomically replaces ed25519.json; the old key is gone (it no longer
 *                                  authenticates anywhere).
 *   confirmSigner(dir, address, passphrase)
 *                                  after the chain binds the new signer to the operator (OperatorStaking.signerOf) and the
 *                                  API promoted it: the pending file replaces signer.json. The old signer is an EVM
 *                                  account that may still hold ETH, refunded bonds or rewards (FaultVerifier pays
 *                                  msg.sender), so it is never deleted: signer.json is first hard-linked to
 *                                  signer.<address>.<time>.json (create-only; the same bytes, encryption and mode 0600).
 *                                  To use it again, copy that file over signer.json of a key directory.
 *   abandonRotation(dir, which)    drops a pending key (the API refused it, or the operator gives up).
 * Before promoting, confirm decrypts the pending file and checks that its key derives to the named public id, so a
 * corrupt pending file never replaces a working key.
 * The confirm call names the key it confirms, so a stale confirmation never promotes another pending key. loadKeys also
 * returns the pending keys, so a node that lost the API's answer can find out which key the API holds.
 *
 * A crash between writing a temp file (.<keyfile>.<random>.tmp, which holds key material) and linking it into place leaves
 * that temp file behind: createKeys, loadKeys and rotation delete such files older than a minute (younger ones may belong
 * to a key operation running right now, e.g. `ar keys rotate` next to a starting node).
 *
 * Keys are never logged: the loaded Ed25519 key is a KeyObject (prints no key material) and the signer is a viem
 * PrivateKeyAccount (holds the key in closures only). Errors name files and reasons, never key bytes: a secp256k1 key is
 * parsed only through parsePrivateKeySafe (MAIN-S1: viem's error for an off-curve key ends with the key in decimal) and a
 * library error is never passed on as a cause.
 */

export const KEY_FILES = {
  ed25519: "ed25519.json",
  signer: "signer.json",
  ed25519Pending: "ed25519.pending.json",
  signerPending: "signer.pending.json",
} as const;

export interface Ed25519Key {
  /** raw 32-byte public key, base64url (the API's nodes.public_key) */
  publicKey: string;
  privateKey: KeyObject;
}
export interface SignerKey {
  address: Address;
  account: PrivateKeyAccount;
}
export interface NodeKeys {
  ed25519: Ed25519Key;
  signer: SignerKey;
  /** keys of a rotation not confirmed yet (null when none) */
  pending: { ed25519: Ed25519Key | null; signer: SignerKey | null };
}
export interface PublicKeys {
  ed25519PublicKey: string;
  signerAddress: Address;
  encrypted: boolean;
  pending: { ed25519PublicKey: string | null; signerAddress: Address | null };
}
export interface KeyWarnLogger {
  warn(obj: Record<string, unknown>, msg: string): void;
}

type KeyType = "ed25519" | "secp256k1";
type Which = "ed25519" | "signer";
const TYPE: Record<Which, KeyType> = { ed25519: "ed25519", signer: "secp256k1" };
const ID_FIELD: Record<KeyType, "publicKey" | "address"> = { ed25519: "publicKey", secp256k1: "address" };
const fileOf = (which: Which, pending = false) =>
  pending ? (which === "ed25519" ? KEY_FILES.ed25519Pending : KEY_FILES.signerPending) : (which === "ed25519" ? KEY_FILES.ed25519 : KEY_FILES.signer);

const POSIX = process.platform !== "win32";
/** scrypt work factor of new files: N=2^17, r=8, p=1 (~128 MiB). Files with other parameters load within LIMITS. */
const SCRYPT = { N: 2 ** 17, r: 8, p: 1 } as const;
const SCRYPT_LIMITS = { maxN: 2 ** 20, maxR: 16, maxP: 4 } as const;
const scryptMaxmem = (N: number, r: number, p: number) => 128 * N * r * p + 64 * 1024 * 1024;

/** PKCS#8 / SPKI DER prefixes of raw Ed25519 keys (RFC 8410). */
const PKCS8_ED25519 = Buffer.from("302e020100300506032b657004220420", "hex");
const B64URL32 = /^[A-Za-z0-9_-]{43}$/;
const HEX32 = /^0x[0-9a-fA-F]{64}$/;

const keyError = (file: string, reason: string) => new Error(`node key file ${file}: ${reason}`);

// ---------------------------------------------------------------- key material

interface Material { type: KeyType; publicId: string; secret: string }

function ed25519FromSeed(seed: Buffer): Ed25519Key {
  const privateKey = createPrivateKey({ key: Buffer.concat([PKCS8_ED25519, seed]), format: "der", type: "pkcs8" });
  const publicKey = Buffer.from(createPublicKey(privateKey).export({ format: "der", type: "spki" }).subarray(-32)).toString("base64url");
  return { publicKey, privateKey };
}

function newMaterial(which: Which): Material {
  if (which === "ed25519") {
    const { privateKey } = generateKeyPairSync("ed25519");
    const seed = Buffer.from(privateKey.export({ format: "der", type: "pkcs8" }).subarray(-32));
    const m = { type: "ed25519" as const, publicId: ed25519FromSeed(seed).publicKey, secret: seed.toString("base64url") };
    seed.fill(0);
    return m;
  }
  const hex = generatePrivateKey();
  return { type: "secp256k1", publicId: parsePrivateKeySafe("the generated signer key", hex).address, secret: hex };
}

/** The usable key of `m`, after checking that its secret derives to its public id. */
function keyOf(file: string, m: Material): Ed25519Key | SignerKey {
  if (m.type === "ed25519") {
    if (!B64URL32.test(m.secret)) throw keyError(file, "the private key is not a 32-byte Ed25519 seed");
    const seed = Buffer.from(m.secret, "base64url");
    let k: Ed25519Key | undefined;
    try {
      k = ed25519FromSeed(seed);
    } catch {
      // a library error is never passed on (MAIN-S1)
    } finally {
      seed.fill(0);
    }
    if (!k) throw keyError(file, "the private key is not a valid Ed25519 seed");
    if (k.publicKey !== m.publicId) throw keyError(file, "the private key does not match the public key");
    return k;
  }
  if (!HEX32.test(m.secret)) throw keyError(file, "the private key is not a 32-byte secp256k1 key");
  let account: PrivateKeyAccount | undefined;
  try {
    account = parsePrivateKeySafe("privateKey", m.secret);
  } catch {
    // parsePrivateKeySafe's error is already generic; the file name is what the operator needs
  }
  if (!account) throw keyError(file, "the private key is not a valid secp256k1 key");
  if (account.address.toLowerCase() !== m.publicId.toLowerCase()) throw keyError(file, "the private key does not match the address");
  return { address: account.address, account };
}

// ---------------------------------------------------------------- file format

const aad = (type: KeyType, publicId: string) => Buffer.from(`ar-node-key-v1\n${type}\n${publicId}`, "utf8");

function serialize(m: Material, passphrase: string | undefined): string {
  const idField = ID_FIELD[m.type];
  const plain = JSON.stringify({ v: 1, type: m.type, [idField]: m.publicId, privateKey: m.secret });
  if (passphrase === undefined) return `${plain}\n`;
  const salt = randomBytes(16);
  const iv = randomBytes(12);
  const key = scryptSync(passphrase, salt, 32, { ...SCRYPT, maxmem: scryptMaxmem(SCRYPT.N, SCRYPT.r, SCRYPT.p) });
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  cipher.setAAD(aad(m.type, m.publicId));
  const data = Buffer.concat([cipher.update(plain, "utf8"), cipher.final()]);
  key.fill(0);
  return `${JSON.stringify({
    v: 1, type: m.type, [idField]: m.publicId,
    encrypted: {
      kdf: "scrypt", ...SCRYPT, salt: salt.toString("base64url"),
      cipher: "aes-256-gcm", iv: iv.toString("base64url"), tag: cipher.getAuthTag().toString("base64url"), data: data.toString("base64url"),
    },
  })}\n`;
}

interface Envelope { type: KeyType; publicId: string; encrypted: boolean; body: Record<string, unknown> }

function readEnvelope(dir: string, name: string, type: KeyType): Envelope {
  const path = join(dir, name);
  if (POSIX) {
    const mode = statSync(path).mode & 0o777;
    if (mode & 0o077) throw keyError(name, `is accessible by other users (mode 0${mode.toString(8)}); run chmod 600 on it`);
  }
  let body: Record<string, unknown>;
  try {
    body = JSON.parse(readFileSync(path, "utf8")) as Record<string, unknown>;
  } catch {
    throw keyError(name, "is not valid JSON");
  }
  if (body === null || typeof body !== "object" || body.v !== 1 || body.type !== type) throw keyError(name, `is not a version 1 ${type} key file`);
  const publicId = body[ID_FIELD[type]];
  if (typeof publicId !== "string" || (type === "ed25519" ? !B64URL32.test(publicId) : !isAddress(publicId, { strict: false }))) {
    throw keyError(name, `has no valid ${ID_FIELD[type]}`);
  }
  const encrypted = body.encrypted !== undefined;
  if (encrypted === (body.privateKey !== undefined)) throw keyError(name, "must hold either privateKey or encrypted, not both or neither");
  return { type, publicId: type === "secp256k1" ? getAddress(publicId) : publicId, encrypted, body };
}

const b64 = (v: unknown, bytes?: number) => {
  if (typeof v !== "string" || !/^[A-Za-z0-9_-]+$/.test(v)) return null;
  const b = Buffer.from(v, "base64url");
  return bytes === undefined || b.length === bytes ? b : null;
};

function decryptMaterial(name: string, env: Envelope, passphrase: string | undefined): Material {
  if (!env.encrypted) {
    if (passphrase !== undefined) throw keyError(name, "is not encrypted, but NODE_KEY_PASSPHRASE is set; refusing a plaintext key file (restore the encrypted file, or unset the passphrase)");
    const secret = env.body.privateKey;
    if (typeof secret !== "string") throw keyError(name, "has no privateKey");
    return { type: env.type, publicId: env.publicId, secret };
  }
  if (passphrase === undefined) throw keyError(name, "is encrypted: set NODE_KEY_PASSPHRASE");
  const e = env.body.encrypted as Record<string, unknown> | null;
  if (!e || typeof e !== "object" || e.kdf !== "scrypt" || e.cipher !== "aes-256-gcm") throw keyError(name, "uses an unknown encryption");
  const { N, r, p } = e as { N: unknown; r: unknown; p: unknown };
  const int = (v: unknown, max: number) => typeof v === "number" && Number.isSafeInteger(v) && v >= 1 && v <= max;
  if (!int(N, SCRYPT_LIMITS.maxN) || ((N as number) & ((N as number) - 1)) !== 0 || (N as number) < 2 ** 14 || !int(r, SCRYPT_LIMITS.maxR) || !int(p, SCRYPT_LIMITS.maxP)) {
    throw keyError(name, "has scrypt parameters outside the accepted range");
  }
  const salt = b64(e.salt, 16);
  const iv = b64(e.iv, 12);
  const tag = b64(e.tag, 16);
  const data = b64(e.data);
  if (!salt || !iv || !tag || !data) throw keyError(name, "has a malformed ciphertext");
  const key = scryptSync(passphrase, salt, 32, { N: N as number, r: r as number, p: p as number, maxmem: scryptMaxmem(N as number, r as number, p as number) });
  let plain: Buffer;
  try {
    const d = createDecipheriv("aes-256-gcm", key, iv);
    d.setAAD(aad(env.type, env.publicId));
    d.setAuthTag(tag);
    plain = Buffer.concat([d.update(data), d.final()]);
  } catch {
    throw keyError(name, "cannot be decrypted: wrong passphrase (NODE_KEY_PASSPHRASE), or the file is corrupt");
  } finally {
    key.fill(0);
  }
  let inner: Record<string, unknown>;
  try {
    inner = JSON.parse(plain.toString("utf8")) as Record<string, unknown>;
  } catch {
    throw keyError(name, "decrypts to invalid content (corrupt)");
  } finally {
    plain.fill(0);
  }
  const innerId = inner[ID_FIELD[env.type]];
  if (inner.v !== 1 || inner.type !== env.type || typeof innerId !== "string" || innerId.toLowerCase() !== env.publicId.toLowerCase() || typeof inner.privateKey !== "string") {
    throw keyError(name, "decrypts to a different key (corrupt)");
  }
  return { type: env.type, publicId: env.publicId, secret: inner.privateKey };
}

function loadOne(dir: string, which: Which, pending: boolean, passphrase: string | undefined): Ed25519Key | SignerKey {
  const name = fileOf(which, pending);
  return keyOf(name, decryptMaterial(name, readEnvelope(dir, name, TYPE[which]), passphrase));
}

// ---------------------------------------------------------------- files

/** Writes `content` to a new temp file opened mode 0600 (never an existing file), fsynced. Returns its path. */
function writeTemp(dir: string, name: string, content: string): string {
  const tmp = join(dir, `.${name}.${randomBytes(6).toString("hex")}.tmp`);
  const fd = openSync(tmp, "wx", 0o600);
  try {
    if (POSIX) fchmodSync(fd, 0o600); // exactly 0600 before any key byte is written, whatever the umask
    writeSync(fd, content);
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
  return tmp;
}

/** Makes directory entries durable (POSIX; Windows cannot open a directory for fsync). */
function syncDir(dir: string) {
  if (!POSIX) return;
  const fd = openSync(dir, "r");
  try {
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
}

const removeQuietly = (path: string) => {
  try {
    unlinkSync(path);
  } catch {
    /* already gone */
  }
};

/** Temp files of writeTemp: `.<key file>.<12 hex>.tmp` */
const TEMP_FILE = /^\.(ed25519|signer)(\.pending)?\.json\.[0-9a-f]{12}\.tmp$/;
const STALE_TEMP_MS = 60_000;

/** Deletes temp key files left by a crash (older than STALE_TEMP_MS; younger ones may belong to a running operation). */
function sweepTemps(dir: string) {
  let names: string[];
  try {
    names = readdirSync(dir);
  } catch {
    return; // no directory: nothing to sweep
  }
  const cutoff = Date.now() - STALE_TEMP_MS;
  let removed = false;
  for (const name of names) {
    if (!TEMP_FILE.test(name)) continue;
    try {
      const st = lstatSync(join(dir, name));
      if (!st.isFile() || st.mtimeMs > cutoff) continue;
      unlinkSync(join(dir, name));
      removed = true;
    } catch {
      /* gone meanwhile */
    }
  }
  if (removed) syncDir(dir);
}

function checkPassphrase(passphrase: string | undefined) {
  if (passphrase !== undefined && passphrase.length === 0) throw new Error("NODE_KEY_PASSPHRASE is empty: unset it or give a passphrase");
}

// ---------------------------------------------------------------- API

/**
 * Creates the node's two keys in `dir` (created mode 0700 when missing). Refuses when either key file already exists:
 * keys are never replaced silently (use rotation). Returns the public ids only.
 */
export function createKeys(dir: string, passphrase?: string): { ed25519PublicKey: string; signerAddress: Address } {
  checkPassphrase(passphrase);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  sweepTemps(dir);
  const targets = [KEY_FILES.ed25519, KEY_FILES.signer, KEY_FILES.ed25519Pending, KEY_FILES.signerPending];
  if (targets.some((f) => existsSync(join(dir, f)))) throw new Error(`node keys already exist in ${dir}: refusing to overwrite them (rotate instead)`);
  const ed = newMaterial("ed25519");
  const signer = newMaterial("signer");
  const temps = [writeTemp(dir, KEY_FILES.ed25519, serialize(ed, passphrase)), writeTemp(dir, KEY_FILES.signer, serialize(signer, passphrase))];
  const linked: string[] = [];
  try {
    // link() fails if the target exists: an atomic "create only", also against a concurrent createKeys
    for (const [i, name] of [KEY_FILES.ed25519, KEY_FILES.signer].entries()) {
      linkSync(temps[i]!, join(dir, name));
      linked.push(join(dir, name));
    }
  } catch (err) {
    for (const p of linked) removeQuietly(p);
    if ((err as NodeJS.ErrnoException).code === "EEXIST") throw new Error(`node keys already exist in ${dir}: refusing to overwrite them (rotate instead)`);
    throw err;
  } finally {
    for (const t of temps) removeQuietly(t);
  }
  syncDir(dir);
  return { ed25519PublicKey: ed.publicId, signerAddress: signer.publicId as Address };
}

/**
 * Loads the current keys (and any pending ones). `passphrase` is NODE_KEY_PASSPHRASE. When it is unset the node warns
 * through `log` that its key files are stored unencrypted.
 */
export function loadKeys(dir: string, passphrase?: string, log?: KeyWarnLogger): NodeKeys {
  checkPassphrase(passphrase);
  if (!existsSync(join(dir, KEY_FILES.ed25519)) || !existsSync(join(dir, KEY_FILES.signer))) throw new Error(`no node keys in ${dir}: run "ar keys create" first`);
  sweepTemps(dir);
  const ed25519 = loadOne(dir, "ed25519", false, passphrase) as Ed25519Key;
  const signer = loadOne(dir, "signer", false, passphrase) as SignerKey;
  const pendingEd = existsSync(join(dir, KEY_FILES.ed25519Pending)) ? (loadOne(dir, "ed25519", true, passphrase) as Ed25519Key) : null;
  const pendingSigner = existsSync(join(dir, KEY_FILES.signerPending)) ? (loadOne(dir, "signer", true, passphrase) as SignerKey) : null;
  if (passphrase === undefined) {
    log?.warn({ dir }, "NODE_KEY_PASSPHRASE is not set: the node's key files are stored unencrypted (mode 0600). Set a passphrase to encrypt them.");
  }
  return { ed25519, signer, pending: { ed25519: pendingEd, signer: pendingSigner } };
}

/** The public ids of the keys (current and pending), read without the passphrase. For `ar keys show`; never key bytes. */
export function publicKeys(dir: string): PublicKeys {
  const ed = readEnvelope(dir, KEY_FILES.ed25519, "ed25519");
  const signer = readEnvelope(dir, KEY_FILES.signer, "secp256k1");
  const pend = (which: Which) => (existsSync(join(dir, fileOf(which, true))) ? readEnvelope(dir, fileOf(which, true), TYPE[which]).publicId : null);
  return {
    ed25519PublicKey: ed.publicId,
    signerAddress: signer.publicId as Address,
    encrypted: ed.encrypted && signer.encrypted,
    pending: { ed25519PublicKey: pend("ed25519"), signerAddress: pend("signer") as Address | null },
  };
}

/**
 * Starts a rotation: writes a new pending key next to the current one (which stays in use), or returns the pending key
 * already there. The current file must load with `passphrase`, so the pending file is encrypted the same way.
 */
function rotate(dir: string, which: Which, passphrase: string | undefined): string {
  checkPassphrase(passphrase);
  if (!existsSync(join(dir, fileOf(which)))) throw new Error(`no node keys in ${dir}: run "ar keys create" first`);
  loadOne(dir, which, false, passphrase); // same passphrase (or none) as the current key, or throw
  sweepTemps(dir);
  const pendingName = fileOf(which, true);
  if (existsSync(join(dir, pendingName))) {
    const k = loadOne(dir, which, true, passphrase);
    return "publicKey" in k ? k.publicKey : k.address;
  }
  const m = newMaterial(which);
  const tmp = writeTemp(dir, pendingName, serialize(m, passphrase));
  try {
    linkSync(tmp, join(dir, pendingName));
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "EEXIST") throw new Error(`a ${which} rotation is already pending in ${dir}`);
    throw err;
  } finally {
    removeQuietly(tmp);
  }
  syncDir(dir);
  return m.publicId;
}

export function rotateEd25519(dir: string, passphrase?: string): { publicKey: string } {
  return { publicKey: rotate(dir, "ed25519", passphrase) };
}

export function rotateSigner(dir: string, passphrase?: string): { address: Address } {
  return { address: rotate(dir, "signer", passphrase) as Address };
}

/**
 * Keeps the current signer.json as signer.<address>.<time>.json: a hard link (create-only), so the bytes, the encryption
 * and the mode stay those of the key file. Skipped when an archive of the same bytes already exists (a confirmation
 * retried after a crash between archiving and promoting).
 */
function archiveSigner(dir: string) {
  const current = join(dir, KEY_FILES.signer);
  const address = readEnvelope(dir, KEY_FILES.signer, "secp256k1").publicId;
  const bytes = readFileSync(current);
  const prefix = `signer.${address}.`;
  const already = readdirSync(dir).some((f) => f.startsWith(prefix) && f.endsWith(".json") && readFileSync(join(dir, f)).equals(bytes));
  if (already) return;
  const stamp = new Date().toISOString().replace(/[:.]/g, "-");
  linkSync(current, join(dir, `${prefix}${stamp}.json`)); // EEXIST throws: an archive is never overwritten
  syncDir(dir);
}

/**
 * Promotes the pending key named by `publicId` to current (atomic rename over the current file), after decrypting it
 * with `passphrase` and checking that its private key derives to that public id. The old signer key is archived first.
 */
function confirm(dir: string, which: Which, publicId: string, passphrase: string | undefined) {
  checkPassphrase(passphrase);
  const pendingName = fileOf(which, true);
  if (!existsSync(join(dir, pendingName))) throw new Error(`no pending ${which} key to confirm in ${dir}`);
  const env = readEnvelope(dir, pendingName, TYPE[which]);
  const same = which === "signer" ? env.publicId.toLowerCase() === publicId.toLowerCase() : env.publicId === publicId;
  if (!same) throw new Error(`the pending ${which} key is not ${publicId}: refusing to confirm it`);
  keyOf(pendingName, decryptMaterial(pendingName, env, passphrase)); // decrypts and derives, or throws: nothing promoted
  if (which === "signer") archiveSigner(dir);
  renameSync(join(dir, pendingName), join(dir, fileOf(which)));
  syncDir(dir);
}

/** The API accepted the new Ed25519 key (POST /api/v1/nodes/keys): it becomes the key that signs requests. */
export function confirmEd25519(dir: string, publicKey: string, passphrase?: string): void {
  confirm(dir, "ed25519", publicKey, passphrase);
}

/**
 * The chain bound the new signer to the operator and the API promoted it: it becomes the node's signer. The old signer
 * key is archived as signer.<address>.<time>.json, never deleted (its account may still hold funds).
 */
export function confirmSigner(dir: string, address: string, passphrase?: string): void {
  confirm(dir, "signer", address, passphrase);
}

/** Drops a pending key; the current key stays. A no-op when nothing is pending. */
export function abandonRotation(dir: string, which: Which): void {
  removeQuietly(join(dir, fileOf(which, true)));
  syncDir(dir);
}
