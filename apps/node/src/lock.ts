import { closeSync, fsyncSync, mkdirSync, openSync, readFileSync, realpathSync, renameSync, statSync, unlinkSync, utimesSync, writeSync } from "node:fs";
import { randomBytes } from "node:crypto";
import { hostname } from "node:os";
import { join } from "node:path";

/**
 * The data-dir lock (P4 Task 15B, SECURITY-CRITICAL, ruling P4-R-DS): two node processes must never share one DATA_DIR
 * (they would sign with the same key from the same journal). `ar serve` (main.ts startNode) and `ar journal export|import`
 * hold DATA_DIR/node.lock, created exclusively (O_CREAT|O_EXCL) and holding {pid, instanceId, hostname, startedAt}.
 *
 * A lock that is there already is STALE (taken over) only when its holder stopped refreshing it (the holder touches the
 * file every refreshMs, 10 s):
 *   - it names this host and a process that is gone (or this very process id: a container restarted as pid 1 again) AND
 *     it was untouched for more than PID_STALE_REFRESHES (3) refresh intervals, 30 s, or
 *   - it was untouched for staleMs (90 s), whatever host and pid it names (a crashed container on another host).
 * A pid verdict alone NEVER takes a fresh lock (fix r1 I2): two containers sharing a hostname (network_mode: host, a
 * fixed `hostname:`) both run as pid 1, and kill(pid, 0) probes the wrong pid namespace, so a "dead" or "own" pid there
 * says nothing about the live holder. Otherwise the lock is LIVE and acquire throws DataDirLockedError naming the holder
 * (pid, host, short instance id). Don't put DATA_DIR on a network filesystem: O_EXCL and mtimes are not reliable there. The holder
 * re-reads the file at every refresh: a lock that names another instance was taken over by another process (lost): onLost
 * is called (main.ts: the signing gate goes to duplicate for good) and the refresh stops. A stale lock is renamed aside
 * (node.lock.stale-<random>, kept for the operator) before the exclusive create, so of two processes taking it over at
 * once only one creates the new lock; the other's next refresh check (or its exclusive create) fails.
 * One process holds a directory once (a second startNode on the same directory in one process is refused too).
 */

export const LOCK_FILE = "node.lock";
export const LOCK_STALE_MS = 90_000;
export const LOCK_REFRESH_MS = 10_000;
/** a same-host lock whose pid is gone (or is this process's) is stale after this many refresh intervals untouched */
export const PID_STALE_REFRESHES = 3;

export class DataDirLockedError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "DataDirLockedError";
  }
}

interface LockContent { pid: number; instanceId: string; hostname: string; startedAt: string }

export interface DataDirLock {
  readonly instanceId: string;
  readonly path: string;
  /** true while the file still names this holder */
  held(): boolean;
  /** stops refreshing and deletes the file if it is still this holder's */
  release(): void;
}

/** directories locked by this process (real paths) */
const heldHere = new Set<string>();

function readLock(path: string): { content: LockContent | null; mtimeMs: number } | null {
  try {
    const mtimeMs = statSync(path).mtimeMs;
    let content: LockContent | null = null;
    try {
      const c = JSON.parse(readFileSync(path, "utf8")) as Partial<LockContent>;
      if (typeof c.pid === "number" && typeof c.instanceId === "string" && typeof c.hostname === "string") content = c as LockContent;
    } catch {
      /* unreadable: judged by its age only */
    }
    return { content, mtimeMs };
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === "ENOENT") return null;
    throw e;
  }
}

function pidAlive(pid: number): boolean {
  if (!Number.isSafeInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (e) {
    return (e as NodeJS.ErrnoException).code === "EPERM"; // exists, owned by someone else
  }
}

function createExclusive(path: string, content: LockContent): boolean {
  let fd: number;
  try {
    fd = openSync(path, "wx", 0o600);
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === "EEXIST") return false;
    throw e;
  }
  try {
    writeSync(fd, JSON.stringify(content));
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
  return true;
}

export function acquireDataDirLock(dir: string, o: { instanceId: string; staleMs?: number; refreshMs?: number; onLost?: () => void; now?: () => number }): DataDirLock {
  const staleMs = o.staleMs ?? LOCK_STALE_MS;
  const refreshMs = o.refreshMs ?? LOCK_REFRESH_MS;
  const pidStaleMs = Math.min(staleMs, PID_STALE_REFRESHES * refreshMs);
  const now = o.now ?? Date.now;
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const real = realpathSync(dir);
  const key = process.platform === "win32" ? real.toLowerCase() : real;
  const path = join(real, LOCK_FILE);
  const host = hostname();
  const busy = (c: LockContent | null, ageMs: number) =>
    new DataDirLockedError(`DATA_DIR ${real} is in use by another node process${c ? ` (pid ${c.pid} on host ${c.hostname}, instance ${String(c.instanceId).slice(0, 8)})` : ""}, its lock refreshed ${Math.round(ageMs / 1000)} s ago. Two processes must never share a data dir: they would sign with the same key. Stop the other process; a lock left by a crashed process expires ${Math.round(pidStaleMs / 1000)} s (same host) or ${Math.round(staleMs / 1000)} s (another host) after its last refresh.`);
  if (heldHere.has(key)) throw new DataDirLockedError(`DATA_DIR ${real} is in use by another node process (this one): one data dir, one node`);

  const mine: LockContent = { pid: process.pid, instanceId: o.instanceId, hostname: host, startedAt: new Date(now()).toISOString() };
  if (!createExclusive(path, mine)) {
    const cur = readLock(path);
    if (cur) {
      const age = Math.max(0, now() - cur.mtimeMs);
      const c = cur.content;
      // a pid verdict counts only for a lock that is no longer refreshed (see the module comment)
      const deadHere = c !== null && c.hostname === host && (c.pid === process.pid || !pidAlive(c.pid));
      const stale = age > staleMs || (deadHere && age > pidStaleMs);
      if (!stale) throw busy(c, age);
      // stale: set it aside (only if it is still the same lock), then create ours exclusively
      const again = readLock(path);
      if (again && (again.mtimeMs !== cur.mtimeMs || again.content?.instanceId !== c?.instanceId)) throw busy(again.content, 0);
      try {
        renameSync(path, `${path}.stale-${randomBytes(4).toString("hex")}`);
      } catch (e) {
        if ((e as NodeJS.ErrnoException).code !== "ENOENT") throw e;
      }
    }
    if (!createExclusive(path, mine)) throw busy(readLock(path)?.content ?? null, 0);
  }
  heldHere.add(key);

  let released = false;
  let lost = false;
  const isMine = () => readLock(path)?.content?.instanceId === o.instanceId;
  const timer = setInterval(() => {
    try {
      if (!isMine()) {
        lost = true;
        clearInterval(timer);
        o.onLost?.();
        return;
      }
      const t = new Date(now());
      utimesSync(path, t, t);
    } catch {
      /* a transient I/O error: the next refresh tries again (the lock goes stale only after staleMs) */
    }
  }, refreshMs);
  timer.unref();

  return {
    instanceId: o.instanceId,
    path,
    held: () => !released && !lost && isMine(),
    release() {
      if (released) return;
      released = true;
      clearInterval(timer);
      heldHere.delete(key);
      try {
        if (isMine()) unlinkSync(path);
      } catch {
        /* already gone */
      }
    },
  };
}
