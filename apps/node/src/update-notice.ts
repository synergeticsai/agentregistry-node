import type { Logger } from "./log.js";
import { NODE_VERSION } from "./version.js";

/**
 * Node updates: the hub tells a node that is behind the newest node software so in its heartbeat answer (member `update`), and
 * in the 426 answer to a node that is too old. The node logs it (once when it appears or changes, then once a day) and shows
 * it in /health as `update`; update.sh next to the compose file reads the wanted version there. Nothing here changes the node.
 *
 * The values come over the network and end in logs, a public page and a script's input, so each is checked and nothing else of
 * the answer is passed on. A notice without a usable newer version is dropped.
 */

/** What an operator runs to upgrade by hand, from the folder that holds agentregistry-node (README "Upgrade"), without "https://": log.ts would shorten the address. Used when the hub sends no usable command. */
export const UPGRADE_COMMAND = "cd agentregistry-node && curl -fsSL --proto-default https github.com/synergeticsai/agentregistry-node/archive/refs/heads/main.tar.gz | tar -xz --strip-components=1 && ./install.sh";
const NOTES_URL = "https://github.com/synergeticsai/agentregistry-node/releases";
const LOG_EVERY_MS = 24 * 3_600_000;

/** required: this node is below the network's minimum version. by: when the network starts to refuse it (ISO time); null: not required, or refused already. */
export interface UpdateNotice { current: string; latest: string; required: boolean; by: string | null; command: string; notesUrl: string }

/** major.minor.patch with an optional -prerelease; no leading zeros, at most 6 digits a part */
const SEMVER = /^(0|[1-9]\d{0,5})\.(0|[1-9]\d{0,5})\.(0|[1-9]\d{0,5})(-[0-9A-Za-z.-]{1,20})?$/;

/** is `latest` newer than `current`? (a prerelease is below its release; two prereleases of one release are not told apart) */
export function isNewer(latest: string, current: string): boolean {
  const a = SEMVER.exec(latest);
  const b = SEMVER.exec(current);
  if (!a || !b) return false;
  for (const i of [1, 2, 3]) if (a[i] !== b[i]) return Number(a[i]) > Number(b[i]);
  return b[4] !== undefined && a[4] === undefined;
}

/** printable ASCII of a sane length */
const text = (v: unknown, ok: RegExp): string | null => (typeof v === "string" && v.length <= 200 && ok.test(v) ? v : null);

/** The `update` member of a hub answer, checked; null when there is none or it names no version newer than this node's. */
export function readUpdate(update: unknown, current: string = NODE_VERSION): UpdateNotice | null {
  if (!update || typeof update !== "object") return null;
  const u = update as Record<string, unknown>;
  if (typeof u.latest !== "string" || !isNewer(u.latest, current)) return null;
  const by = text(u.by, /^\d{4}-\d{2}-\d{2}T[0-9:.]{5,12}Z$/);
  return {
    current, latest: u.latest, required: u.required === true,
    by: u.required === true && by !== null && !Number.isNaN(Date.parse(by)) ? by : null,
    command: text(u.command, /^[ -~]+$/) ?? UPGRADE_COMMAND,
    notesUrl: text(u.notesUrl, /^https:\/\/[!-~]+$/) ?? NOTES_URL,
  };
}

export interface UpdateWatch {
  /** the `update` member of an accepted heartbeat's answer; logs when it is due */
  observe(update: unknown): UpdateNotice | null;
}

export function createUpdateWatch(o: { log: Logger; now?: () => number; current?: string }): UpdateWatch {
  const now = o.now ?? Date.now;
  // kept when an answer has no notice: hub servers of two releases answer in turn during a rollout, which is not news each time
  let logged: { key: string; at: number } | null = null;
  return {
    observe(update) {
      const u = readUpdate(update, o.current);
      if (!u) return null;
      const key = `${u.latest} ${u.required} ${u.by}`;
      if (logged === null || logged.key !== key || now() - logged.at >= LOG_EVERY_MS) {
        logged = { key, at: now() };
        const must = !u.required ? "" : u.by ? ` The network stops accepting ${u.current} on ${u.by}.` : ` The network requires a newer version than ${u.current}.`;
        o.log.warn({ current: u.current, latest: u.latest, required: u.required, by: u.by }, `node update available: version ${u.latest} is out, this node runs ${u.current}.${must} Update: ./update.sh in the node's folder, or: ${u.command}`);
      }
      return u;
    },
  };
}
