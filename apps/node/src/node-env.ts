import { existsSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";

/**
 * /data/node.env: the settings file the installer (Task 7B) writes: ROLE, REGION, NETWORK, API, RPC_URL, PUBLIC_URL,
 * CHAIN_ID, one KEY=VALUE per line, mode 0600. Settings only: no key, no passphrase and no setup code are ever in it.
 * The process environment wins: a file entry is used only when neither its name nor its config twin (config.ts: ROLE/MODE,
 * API/API_URL, RPC_URL/CHAIN_RPC_URL) is set in the environment, so `docker run -e ...` overrides the file without a
 * conflict. Unknown names in the file are ignored.
 */
export const NODE_ENV_FILE = "node.env";
const KNOWN = ["ROLE", "REGION", "NETWORK", "API", "RPC_URL", "PUBLIC_URL", "CHAIN_ID"] as const;
const TWIN: Record<string, string> = { ROLE: "MODE", API: "API_URL", RPC_URL: "CHAIN_RPC_URL" };
const MAX_BYTES = 16 * 1024;

export function dataDirOf(env: Record<string, string | undefined>): string {
  return env.DATA_DIR?.trim() || "/data";
}

/** Parses node.env text. Throws on a line that is not KEY=VALUE or on control characters in a value. */
export function parseNodeEnv(text: string, source = NODE_ENV_FILE): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [i, raw] of text.split(/\r?\n/).entries()) {
    const line = raw.trim();
    if (line === "" || line.startsWith("#")) continue;
    const m = /^([A-Z][A-Z0-9_]*)=(.*)$/.exec(line);
    if (!m) throw new Error(`${source} line ${i + 1}: expected NAME=value`);
    let value = m[2]!.trim();
    if (value.length >= 2 && ((value.startsWith('"') && value.endsWith('"')) || (value.startsWith("'") && value.endsWith("'")))) value = value.slice(1, -1);
    if (/[\u0000-\u001f\u007f]/.test(value)) throw new Error(`${source} line ${i + 1}: control characters in the value`);
    if ((KNOWN as readonly string[]).includes(m[1]!)) out[m[1]!] = value;
  }
  return out;
}

/** The environment with DATA_DIR/node.env filled in underneath it (see above). A missing file changes nothing. */
export function withNodeEnv(env: Record<string, string | undefined>): Record<string, string | undefined> {
  const file = join(dataDirOf(env), NODE_ENV_FILE);
  if (!existsSync(file)) return { ...env };
  if (statSync(file).size > MAX_BYTES) throw new Error(`${file} is too large for a settings file`);
  const merged: Record<string, string | undefined> = { ...env };
  for (const [name, value] of Object.entries(parseNodeEnv(readFileSync(file, "utf8"), file))) {
    const twin = TWIN[name];
    const set = (n: string) => (env[n]?.trim() ?? "") !== "";
    if (set(name) || (twin !== undefined && set(twin))) continue;
    merged[name] = value;
  }
  return merged;
}
