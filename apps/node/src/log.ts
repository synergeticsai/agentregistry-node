/**
 * Minimal JSON-lines logger (stdout), the worker's shape. Never pass secrets; as a second line of defence:
 *  - every URL in a logged string keeps only scheme and host (RPC provider keys live in URL paths and queries; viem puts
 *    the request URL into its error messages: P2-R60, the same rule as @ar/api's redactUrls, re-implemented here because
 *    apps/node may only import @ar/api/safe-fetch);
 *  - values under a secret-looking field name (passphrase, private key, seed, secret, signature header) print as "[redacted]";
 *  - bigints print as decimal strings, errors as name + message.
 */
export interface Logger {
  debug(obj: Record<string, unknown>, msg: string): void;
  info(obj: Record<string, unknown>, msg: string): void;
  warn(obj: Record<string, unknown>, msg: string): void;
  error(obj: Record<string, unknown>, msg: string): void;
}

const LEVELS = { trace: 10, debug: 20, info: 30, warn: 40, error: 50, fatal: 60, silent: Infinity } as const;
export type LogLevel = keyof typeof LEVELS;
export const LOG_LEVELS = Object.keys(LEVELS) as [LogLevel, ...LogLevel[]];

const URL_RE = /\b(https?|wss?):\/\/(?:[^@\/\s"'<>?#]*@)?([^\/\s"'<>?#]+)[^\s"'<>]*/gi;
export const redactUrls = (text: string): string => text.replace(URL_RE, (_m, scheme: string, host: string) => `${scheme}://${host}/…`);

const SECRET_FIELD = /passphrase|private_?key|secret|seed|mnemonic|password|^x-ar-sig$|^sig$/i;

const replacer = (k: string, v: unknown) =>
  k !== "" && SECRET_FIELD.test(k) ? "[redacted]"
  : typeof v === "bigint" ? v.toString()
  : v instanceof Error ? { name: v.name, message: redactUrls(v.message) }
  : typeof v === "string" ? redactUrls(v) : v;

export function createLogger(level: LogLevel, write: (line: string) => void = (l) => process.stdout.write(`${l}\n`)): Logger {
  const at = (name: "debug" | "info" | "warn" | "error") => (obj: Record<string, unknown>, msg: string) => {
    if (LEVELS[name] < LEVELS[level]) return;
    // caller fields come first and never overwrite level / time / msg (assigned after them; they keep their first
    // position on the line from the initial object)
    const own = { level: name, time: new Date().toISOString(), msg: redactUrls(msg) };
    write(JSON.stringify(Object.assign({ ...own }, obj, own), replacer));
  };
  return { debug: at("debug"), info: at("info"), warn: at("warn"), error: at("error") };
}
