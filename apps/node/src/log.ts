/**
 * Minimal JSON-lines logger (stdout), the worker's shape. Never pass secrets; as a second line of defence:
 *  - every URL in a logged string keeps only scheme and host (RPC provider keys live in URL paths and queries; viem puts
 *    the request URL into its error messages: P2-R60, the same rule as @ar/api's redactUrls, re-implemented here because
 *    apps/node may only import @ar/api/safe-fetch);
 *  - values under a secret-looking field name (passphrase, private key, seed, secret, signature header) print as "[redacted]";
 *  - bigints print as decimal strings, errors as type, message, stack, code and causes (as @ar/api's redactError, without
 *    the query parameters a database error may quote).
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

// a text redacted before (the replacer sees redactError's strings again) keeps its stack frames
const PARAMS_RE = /\nparams: (?!\[redacted\](?:\n {4}at |$))[\s\S]*$/;
const PARAMS_IN_STACK_RE = /\nparams: [\s\S]*?(?=(?:\n {4}at [^\n]*)*$)/;
const NO_PARAMS = "\nparams: [redacted]";
const redactText = (text: string): string => redactUrls(text.replace(PARAMS_RE, NO_PARAMS));

/** A log-safe copy of an error and of the causes behind it (3 at most; a cause has no stack). */
function redactError(err: Error, causes = 3, withStack = true): Record<string, unknown> {
  const { code, cause } = err as Error & { code?: unknown };
  const message = redactText(err.message);
  const stack = err.stack ?? "";
  const at = err.message ? stack.indexOf(err.message) : -1;
  return {
    type: err.name, message,
    ...(withStack ? { stack: redactUrls(at === -1 ? stack.replace(PARAMS_IN_STACK_RE, NO_PARAMS) : stack.slice(0, at) + message + stack.slice(at + err.message.length)) } : {}),
    ...(typeof code === "string" || typeof code === "number" ? { code } : {}),
    ...(cause !== undefined && cause !== null && causes > 0 ? { cause: cause instanceof Error ? redactError(cause, causes - 1, false) : { type: typeof cause, message: redactText(String(cause)) } } : {}),
  };
}

const replacer = (k: string, v: unknown) =>
  k !== "" && SECRET_FIELD.test(k) ? "[redacted]"
  : typeof v === "bigint" ? v.toString()
  : v instanceof Error ? redactError(v)
  : typeof v === "string" ? redactText(v) : v;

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
