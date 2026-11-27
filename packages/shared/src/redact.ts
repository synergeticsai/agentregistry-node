/**
 * P6 Task 7: what an app's `--check-config` may print. A secret-shaped setting never leaves the process: it becomes
 * "[set]" or "[unset]", except that a URL-valued one keeps `scheme://host` (credentials, path, query and fragment
 * dropped: RPC providers put their key in the path). Pure (no Node APIs), so the web app can import this package too.
 */

/**
 * Settings whose value is a secret (or holds one: database / RPC / SMTP URLs, service client lists). Case-sensitive on
 * purpose: a loader's secret settings are UPPER_SNAKE env names, and anything it derives from one must either keep an
 * UPPER_SNAKE secret name or be raw bytes (a Buffer / Uint8Array, such as `kek`, is "[set]" whatever its key).
 */
export const SECRET_SETTING = /(KEY|SECRET|TOKEN|PASSWORD|PASSPHRASE)$|^DATABASE_URL$|_RPC_URL$|^CHAIN_RPC_URL$|^SMTP_URL$|^SEED_SERVICE_CLIENTS$/;

const isUnset = (v: unknown) => v === undefined || v === null || v === "";

/** `scheme://host[:port]` of a URL, or undefined when it does not parse or has no host. */
function schemeAndHost(v: string): string | undefined {
  try {
    const u = new URL(v);
    return u.host ? `${u.protocol}//${u.host}` : undefined;
  } catch {
    return undefined;
  }
}

/** A non-secret URL keeps its path but loses credentials, query and fragment (a token there is still a token). */
function withoutUrlSecrets(v: string): string {
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(v)) return v;
  try {
    const u = new URL(v);
    if (!u.username && !u.password && !u.search && !u.hash) return v;
    return `${u.protocol}//${u.host}${u.pathname === "/" ? "" : u.pathname}`;
  } catch {
    return v;
  }
}

function show(v: unknown): string {
  if (isUnset(v)) return "[unset]";
  // Buffer is a Uint8Array: raw key material (the KEK) is never printed, whatever its key
  if (v instanceof Uint8Array) return "[set]";
  if (typeof v === "string") return withoutUrlSecrets(v);
  if (typeof v === "number" || typeof v === "boolean" || typeof v === "bigint") return String(v);
  if (v instanceof Set || Array.isArray(v)) return JSON.stringify([...v].map(show));
  if (typeof v === "object") return JSON.stringify(redactConfig(v as Record<string, unknown>));
  return typeof v === "function" ? "[function]" : String(v);
}

/** A printable copy of a loaded configuration: secrets hidden, everything else stringified (nested objects redacted too). */
export function redactConfig(c: Record<string, unknown>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [key, v] of Object.entries(c)) {
    if (!SECRET_SETTING.test(key)) out[key] = show(v);
    else if (isUnset(v)) out[key] = "[unset]";
    else out[key] = (key.endsWith("_URL") && typeof v === "string" && schemeAndHost(v)) || "[set]";
  }
  return out;
}

const escapeRe = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/**
 * Every form in which a secret env value could appear in an error message: verbatim, a hex key without 0x and as a
 * decimal number (the curve library prints an out-of-range private key in decimal), a URL's password. Longest first.
 * A secret `*_URL` that is nothing but `scheme://host[:port]` (a public RPC such as https://mainnet.base.org) is not a
 * form: that is exactly what redactConfig prints for it. Its password, and the whole value once it has a path, query,
 * fragment or credentials, still are.
 */
function secretForms(env: Record<string, string | undefined>): string[] {
  const forms = new Set<string>();
  for (const [key, v] of Object.entries(env)) {
    if (!SECRET_SETTING.test(key) || typeof v !== "string" || v.length < 6) continue;
    const printed = key.endsWith("_URL") ? schemeAndHost(v) : undefined;
    if (printed === undefined || printed.toLowerCase() !== v.replace(/\/$/, "").toLowerCase()) forms.add(v);
    if (/^0x[0-9a-fA-F]+$/.test(v)) {
      forms.add(v.slice(2));
      forms.add(BigInt(v).toString(10));
    }
    try {
      const pw = decodeURIComponent(new URL(v).password);
      if (pw.length >= 6) forms.add(pw);
    } catch { /* not a URL */ }
  }
  return [...forms].filter((f) => f.length >= 6).sort((a, b) => b.length - a.length);
}

/** A message with the value of every secret-shaped env setting replaced by "[redacted]" (case-insensitive). */
export function redactSecretValues(text: string, env: Record<string, string | undefined>): string {
  let out = text;
  for (const f of secretForms(env)) out = out.replace(new RegExp(escapeRe(f), "gi"), "[redacted]");
  return out;
}

export interface CheckConfigResult {
  deployEnv: string;
  chainId: number | null | undefined;
  /** the loaded configuration; printed through redactConfig */
  settings: Record<string, unknown>;
}

/**
 * The one JSON line an app's `--check-config` prints, and whether it passed. `load` runs the app's own loader (and any
 * offline check, such as the worker's deployment chainId); it must open no database, RPC or socket. A loader error is
 * printed with every secret value removed, then `scrub` (the apps pass their URL redactor). A final guard withholds any
 * line that still contains a secret value. The guard matches substrings, so a secret value (≥ 6 characters) that also
 * appears in a printed non-secret setting withholds the line too: fail-closed by design.
 *
 * TODO(P6 after P3/P4 merge): apps/accounts and apps/node get the same `--check-config` entry (node also validates its
 * deployment pin), with tests like apps/{api,worker}/test/check-config.test.ts.
 */
export function checkConfigReport(
  app: string,
  env: Record<string, string | undefined>,
  load: () => CheckConfigResult,
  scrub: (text: string) => string = (t) => t,
): { ok: boolean; line: string } {
  let ok: boolean;
  let line: string;
  try {
    const r = load();
    ok = true;
    line = JSON.stringify({ ok: true, app, deployEnv: r.deployEnv, chainId: r.chainId ?? null, settings: redactConfig(r.settings) });
  } catch (err) {
    ok = false;
    line = JSON.stringify({ ok: false, app, error: scrub(redactSecretValues(err instanceof Error ? err.message : String(err), env)) });
  }
  const lower = line.toLowerCase();
  const leaks = secretForms(env).some((f) => lower.includes(f.toLowerCase()) || lower.includes(JSON.stringify(f).slice(1, -1).toLowerCase()));
  if (leaks) return { ok: false, line: JSON.stringify({ ok: false, app, error: "output withheld: it contained the value of a secret setting" }) };
  return { ok, line };
}
