// The node bundle's import rules, used by build.mjs (and test/bundle.test.ts).
//
// P4 global constraint (Style) / P4-R18: apps/node never imports @ar/api modules that touch the database; the one allowed
// API import is @ar/api/safe-fetch, i.e. exactly the module graph apps/api/src/net/safe-fetch.ts -> safe-fetch-core.ts.
// esbuild writes metafile input paths relative to its working directory (apps/node), so an API source shows up as
// "../api/src/...": every input is resolved (and symlinks followed) before it is compared with the apps/api directory.
import { realpathSync } from "node:fs";
import { dirname, isAbsolute, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

/** apps/node (the build's working directory) and apps/api, as real paths */
export const NODE_DIR = realpathSync(dirname(fileURLToPath(import.meta.url)));
export const API_DIR = realpathSync(join(NODE_DIR, "..", "api"));

/** The only apps/api sources the bundle may hold: @ar/api/safe-fetch and the one module it imports. */
const ALLOWED_API = ["src/net/safe-fetch.ts", "src/net/safe-fetch-core.ts"];

/** npm packages the bundle must never import (database drivers, ORM, server, password hashing, mail). */
const FORBIDDEN_PKG = /^(drizzle-orm|pg|@electric-sql\/pglite|fastify|@fastify\/.*|@node-rs\/argon2|nodemailer)(\/.*)?$/;

const WINDOWS = process.platform === "win32";
const norm = (p) => (WINDOWS ? p.toLowerCase() : p);

function real(p) {
  try {
    return realpathSync(p);
  } catch {
    return p;
  }
}

/** Keeps workspace packages (@ar/*) and file paths in the bundle; every other bare import stays an external npm import. */
export const externalNpm = {
  name: "external-npm",
  setup(b) {
    b.onResolve({ filter: /^[^./]/ }, (args) => {
      if (args.kind === "entry-point" || args.path.startsWith("@ar/") || /^[a-zA-Z]:[\/]/.test(args.path)) return undefined;
      return { path: args.path, external: true };
    });
  },
};

/**
 * The rule violations of an esbuild metafile built with working directory `workingDir`: each apps/api source other than
 * the safe-fetch graph, and each external import of a forbidden package. Empty when the bundle is acceptable.
 */
export function bundleProblems(metafile, workingDir = NODE_DIR) {
  const allowed = new Set(ALLOWED_API.map((f) => norm(join(API_DIR, f))));
  const problems = [];
  for (const input of Object.keys(metafile.inputs)) {
    // namespaced inputs ("<stdin>", "ns:path") are not files of apps/api; plain paths are resolved against workingDir
    const abs = norm(real(resolve(workingDir, input)));
    const rel = relative(norm(API_DIR), abs);
    const insideApi = rel !== "" && !rel.startsWith("..") && !isAbsolute(rel);
    if (insideApi && !allowed.has(abs)) problems.push(`bundles ${input}`);
  }
  for (const [file, out] of Object.entries(metafile.outputs)) {
    for (const imp of out.imports) if (imp.external && FORBIDDEN_PKG.test(imp.path)) problems.push(`${file} imports ${imp.path}`);
  }
  return problems;
}
