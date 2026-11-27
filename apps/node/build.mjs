// Bundles the node into dist/ (one ESM file, the image's entry point src/main.ts: the `ar` CLI and the node).
// Workspace packages (@ar/chain built to its dist/ first, @ar/api/safe-fetch from source) are bundled in; every other
// bare import (npm packages) stays external and is installed in the image from this package's "dependencies" (the @ar/*
// ones are devDependencies because they only exist at build time). The worker's pattern.
//
// Guard (P4 global constraint "Style"): apps/node never imports @ar/api modules that touch the database; the one
// allowed import is @ar/api/safe-fetch. The build fails when the bundle holds any other apps/api source or imports a
// database / server package (bundle-guard.mjs). AR_NODE_OUTDIR overrides the output directory (tests).
import { build } from "esbuild";
import { NODE_DIR, bundleProblems, externalNpm } from "./bundle-guard.mjs";

const outdir = process.env.AR_NODE_OUTDIR || "dist";

const result = await build({
  absWorkingDir: NODE_DIR,
  entryPoints: ["src/main.ts"],
  outdir,
  bundle: true,
  platform: "node",
  format: "esm",
  target: "node24",
  sourcemap: true,
  metafile: true,
  plugins: [externalNpm],
  logLevel: "warning",
});

const problems = bundleProblems(result.metafile, NODE_DIR);
if (problems.length) {
  console.error(`apps/node may import only @ar/api/safe-fetch from the API, and no database code:\n  ${problems.join("\n  ")}`);
  process.exit(1);
}
console.log(`Built apps/node/${outdir}/`);
