// SPDX-License-Identifier: Apache-2.0
// Writes the deterministic proof bundle: node packages/verify/test/fixtures/write-proof-bundle.ts [out.json]
// Default output: examples/fixtures/proof-bundle.json (checked by packages/verify/test/public-api.test.ts).
import { writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { makeProofBundle } from "./proof-bundle.ts";

export const DEFAULT_OUT = resolve(import.meta.dirname, "../../../../examples/fixtures/proof-bundle.json");
export const serialize = async () => `${JSON.stringify(await makeProofBundle(), null, 2)}\n`;

if (import.meta.main) {
  const out = resolve(process.argv[2] ?? DEFAULT_OUT);
  writeFileSync(out, await serialize());
  console.log(`wrote ${out}`);
}
