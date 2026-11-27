import { buildSafeFetch, type SafeFetch, type SafeFetchHooks } from "./safe-fetch-core.js";

/**
 * TEST ONLY (@ar/api/testing): a safeFetch with hooks (a fake resolver, extra fixture ports, and `dial`, which points the
 * validated address at a local fixture). `dial` bypasses the address pinning, so this refuses to run outside a test
 * process (node --test sets NODE_TEST_CONTEXT) unless NODE_ENV=test. Never import it from production code.
 */
export function createTestSafeFetch(hooks: SafeFetchHooks): SafeFetch {
  if (!process.env.NODE_TEST_CONTEXT && process.env.NODE_ENV !== "test") throw new Error("createTestSafeFetch is usable only in tests");
  return buildSafeFetch(hooks);
}
