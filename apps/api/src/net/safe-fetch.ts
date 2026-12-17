import { buildSafeFetch, type SafeFetch } from "./safe-fetch-core.js";

/**
 * The production outbound fetch (global constraint "Outbound HTTP", rulings P2-R45 / P2-R46): system DNS, ports 443 / 80,
 * no hooks. See safe-fetch-core.ts for the rules. Tests that need a fixture use safe-fetch-testing.ts instead.
 */
export const safeFetch: SafeFetch = buildSafeFetch();

export { SAFE_FETCH_DEFAULTS, SafeFetchError, answeredFromDomain, isBlockedAddress, type Resolver, type SafeFetch, type SafeFetchErrorCode, type SafeFetchInit, type SafeFetchResponse } from "./safe-fetch-core.js";
