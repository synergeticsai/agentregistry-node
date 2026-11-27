// SPDX-License-Identifier: Apache-2.0
// Public entry of @agentregistry/verify (workspace name @ar/verify). Every export is listed here explicitly and tagged:
//  @public   part of the semver-stable API of the published package;
//  @internal exported for this repo's own tests and tools, may change in any release.
// test/public-api.test.ts freezes this list: adding or removing an export fails it until the snapshot is updated on
// purpose (with a changeset that says why).

/** @public */
export { verifyAgentResult } from "./lookup.ts";
/** @internal lone-surrogate check used where String.prototype.isWellFormed is missing */
export { wellFormedFallback } from "./lookup.ts";
/** @public */
export type { AgentProof, ProvenAgent, VerifiableAgent, VerifyChecks, VerifyContext, VerifyResult, WireProof } from "./lookup.ts";

/** @public */
export { verifyKya, credHashOf, decodeKyaAttestationData, encodeKyaAttestationData } from "./kya.ts";
/** @public */
export { STATUS_LIST_MIN_BITS, decodeStatusList, statusBit } from "./kya.ts";
/** @public */
export type { KyaAttestation, KyaContext, KyaCredentialClaims, KyaResult } from "./kya.ts";

/** @public the leaf key of an agent, agentKey(registryId, NFC(agentId)): verifyKya's `agentKey` */
export { agentKey } from "@ar/merkle";
/** @public */
export type { Hex } from "@ar/merkle";
/** @public a WebCrypto CryptoKey or a Node KeyObject */
export type { KeyLike } from "@ar/card";
