// Internal entry of @ar/verify (never published): the public API (index.ts) plus the node-network helpers this repo's
// API, node and tests use (resolver answers, selection, drand, watcher measurements, receipts, proven absence).
// The published @agentregistry/verify stays the small, frozen index.ts (test/public-api.test.ts).
export * from "./index.ts";
export { verifyAgentAbsence } from "./lookup.ts";
export type { ProvenAbsence } from "./lookup.ts";
export { answerTypedData, hashAnswer, recoverAnswerSigner, signAnswer, verifyResolverAnswer } from "./answer.ts";
export type { AbsenceProof, Answer, AnswerChecks, AnswerDomain, ResolverAnswer, ResolverAnswerContext, ResolverAnswerResult } from "./answer.ts";
export { hashMeasurement, measurementTypedData, recoverMeasurementSigner } from "./measurement.ts";
export type { Measurement, MeasurementDomain } from "./measurement.ts";
export { rankResolvers, resolveQueryKey, resolverSetRoot, searchQueryKey, verifySelection } from "./selection.ts";
export type { SelectionCheck } from "./selection.ts";
export { DRAND_DST, QUICKNET, beaconRandomness, devBeacon, drandRound, verifyBeacon } from "./drand.ts";
export type { Beacon } from "./drand.ts";
export { checkReceipt, hashReceipt, hashReview, receiptCaller, receiptTypedData, recoverReceiptSigner, recoverReviewSigner, reviewTextHash, reviewTypedData } from "./receipt.ts";
export type { ReceiptDomain, ReceiptWire, Review } from "./receipt.ts";
