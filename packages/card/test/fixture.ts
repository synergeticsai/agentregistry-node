import { createPrivateKey, createPublicKey, type KeyObject } from "node:crypto";
import { EXT, type AgentCard } from "../src/index.ts";

// RFC 8032 section 7.1, TEST 1.
export const SEED_HEX = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
export const PUB_HEX = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
export const KID = "0x" + "ab".repeat(32) + "#1";

const b64u = (hex: string) => Buffer.from(hex, "hex").toString("base64url");

export const privateKey: KeyObject = createPrivateKey({
  key: { kty: "OKP", crv: "Ed25519", d: b64u(SEED_HEX), x: b64u(PUB_HEX) },
  format: "jwk",
});
export const publicKey: KeyObject = createPublicKey(privateKey);

/** Already normalized (no default-valued properties), no signatures. */
export function sampleCard(): AgentCard {
  return {
    name: "Invoice Bot",
    description: "Reconciles invoices and pays approved ones.",
    supportedInterfaces: [
      { url: "https://invoice-bot.acme.example/a2a/v1", protocolBinding: "JSONRPC", protocolVersion: "1.0" },
    ],
    provider: { url: "https://acme.example", organization: "Acme Corp" },
    version: "1.2.0",
    documentationUrl: "https://acme.example/docs/invoice-bot",
    capabilities: {
      streaming: true,
      pushNotifications: false, // explicit optional false is kept (A2A 8.4.1 presence)
      extensions: [
        {
          uri: EXT.identity,
          params: {
            did: "did:web:acme.example:agents:invoice-bot",
            registry: "0x0000000000000000000000000000000000000000000000000000000000000001",
            erc8004: [{ agentRegistry: "eip155:8453:0x8004000000000000000000000000000000000000", agentId: "123" }],
            wallets: ["eip155:8453:0x1111111111111111111111111111111111111111"],
          },
        },
        {
          uri: EXT.intent,
          params: {
            purpose: "Pay approved supplier invoices",
            allowedActions: ["invoice.read", "payment.create"],
            forbiddenActions: ["payment.refund"],
            onBehalfOf: { type: "organization", name: "Acme Corp", did: "did:web:acme.example" },
            spendingLimits: { currency: "USD", maxPerTx: "5000.00", maxPerPeriod: "25000.5", period: "P1D" },
          },
        },
        {
          uri: EXT.payments,
          params: {
            rails: ["x402", "card"],
            x402: { network: "eip155:8453", asset: "USDC", payTo: "0x2222222222222222222222222222222222222222" },
            pricing: [{ skill: "reconcile", amount: "0.05", currency: "USD", unit: "call" }],
          },
        },
      ],
    },
    securitySchemes: { bearer: { httpAuthSecurityScheme: { scheme: "Bearer", bearerFormat: "JWT" } } },
    securityRequirements: [{ schemes: { bearer: {} } }],
    defaultInputModes: ["application/json", "text/plain"],
    defaultOutputModes: ["application/json"],
    skills: [
      {
        id: "reconcile",
        name: "Reconcile invoices",
        description: "Match invoices against purchase orders.",
        tags: ["finance", "invoices"],
        examples: ["Reconcile the March invoices"],
      },
    ],
    iconUrl: "https://acme.example/icon.png",
  };
}
