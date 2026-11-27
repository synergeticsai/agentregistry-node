import { test } from "node:test";
import assert from "node:assert/strict";
import { ROLES, ROLE_INFO, SETUP_PLANS, SETUP_SCHEMAS, signupSchema, nodeRegisterSchema, fieldErrors } from "../src/index.js";

test("every role has info, a setup plan and an input schema", () => {
  for (const role of ROLES) {
    assert.equal(ROLE_INFO[role].id, role);
    assert.ok(SETUP_PLANS[role].length >= 3, role);
    assert.ok(SETUP_SCHEMAS[role], role);
    const ids = SETUP_PLANS[role].map((s) => s.id);
    assert.equal(new Set(ids).size, ids.length, `${role} has duplicate step ids`);
  }
});

test("roles that need approval have a step that waits for an admin", () => {
  for (const role of ROLES) {
    const waitsForAdmin = SETUP_PLANS[role].some((s) => s.waitFor === "admin");
    assert.equal(waitsForAdmin, ROLE_INFO[role].approval !== "none", role);
  }
});

test("signup normalises email and enforces password length", () => {
  const ok = signupSchema.safeParse({ name: " Ada ", email: " Ada@Example.ORG ", password: "correct horse battery", roles: ["builder"], acceptTerms: true });
  assert.ok(ok.success);
  assert.equal(ok.data.email, "ada@example.org");
  assert.equal(ok.data.name, "Ada");

  const bad = signupSchema.safeParse({ name: "", email: "nope", password: "short", roles: [], acceptTerms: false });
  assert.ok(!bad.success);
  const f = fieldErrors(bad.error);
  for (const k of ["name", "email", "password", "roles", "acceptTerms"]) assert.ok(f[k], k);
});

test("unknown roles are rejected", () => {
  const r = signupSchema.safeParse({ name: "A", email: "a@b.io", password: "0123456789ab", roles: ["admin"], acceptTerms: true });
  assert.ok(!r.success);
});

test("node registration only accepts well-formed setup codes", () => {
  assert.ok(nodeRegisterSchema.safeParse({ code: "AR-ABCD-1234-WXYZ", publicKey: "a".repeat(44) }).success);
  assert.ok(!nodeRegisterSchema.safeParse({ code: "ar-abcd", publicKey: "a".repeat(44) }).success);
  assert.ok(!nodeRegisterSchema.safeParse({ code: "AR-ABCD-1234-WXYZ", publicKey: "<script>" }).success);
});

test("every role lists what it needs and at least one agreement", async () => {
  const { ROLE_REQUIREMENTS, requiredAgreements } = await import("../src/index.js");
  for (const role of ROLES) {
    assert.ok(ROLE_REQUIREMENTS[role].need.length >= 1, role);
    const ids = requiredAgreements(role);
    assert.ok(ids.length >= 1, role);
    assert.equal(new Set(ids).size, ids.length, `${role} agreement ids repeat`);
  }
});

test("node setup needs a Base wallet address", () => {
  const base = { region: "eu-west", organisation: "Acme Labs" };
  assert.ok(!SETUP_SCHEMAS.resolver.safeParse({ ...base, payoutWallet: "not-a-wallet" }).success);
  assert.ok(SETUP_SCHEMAS.resolver.safeParse({ ...base, payoutWallet: "0x" + "a".repeat(40) }).success);
});
