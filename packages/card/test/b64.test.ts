import { test } from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { b64urlDecode, b64urlDecodeUtf8, b64urlEncode, b64urlEncodeUtf8 } from "../src/index.ts";

test("b64url round-trips 1000 random byte strings and matches Node's encoder", () => {
  for (let i = 0; i < 1000; i++) {
    const bytes = new Uint8Array(randomBytes(i % 97));
    const s = b64urlEncode(bytes);
    assert.equal(s, Buffer.from(bytes).toString("base64url"));
    assert.deepEqual(b64urlDecode(s), bytes);
  }
});

test("b64url decode rejects padding, the standard alphabet, impossible lengths and non-canonical trailing bits", () => {
  const ok = b64urlEncode(new Uint8Array([1, 2, 3, 4]));
  assert.equal(ok, "AQIDBA");
  for (const bad of ["AQIDBA==", "AQIDBA=", "ab+c", "ab/c", "a b", "A", "AQIDB", "AQIDBB", "é", "\n"]) {
    assert.throws(() => b64urlDecode(bad), /base64url/, bad);
  }
  assert.deepEqual(b64urlDecode(""), new Uint8Array(0));
  assert.throws(() => b64urlDecode(42 as unknown as string), /base64url/);
});

test("b64url returns plain Uint8Array (never a Buffer)", () => {
  const out = b64urlDecode("AQIDBA");
  assert.equal(Object.getPrototypeOf(out), Uint8Array.prototype);
});

test("UTF-8 decoding keeps a leading BOM (as Buffer did), so a BOM-prefixed header never parses as JSON", () => {
  const withBom = b64urlEncodeUtf8("﻿{\"alg\":\"EdDSA\"}");
  assert.equal(b64urlDecodeUtf8(withBom), "﻿{\"alg\":\"EdDSA\"}");
  assert.equal(Buffer.from(withBom, "base64url").toString("utf8"), b64urlDecodeUtf8(withBom), "same as the Node path");
  assert.throws(() => JSON.parse(b64urlDecodeUtf8(withBom)));
  assert.throws(() => b64urlDecodeUtf8(b64urlEncode(new Uint8Array([0xff, 0xfe]))), "invalid UTF-8 is refused");
});
