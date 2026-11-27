// Portable base64url (RFC 4648 section 5) over Uint8Array: no Buffer, so @ar/card and @ar/verify run in browsers.

const ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const LOOKUP = new Int16Array(128).fill(-1);
for (let i = 0; i < ALPHABET.length; i++) LOOKUP[ALPHABET.charCodeAt(i)] = i;

/** base64url without padding. */
export function b64urlEncode(bytes: Uint8Array): string {
  let out = "";
  let i = 0;
  for (; i + 2 < bytes.length; i += 3) {
    const n = (bytes[i]! << 16) | (bytes[i + 1]! << 8) | bytes[i + 2]!;
    out += ALPHABET[n >> 18]! + ALPHABET[(n >> 12) & 63]! + ALPHABET[(n >> 6) & 63]! + ALPHABET[n & 63]!;
  }
  const rest = bytes.length - i;
  if (rest === 1) {
    const n = bytes[i]! << 16;
    out += ALPHABET[n >> 18]! + ALPHABET[(n >> 12) & 63]!;
  } else if (rest === 2) {
    const n = (bytes[i]! << 16) | (bytes[i + 1]! << 8);
    out += ALPHABET[n >> 18]! + ALPHABET[(n >> 12) & 63]! + ALPHABET[(n >> 6) & 63]!;
  }
  return out;
}

/**
 * Strict base64url decode: only `A-Z a-z 0-9 - _`, no padding, no impossible length (4n+1), and the unused trailing
 * bits must be zero, so every byte string has exactly one accepted spelling. Throws `Error("invalid base64url")`.
 */
export function b64urlDecode(s: string): Uint8Array {
  if (typeof s !== "string" || s.length % 4 === 1) throw new Error("invalid base64url");
  const out = new Uint8Array(Math.floor((s.length * 3) / 4));
  let o = 0;
  let acc = 0;
  let bits = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    const v = c < 128 ? LOOKUP[c]! : -1;
    if (v < 0) throw new Error("invalid base64url");
    acc = ((acc << 6) | v) & 0xffffff;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out[o++] = (acc >> bits) & 0xff;
    }
  }
  if (bits > 0 && (acc & ((1 << bits) - 1)) !== 0) throw new Error("invalid base64url");
  return out;
}

/** UTF-8 helpers (TextEncoder / TextDecoder exist in every browser and in Node). */
const utf8Enc = new TextEncoder();
// ignoreBOM: true keeps a leading U+FEFF (as Buffer did), so a BOM-prefixed header or payload never parses as JSON
const utf8Dec = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
/** base64url of the UTF-8 bytes of `s`. */
export const b64urlEncodeUtf8 = (s: string): string => b64urlEncode(utf8Enc.encode(s));
/** UTF-8 text of a strict base64url string; throws on malformed base64url or invalid UTF-8. */
export const b64urlDecodeUtf8 = (s: string): string => utf8Dec.decode(b64urlDecode(s));
