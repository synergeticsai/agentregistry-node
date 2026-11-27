import ipaddr from "ipaddr.js";

/**
 * Who a resolver request is from, for the per-client rate limit (P4 Task 11 fix round 1, P4-R22 I1).
 *
 * The node serves plain HTTP; in production a TLS-terminating proxy sits in front of it, so the socket peer is the proxy.
 * X-Forwarded-For is read ONLY when the socket peer is in TRUSTED_PROXIES (an explicit setting, default none): the client
 * is then the rightmost hop that is not itself a trusted proxy (the hops to its left are the client's own claims). With no
 * trusted proxy configured the header is ignored, so a client can never pick its own bucket.
 *
 * Keys: an IPv4 address as is (an IPv4-mapped IPv6 address is its IPv4 address); an IPv6 address by its /64, the block one
 * subscriber normally holds, so rotating addresses inside it does not reset the limit.
 */

type Ip = ipaddr.IPv4 | ipaddr.IPv6;
export type TrustedProxies = readonly [Ip, number][];

/** A literal IPv4 (four-part decimal) or IPv6 address, with an optional [brackets] / port as some proxies write it; else null. */
function parseIp(raw: string): Ip | null {
  let s = raw.trim();
  const bracket = /^\[([^\]]+)\](?::\d{1,5})?$/.exec(s);
  if (bracket) s = bracket[1]!;
  else if (/^\d{1,3}(\.\d{1,3}){3}:\d{1,5}$/.test(s)) s = s.slice(0, s.lastIndexOf(":"));
  try {
    if (ipaddr.IPv4.isValidFourPartDecimal(s)) return ipaddr.IPv4.parse(s);
    if (ipaddr.IPv6.isValid(s)) return ipaddr.process(s);
  } catch {
    // not an address
  }
  return null;
}

/** TRUSTED_PROXIES entries (IP addresses or CIDRs). Throws on an entry that is neither. */
export function parseTrustedProxies(list: readonly string[]): TrustedProxies {
  return list.map((entry): [Ip, number] => {
    const s = entry.trim();
    try {
      if (s.includes("/")) {
        const [addr, bits] = ipaddr.parseCIDR(s);
        if (addr.kind() === "ipv4") {
          if (ipaddr.IPv4.isValidFourPartDecimal(s.slice(0, s.indexOf("/")))) return [addr, bits];
        } else {
          const v6 = addr as ipaddr.IPv6;
          // an IPv4-mapped range (::ffff:a.b.c.d/n, n ≥ 96) matches the IPv4 addresses peers are normalised to
          return v6.isIPv4MappedAddress() && bits >= 96 ? [v6.toIPv4Address(), bits - 96] : [v6, bits];
        }
      } else {
        const ip = parseIp(s);
        if (ip) return [ip, ip.kind() === "ipv4" ? 32 : 128];
      }
    } catch {
      // reported below
    }
    throw new Error(`TRUSTED_PROXIES: "${s}" is not an IP address or CIDR`);
  });
}

const trustedBy = (ip: Ip, trusted: TrustedProxies) => trusted.some(([range, bits]) => range.kind() === ip.kind() && ip.match(range as never, bits));

/** The rate-limit key of an address: IPv4 as is, IPv6 by its /64. */
export function keyOfIp(ip: Ip): string {
  if (ip.kind() === "ipv4") return ip.toString();
  const parts = (ip as ipaddr.IPv6).parts.slice(0, 4);
  return `${new ipaddr.IPv6([...parts, 0, 0, 0, 0]).toString()}/64`;
}

/**
 * The client's rate-limit key: the socket peer's, or, when the peer is a trusted proxy, the rightmost X-Forwarded-For hop
 * that is not a trusted proxy. A malformed hop stops the walk at the last trusted hop (the key never comes from free text).
 */
export function clientKey(peer: string | undefined, forwardedFor: string | undefined, trusted: TrustedProxies): string {
  const p = peer === undefined ? null : parseIp(peer);
  if (!p) return peer ?? "unknown";
  if (!trusted.length || !forwardedFor || !trustedBy(p, trusted)) return keyOfIp(p);
  const hops = forwardedFor.split(",");
  let last = p;
  for (let i = hops.length - 1; i >= 0; i--) {
    const h = parseIp(hops[i]!);
    if (!h) break;
    last = h;
    if (!trustedBy(h, trusted)) break;
  }
  return keyOfIp(last);
}
