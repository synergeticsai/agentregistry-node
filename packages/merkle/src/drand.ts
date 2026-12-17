// Dating resolver answers by their drand round (WorkSettlement P7a-15 r3, `Drand` / `setDrand`): round r >= 1 of a
// drand chain is published at `genesis + (r - 1) * period`, and a resolver answer counts only for the UTC hour that
// contains its round's time. The worker MUST bucket answers into hours by that time, never by when it received them: an
// answer of the last round of hour H that arrives in H + 1 belongs to H (and is unprovable in H + 1).

/** A drand chain schedule (Solidity `WorkSettlement.Drand { uint64 genesis; uint32 period; }`). */
export interface DrandChain {
  genesis: bigint;
  period: bigint;
}

/** drand quicknet, the chain the gateway selects resolvers with (P4): genesis 1692803367, 3 s rounds. */
export const DRAND_QUICKNET: DrandChain = { genesis: 1_692_803_367n, period: 3n };

const HOUR = 3600n;

function check(c: DrandChain): void {
  if (typeof c?.genesis !== "bigint" || typeof c.period !== "bigint" || c.genesis < 1n || c.period < 1n || c.period > HOUR) {
    throw new Error("drand chain: genesis must be >= 1 and period 1-3600 s (bigints)");
  }
}

/** Unix time of round `round` (>= 1): `genesis + (round - 1) * period`. */
export function drandRoundTime(round: bigint, chain: DrandChain = DRAND_QUICKNET): bigint {
  check(chain);
  if (typeof round !== "bigint" || round < 1n || round >= 1n << 64n) throw new Error("drand round must be a uint64 >= 1");
  return chain.genesis + (round - 1n) * chain.period;
}

/** The latest round published at or before unix time `t` (>= genesis): `floor((t - genesis) / period) + 1`. */
export function drandRoundAt(t: bigint, chain: DrandChain = DRAND_QUICKNET): bigint {
  check(chain);
  if (typeof t !== "bigint" || t < chain.genesis) throw new Error("time before the drand genesis");
  return (t - chain.genesis) / chain.period + 1n;
}

/** The UTC hour index (`floor(t / 3600)`) an answer of round `round` counts for. */
export function answerHour(round: bigint, chain: DrandChain = DRAND_QUICKNET): bigint {
  return drandRoundTime(round, chain) / HOUR;
}

/** The rounds whose time lies inside hour `hour`: `[first, last]`. */
export function hourRounds(hour: bigint, chain: DrandChain = DRAND_QUICKNET): { first: bigint; last: bigint } {
  check(chain);
  const start = hour * HOUR;
  const end = start + HOUR; // exclusive
  if (end <= chain.genesis) throw new Error("hour before the drand genesis");
  const first = start <= chain.genesis ? 1n : (start - chain.genesis + chain.period - 1n) / chain.period + 1n;
  return { first, last: drandRoundAt(end - 1n, chain) };
}

/**
 * Buckets resolver answers by the hour of their drand round (receipt time is ignored). Throws on round 0, the one value
 * the contract always rejects. Returns the hours in ascending order.
 */
export function bucketAnswersByHour<T extends { answer: { drandRound: bigint } }>(
  entries: readonly T[],
  chain: DrandChain = DRAND_QUICKNET,
): Map<bigint, T[]> {
  const byHour = new Map<bigint, T[]>();
  for (const e of entries) {
    const h = answerHour(e.answer.drandRound, chain);
    const list = byHour.get(h);
    if (list) list.push(e);
    else byHour.set(h, [e]);
  }
  return new Map([...byHour].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)));
}
