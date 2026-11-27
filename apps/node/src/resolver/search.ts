import type { Hex } from "@ar/merkle";
import type { VerifiedState } from "../sync/trees.js";

/**
 * Search over a verified epoch (P4 Task 11; fix round 1, P4-R22 I2). An index of the epoch's leaves is built once per
 * VerifiedState (main.ts starts it as soon as the sync accepts the epoch; else the first search or id lookup does; it
 * yields to the event loop every INDEX_CHUNK leaves) and dropped with it. Only ANSWERABLE leaves (a verified card, status
 * listed) are searchable; an opaque leaf is indexed by its id only so an id lookup can report it unanswerable.
 *
 * Matching is the API's builtin provider's (apps/api lookup/provider.ts termsOf / matches): the terms of a query are its
 * lowercase [a-z0-9] runs longer than 2 characters, stop words removed, at most 16; a leaf's score is how many terms occur
 * (as substrings) in its card's name, description and skill names. Results: score > 0 and tier ≥ minLevel, by score, then
 * tier (both descending), then (registryId, key) ascending. A query with no terms matches nothing (the route answers 400).
 *
 * The index never keeps a leaf's text: it keeps its TOKENS (the maximal [a-z0-9] runs of 3 or more characters) in an
 * inverted index (token → leaves) plus a trigram index (trigram → tokens). A term (only [a-z0-9], ≥ 3 characters) occurs
 * in a text exactly when it occurs inside one of the text's tokens, so a query looks up the tokens holding the term's
 * rarest trigram, keeps those that contain the term, and scores only the leaves they list: a request touches the leaves
 * that match, never the whole epoch, and only the best `limit` are kept (a bounded insertion, never a sort of the matches).
 * The index is bounded PER LEAF (fix round 2, P4-R23): a leaf whose own tokens exceed the leaf budget (more than
 * `leafTokens` distinct tokens, or more than `leafCost` token + trigram entries) is kept aside ALONE with its text and
 * matched by scanning, so results never depend on the budget, and cards an attacker makes oversized cannot use up room.
 * The index is bounded IN ALL by fixed caps (fix round 3, P4-R24 R3-I1): at most `tokens` distinct tokens and `postings`
 * entries (token → leaf plus trigram → token), whatever the epoch's size. A leaf within its budget is indexed while its NEW
 * tokens (and their trigrams) fit; once the token budget is spent, only leaves whose tokens are all indexed already are
 * added (they cost one entry per token). Any other leaf is scanned. Honest cards mostly reuse common vocabulary, so they
 * stay indexed; cards of unique tokens are the ones that stop being indexed. The scan's cost grows with their number
 * (exposed as ar_search_overflow_leaves); results never change.
 */

export interface IndexedLeaf {
  registryId: Hex;
  key: Hex;
  id: string | null;
  did: string | null;
  tier: number;
  answerable: boolean;
}

export interface IndexCaps {
  /** the leaf budget: distinct tokens of one leaf */
  leafTokens: number;
  /** the leaf budget: one leaf's tokens plus the trigrams of each of them (an upper bound on the entries it adds) */
  leafCost: number;
  /** distinct tokens (global, fixed: not proportional to the epoch) */
  tokens: number;
  /** token → leaf entries plus trigram → token entries (global, fixed) */
  postings: number;
}
const TOKENS_CAP = 2_000_000;
const POSTINGS_CAP = 24_000_000;
/**
 * The leaf budget and the fixed global caps. Both caps full (2M unique tokens, then cards reusing them) measured 750–820 MB
 * of heap for the token index on Node 24 (4M / 40M would be about 1.4 GB, too close to a default heap with the epoch beside
 * it). The overflow adds at most 2 KB of text per scanned leaf, whose card the epoch holds anyway.
 */
export const INDEX_CAPS: IndexCaps = { leafTokens: 128, leafCost: 1_024, tokens: TOKENS_CAP, postings: POSTINGS_CAP };

export interface EpochIndex {
  /** agent uuid → leaf */
  byId: Map<string, IndexedLeaf>;
  /** the searchable leaves (answerable and listed); the indexes below refer to them by position */
  searchable: IndexedLeaf[];
  /** token → positions of the searchable leaves whose text holds it */
  postings: Map<string, number[]>;
  /** trigram → the tokens that contain it */
  grams: Map<string, string[]>;
  /** the entries of `postings` plus those of `grams` (≤ the postings cap) */
  entries: number;
  /** searchable leaves left out of the token index (over the leaf budget, or the global caps): matched by scanning their text */
  overflow: { i: number; hay: string }[];
}

/** The sizes /metrics reports (ar_search_index_tokens, ar_search_index_entries, ar_search_overflow_leaves). */
export interface IndexStats {
  tokens: number;
  entries: number;
  overflow: number;
}
export const statsOf = (index: EpochIndex): IndexStats => ({ tokens: index.postings.size, entries: index.entries, overflow: index.overflow.length });

const INDEX_CHUNK = 2_000;
const MAX_HAY = 2_048;
const STOP = new Set(["the", "and", "for", "that", "agent", "agents", "with", "verified", "kya"]);
const LISTED = 1;
const TOKEN = /[a-z0-9]{3,}/g;

export const termsOf = (q: string): string[] => q.toLowerCase().split(/[^a-z0-9]+/).filter((t) => t.length > 2 && !STOP.has(t)).slice(0, 16);

function hayOf(card: Record<string, unknown>): string {
  const str = (v: unknown) => (typeof v === "string" ? v : "");
  const skills = Array.isArray(card.skills) ? card.skills.map((s) => str((s as { name?: unknown } | null)?.name)).filter(Boolean) : [];
  return `${str(card.name)} ${str(card.description)} ${skills.join(" ")}`.toLowerCase().slice(0, MAX_HAY);
}

function gramsOf(token: string): Set<string> {
  const g = new Set<string>();
  for (let k = 0; k + 3 <= token.length; k++) g.add(token.slice(k, k + 3));
  return g;
}

const indexes = new WeakMap<VerifiedState, Promise<EpochIndex>>();

/** The index of `state` (built once, shared by concurrent callers; a failed build is tried again next time). */
export function indexOf(state: VerifiedState): Promise<EpochIndex> {
  let p = indexes.get(state);
  if (!p) {
    p = buildIndex(state);
    indexes.set(state, p);
    p.catch(() => indexes.delete(state));
  }
  return p;
}

/** Builds the index of `state` (see the module comment); `caps` bound the token index per leaf and in all. */
export async function buildIndex(state: VerifiedState, caps: IndexCaps = INDEX_CAPS): Promise<EpochIndex> {
  const byId = new Map<string, IndexedLeaf>();
  const searchable: IndexedLeaf[] = [];
  const postings = new Map<string, number[]>();
  const grams = new Map<string, string[]>();
  const overflow: { i: number; hay: string }[] = [];
  let used = 0;
  let n = 0;
  for (const registryId of state.registries) {
    for (const [key] of state.branch(registryId).entries()) {
      if (++n % INDEX_CHUNK === 0) await new Promise((r) => setImmediate(r));
      const l = state.leaf(registryId, key);
      if (!l) continue;
      const answerable = l.card !== null && l.status !== null && l.tier !== null && l.kyaCredHash !== null && l.updatedEpoch !== null;
      const entry: IndexedLeaf = { registryId, key, id: l.id, did: l.agentId, tier: l.tier ?? 0, answerable };
      if (l.id) byId.set(l.id.toLowerCase(), entry);
      if (!answerable || l.status !== LISTED) continue;
      const i = searchable.push(entry) - 1;
      const hay = hayOf(l.card!);
      const tokens = new Set(hay.match(TOKEN) ?? []);
      if (tokens.size > caps.leafTokens) {
        overflow.push({ i, hay });
        continue;
      }
      // the leaf budget counts the trigrams of ALL its tokens, so it depends on the leaf alone (never on key order); the
      // global caps count what the leaf really adds: one entry per token, plus the trigram entries of its new tokens.
      // Once the token budget is spent, only a leaf with no new token fits.
      const fresh = new Map<string, Set<string>>();
      let cost = tokens.size;
      let adds = tokens.size;
      for (const t of tokens) {
        const g = gramsOf(t);
        cost += g.size;
        if (!postings.has(t)) {
          fresh.set(t, g);
          adds += g.size;
        }
      }
      if (cost > caps.leafCost || postings.size + fresh.size > caps.tokens || used + adds > caps.postings) {
        overflow.push({ i, hay });
        continue;
      }
      used += adds;
      for (const t of tokens) {
        let p = postings.get(t);
        if (!p) {
          postings.set(t, (p = []));
          for (const g of fresh.get(t)!) {
            const list = grams.get(g);
            if (list) list.push(t);
            else grams.set(g, [t]);
          }
        }
        p.push(i);
      }
    }
  }
  return { byId, searchable, postings, grams, entries: used, overflow };
}

/** The tokens of the index that contain `term` (≥ 3 characters): those holding its rarest trigram, filtered. */
function tokensContaining(index: EpochIndex, term: string): string[] {
  let fewest: string[] | undefined;
  for (let k = 0; k + 3 <= term.length; k++) {
    const list = index.grams.get(term.slice(k, k + 3));
    if (!list) return [];
    if (!fewest || list.length < fewest.length) fewest = list;
  }
  return fewest ? fewest.filter((t) => t.includes(term)) : [];
}

/** The best `limit` searchable leaves of `index` for `q` at `minLevel` (see the module comment). */
export function search(index: EpochIndex, q: string, minLevel: number, limit: number): IndexedLeaf[] {
  const terms = termsOf(q);
  if (!terms.length || limit < 1) return [];
  // a term given twice counts twice (as the API's matches does)
  const weight = new Map<string, number>();
  for (const t of terms) weight.set(t, (weight.get(t) ?? 0) + 1);
  const leaves = index.searchable;
  const score = new Uint8Array(leaves.length); // ≤ 16
  const mark = new Uint8Array(leaves.length); // the term (1-based) that last counted the leaf
  const touched: number[] = [];
  let pass = 0;
  for (const [term, w] of weight) {
    pass++;
    const hit = (i: number) => {
      if (mark[i] === pass) return;
      mark[i] = pass;
      if (score[i] === 0) touched.push(i);
      score[i]! += w;
    };
    for (const tok of tokensContaining(index, term)) for (const i of index.postings.get(tok)!) hit(i);
    for (const o of index.overflow) if (o.hay.includes(term)) hit(o.i);
  }
  const before = (a: number, b: number): boolean => {
    const x = leaves[a]!;
    const y = leaves[b]!;
    if (score[a] !== score[b]) return score[a]! > score[b]!;
    if (x.tier !== y.tier) return x.tier > y.tier;
    if (x.registryId !== y.registryId) return x.registryId < y.registryId;
    return x.key < y.key;
  };
  // the best `limit`, best first: a bounded insertion (limit ≤ 20), never a sort of every match
  const best: number[] = [];
  for (const i of touched) {
    if (leaves[i]!.tier < minLevel) continue;
    if (best.length === limit) {
      if (!before(i, best[limit - 1]!)) continue;
      best[limit - 1] = i;
    } else {
      best.push(i);
    }
    for (let j = best.length - 1; j > 0 && before(best[j]!, best[j - 1]!); j--) [best[j], best[j - 1]] = [best[j - 1]!, best[j]!];
  }
  return best.map((i) => leaves[i]!);
}
