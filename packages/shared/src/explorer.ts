/** Public operator explorer response shapes (P8b Task 6). No endpoints, IPs, emails or node ids: per-operator aggregates only. Amounts are decimal strings of base units. */

export type ExplorerWindow = "7d" | "30d" | "90d";

export interface ExplorerLeaderboardRow {
  /** null while the operator has fewer than the minimum sample hours ("new", unranked) */
  rank: number | null;
  isNew: boolean;
  /** lowercase 0x address */
  operator: string;
  /** only when the name is approved */
  displayName: string | null;
  uptimePct: number;
  answerSuccessPct: number;
  latencyP95Ms: number | null;
  rewardsUsdc: string;
  stake: string;
  seat: string | null;
  ladder: string | null;
  nodesActive: number;
}

export interface ExplorerLeaderboardResponse {
  window: ExplorerWindow;
  rows: ExplorerLeaderboardRow[];
  nextCursor: string | null;
}

export interface ExplorerSlash {
  epoch: number;
  reasonCode: string;
  amount: string;
  day: string;
}

export interface ExplorerOperatorDay {
  day: string;
  uptimePct: number;
  answerSuccessPct: number;
  latencyP50Ms: number | null;
  latencyP95Ms: number | null;
  answersTotal: string;
  rewardsUsdc: string;
  rewardsSgtx: string;
}

export interface ExplorerOperatorDetail {
  operator: string;
  displayName: string | null;
  links: Record<string, string>;
  seat: string | null;
  ladder: string | null;
  stake: string;
  nodesActive: number;
  regions: string[];
  series: ExplorerOperatorDay[];
  slashes: ExplorerSlash[];
}
