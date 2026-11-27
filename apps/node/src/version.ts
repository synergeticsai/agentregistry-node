/** The node software version (heartbeat, /health, registration). Equals apps/node/package.json "version" (checked by test/cli.test.ts). */
export const NODE_VERSION = "0.1.0";

/** Launch L4b: the node protocol version sent at join and with every heartbeat (bump it when the node-hub wire contract changes incompatibly). */
export const NODE_PROTOCOL_VERSION = 1;

const IMAGE_VERSION = /^[0-9A-Za-z.+_-]{1,40}$/;
/**
 * The container image version, sent at join and with every heartbeat: NODE_IMAGE_VERSION (set by the image build,
 * Dockerfile.node), else the software version. A value the hub would refuse is not sent.
 */
export function nodeImageVersion(env: Record<string, string | undefined> = process.env): string {
  const v = env.NODE_IMAGE_VERSION?.trim();
  return v && IMAGE_VERSION.test(v) ? v : NODE_VERSION;
}
