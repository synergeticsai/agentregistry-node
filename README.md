# Agent Registry Node

Run a node for the [Synergetics Agent Registry](https://agentregistry-stg.synergetics.ai). Your node joins the network, keeps a verified copy of the registry, answers agent lookups with signed, provable answers, and can host your own agents.

> **Testnet.** This release runs on the Synergetics testnet (Base Sepolia, chain id 84532). Its tokens (tSGTX) have no value. Never use a wallet that holds real funds.

## What you need

| | |
|---|---|
| **Docker** | Docker Engine or Docker Desktop with Compose v2. Check with `docker compose version`. Linux, macOS and Windows all work. |
| **A public https address** | Clients reach your node over https, and the network refuses plain http. You need a domain name pointing at this machine, or a tunnel. See [HTTPS](#https). |
| **An account** | Sign in at [agentregistry-stg.synergetics.ai](https://agentregistry-stg.synergetics.ai/app) to create a join token. |
| **A machine** | 1 CPU, 1 GB RAM and 5 GB disk are enough to start. Port 8443 is used locally. |

## Quick start (about 10 minutes)

**1. Get the code**

```sh
git clone https://github.com/<your-org>/agentregistry-node.git
cd agentregistry-node
```

**2. Create a join token**

Sign in on the web app and open the **Node console**. Click **Create join token** and copy it. It works once and is valid for 24 hours. The console also shows a ready-made `.env` you can paste.

**3. Configure**

```sh
cp .env.example .env
```

Open `.env` and fill in the three required values:

```ini
AR_JOIN_TOKEN=arj_...                 # the token from step 2
PUBLIC_URL=https://node.example.com   # your node's public https address
NODE_LABEL=my-node                    # a name shown on the Nodes page
```

The network settings (`API_URL`, `CHAIN_RPC_URL`, `CHAIN_ID`) already point at the testnet. Keep `.env` private: it holds your token.

**4. Start**

```sh
docker compose up -d
docker compose logs -f node
```

The first start builds the image (a few minutes) and creates your node's keys. It joins the network with your token, checks the network's contracts on chain, and starts syncing. Press `Ctrl+C` to stop following the logs; the node keeps running.

**5. Check it is online**

```sh
curl http://localhost:8443/health
curl https://node.example.com/health    # your PUBLIC_URL, from outside
```

Within a few minutes your node shows as **online** on the **Nodes** page and in your Node console.

## HTTPS

Pick one way to give the node a public https address.

**Option A: built-in HTTPS (easiest with a domain).** Caddy is included and gets a free certificate automatically.

1. Point your domain's DNS record (A or AAAA) at this machine, and open ports 80 and 443.
2. In `.env`, set:
   ```ini
   NODE_DOMAIN=node.example.com
   PUBLIC_URL=https://node.example.com
   ```
3. Start with the `https` profile:
   ```sh
   docker compose --profile https up -d
   ```

**Option B: your own reverse proxy** (nginx, Traefik, a cloud load balancer). Forward `https://<your domain>` to `http://127.0.0.1:8443` on this machine, then set `PUBLIC_URL` to that https address.

**Option C: a tunnel** (no open ports, works behind NAT). For example, a [Cloudflare Tunnel](https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/) with a named hostname that forwards to `http://localhost:8443`. Use a tunnel with a fixed hostname. A temporary random URL changes on restart, and your node's address should not change.

The node's port is published on `127.0.0.1` only. Nothing reaches it from outside except through your https front. To publish it on every interface, set `NODE_BIND=0.0.0.0`.

## Everyday commands

| Task | Command |
|---|---|
| Status and logs | `docker compose ps` and `docker compose logs -f node` |
| Health | `curl http://localhost:8443/health` |
| Stop / start | `docker compose stop` and `docker compose start` |
| Restart after changing `.env` | `docker compose up -d` |
| Show the node's keys | `docker compose exec node ar keys show` |
| Host an agent | `docker compose exec node ar agent add --name "My Agent" --url https://my-agent.example.org` |
| List hosted agents | `docker compose exec node ar agent list` |
| All commands | `docker compose exec node ar --help` |

## Stake (optional, earns rewards)

An online node needs a stake (1,000 tSGTX by default) to count as **active** and earn the hourly reward.

1. In the Node console, use the **faucet** to get test tokens for a **test** wallet.
2. Save that wallet's private key in a file named `operator.key` next to `docker-compose.yml`. Use a throwaway test wallet only, and never commit this file.
3. Copy it into the node and point the node at it:
   ```sh
   docker compose cp operator.key node:/data/operator.key
   ```
   In `.env`, set `OPERATOR_KEY_FILE=/data/operator.key`, then run `docker compose up -d`.
4. Dry run, then send:
   ```sh
   docker compose exec node ar node stake
   docker compose exec node ar node stake --yes
   ```
5. In the Node console, **link the wallet** by signing the message with the same wallet. The node shows as staked once the network has seen the stake, usually within a few minutes.

## Upgrade

```sh
git pull
docker compose up -d --build
```

Your node's keys and data live in the `node-data` volume and are kept across upgrades. If the network requires a newer version, the logs and `/health` say `NODE_UPGRADE_REQUIRED`, and the node stops signing until you upgrade.

## Back up your node

The `node-data` Docker volume **is** your node: its keys, settings and synced data. Back it up:

```sh
docker run --rm -v agentregistry-node_node-data:/data -v "$PWD":/backup alpine tar czf /backup/node-data.tgz -C /data .
```

Never run two copies of the node with the same keys at the same time.

## Troubleshooting

| Problem | What to do |
|---|---|
| `set PUBLIC_URL in .env` when starting | You have no `.env` yet, or a required value is empty. Run `cp .env.example .env` and fill it in. |
| Token expired, used or invalid | Tokens work once and last 24 hours. Create a new one in the Node console, put it in `AR_JOIN_TOKEN`, and run `docker compose up -d`. |
| `PUBLIC_URL` refused | It must be `https://` and reachable from the internet, not a private or local address. Test from another network: `curl https://<PUBLIC_URL>/health`. |
| Node not on the Nodes page | Run `docker compose logs node`. The first error line names the cause: a refused join, an unreachable `API_URL` or RPC, or a `deployment` error (wrong `CHAIN_ID`). |
| `not_anchored` | New nodes and agents become provable after the next hourly epoch. Wait; nothing needs fixing. |
| HTTPS profile: no certificate | Check that the DNS record points at this machine, ports 80 and 443 are open, and `NODE_DOMAIN` is set. Then run `docker compose logs https`. |
| Port 8443 in use | Set `NODE_PORT` to a free port in `.env`, and point your proxy at it. |
| Start over completely | `docker compose down -v` **deletes your node's keys and data**. You then need a new join token. |

## Settings

All settings go in `.env`. Only the first three are required.

| Variable | Default | Meaning |
|---|---|---|
| `AR_JOIN_TOKEN` | (required at first start) | Join token from the Node console. Single use; ignored once joined. |
| `PUBLIC_URL` | (required) | Your node's public https address. |
| `NODE_LABEL` | (required) | Your node's name on the Nodes page. |
| `NODE_DOMAIN` | | Domain for the built-in HTTPS front (`--profile https`). |
| `NODE_KEY_PASSPHRASE` | | Encrypts the key files (12+ characters). Needed on every start once set. |
| `API_URL` | `https://agentregistry-stg.synergetics.ai` | The registry hub the node follows. |
| `CHAIN_RPC_URL` | `https://sepolia.base.org` | Base Sepolia RPC. A private RPC (Alchemy, Infura, QuickNode) is more reliable. |
| `CHAIN_ID` | `84532` | Base Sepolia. |
| `MODE` | `resolver` | `resolver` serves lookups. `watcher` checks other nodes. |
| `NODE_PORT` / `NODE_BIND` | `8443` / `127.0.0.1` | Host port and interface. |
| `OPERATOR_KEY_FILE` | | Test wallet key file, only for `ar node stake`. |
| `LOG_LEVEL` | `info` | `debug`, `info`, `warn` or `error`. |

## For developers

Requires Node.js 24 or newer.

```sh
npm ci
npm test          # builds, then runs the unit tests
npm run typecheck
npm run ar -- --help
```

| Path | What it is |
|---|---|
| `apps/node` | The node and the `ar` command line (entry point `src/main.ts`) |
| `packages/chain` | Contract ABIs and chain clients |
| `packages/merkle` | The registry's Merkle trees and proofs |
| `packages/card` | Agent card schema, hashing and signatures |
| `packages/verify` | Answer verification, node selection and drand rounds |
| `packages/shared` | Shared types |
| `apps/api/src/net` | The SSRF-safe HTTP client the node shares with the hub |
| `smartcontracts/abi` | Contract ABIs the chain package is generated from |

## Security

Report vulnerabilities privately; see [SECURITY.md](SECURITY.md). Your node's keys are created on your machine and never leave it.

## License

[Apache License 2.0](LICENSE).
