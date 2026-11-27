# Agent Registry Node

Run a node for the [Synergetics Agent Registry](https://agentregistry-stg.synergetics.ai). Your node joins the network, keeps a verified copy of the registry, answers agent lookups with signed, provable answers, and can host your own agents.

> **Testnet.** This release runs on the Synergetics testnet (Base Sepolia, chain id 84532). Its tokens (tSGTX) have no value. Never use a wallet that holds real funds.

## What you need

- **A server or computer** with Docker, or a fresh Linux server, where the installer sets Docker up for you. It needs at least 2 GB RAM and 20 GB disk. Linux, macOS and Windows all work; for AWS, Google Cloud and Azure see the **[cloud guide](docs/cloud.md)**.
- **A public https address.** The easiest is a domain name pointing at the server, with ports 80 and 443 open: the installer then gets a certificate automatically. A reverse proxy or a tunnel works too. See [HTTPS](#https).
- **A join token.** Sign in at [agentregistry-stg.synergetics.ai](https://agentregistry-stg.synergetics.ai/app), open the **Node console** and click **Create join token**. It works once and is valid for 24 hours.

## Install

**Linux or macOS**

```sh
git clone https://github.com/<your-org>/agentregistry-node.git
cd agentregistry-node
./install.sh
```

**Windows** (PowerShell, with Docker Desktop running)

```powershell
git clone https://github.com/<your-org>/agentregistry-node.git
cd agentregistry-node
powershell -ExecutionPolicy Bypass -File .\install.ps1
```

The installer asks for your join token, a name for the node and your https address. It then:
- builds and starts the node;
- waits until the node has joined the network;
- prints your node's address.

The first build takes a few minutes. Within a few minutes your node shows as **online** on the [Nodes page](https://agentregistry-stg.synergetics.ai/nodes).

- **Without questions** (scripts, cloud-init): pass every value as a flag, for example `./install.sh --token arj_... --label my-node --domain node.example.com`. Use `./install.sh --help` for all options.
- **Change settings later:** run `./install.sh --reconfigure`.
- **On a cloud server:** see the [cloud guide](docs/cloud.md) for AWS, Google Cloud, Azure and others, including a `cloud-init` file that installs the node while the server boots.

## HTTPS

Clients reach your node over https only. The installer offers two choices:

1. **Your domain points at this machine** (DNS A record; ports 80 and 443 open). The built-in HTTPS front (Caddy) gets and renews a free certificate automatically.
2. **You already have an https address** that forwards to `http://127.0.0.1:8443` on this machine. That can be your own reverse proxy (nginx, Traefik, a cloud load balancer) or a tunnel such as [Cloudflare Tunnel](https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/). Use a fixed hostname: your node's address should not change.

The node's own port is published on `127.0.0.1` only, so nothing reaches it except through your https front.

## Manual setup (without the installer)

```sh
cp .env.example .env      # fill in AR_JOIN_TOKEN, PUBLIC_URL, NODE_LABEL (and NODE_DOMAIN for built-in HTTPS)
docker compose up -d      # add --profile https for the built-in HTTPS front
docker compose logs -f node
```

## Everyday commands

| Task | Command |
|---|---|
| Status and logs | `docker compose ps` and `docker compose logs -f node` |
| Health | `curl http://localhost:8443/health` |
| Stop / start | `docker compose stop` and `docker compose start` |
| Restart after changing `.env` | `docker compose up -d` |
| Change settings | `./install.sh --reconfigure` (Windows: `.\install.ps1 -Reconfigure`) |
| Show the node's keys | `docker compose exec node ar keys show` |
| Host an agent | `docker compose exec node ar agent add --name "My Agent" --url https://my-agent.example.org` |
| List hosted agents | `docker compose exec node ar agent list` |
| All commands | `docker compose exec node ar --help` |

## Stake (optional, earns rewards)

An online node needs a stake (1,000 tSGTX by default) to count as **active** and earn the hourly reward.

1. Get test tokens (tSGTX) for a **test** wallet from the **faucet** in the Node console, when the network offers it.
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
./install.sh          # keeps your settings and keys; Windows: .\install.ps1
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
| `set PUBLIC_URL in .env` when starting | You have no `.env` yet, or a required value is empty. Run `./install.sh`. |
| `join_disabled` | The network is not accepting new nodes right now. Your settings are saved; run `./install.sh` again later. |
| Token expired, used or invalid | Tokens work once and last 24 hours. Create a new one in the Node console and run `./install.sh --reconfigure`. |
| `PUBLIC_URL` refused | It must be `https://` and reachable from the internet, not a private or local address. Test from another network: `curl https://<PUBLIC_URL>/health`. |
| Node not on the Nodes page | Run `docker compose logs node`. The first error line names the cause: a refused join, an unreachable `API_URL` or RPC, or a `deployment` error (wrong `CHAIN_ID`). |
| `not_anchored` | New nodes and agents become provable after the next hourly epoch. Wait; nothing needs fixing. |
| No certificate (option 1) | Check that the DNS record points at this machine and that ports 80 and 443 are open in the cloud firewall and the OS firewall. Then run `docker compose logs https`. |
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
