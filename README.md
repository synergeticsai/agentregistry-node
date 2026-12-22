# Agent Registry Node

Run a node for the [Synergetics Agent Registry](https://agentregistry-stg.synergetics.ai). Your node joins the network, keeps a verified copy of the registry, answers agent lookups with signed, provable answers, and can host your own agents.

> **Testnet.** This release runs on the Synergetics testnet (Base Sepolia, chain id 84532). Its tokens (tSGTX) have no value. Never use a wallet that holds real funds.

**Setup takes about 15 minutes.** Follow the steps in order:

1. [Check the requirements](#step-1-check-the-requirements)
2. [Prepare an https address](#step-2-prepare-an-https-address)
3. [Create a join token](#step-3-create-a-join-token)
4. [Download this repository](#step-4-download-this-repository)
5. [Run the installer](#step-5-run-the-installer)
6. [Check that your node is online](#step-6-check-that-your-node-is-online)
7. [Back up your node](#step-7-back-up-your-node)

Optional after that: [host an agent](#host-an-agent), [stake](#stake-optional). Day to day: [everyday commands](#everyday-commands), [upgrade](#upgrade), [troubleshooting](#troubleshooting).

> **The short way.** Open the **Node console**, press **Create my install command** and paste the command on your server. It
> downloads this repository and runs the installer with your token filled in: no questions, and no domain needed. You only
> need a server with ports **80 and 443** open. The steps below explain each part.

> **Prefer to be guided?** Copy the ready-made prompt in [docs/ai-install-prompt.md](docs/ai-install-prompt.md) into an AI
> assistant that can run commands on your server (for example Claude Code over SSH). It runs these steps with you, checks
> each one, and asks you only for your domain and join token.

---

## Step 1. Check the requirements

| You need | Details |
|---|---|
| **A machine** | A cloud server (AWS, Google Cloud, Azure, DigitalOcean, Hetzner, ...) or your own computer that stays on. At least **2 GB RAM** and **20 GB disk**. Linux (Ubuntu 22.04/24.04 recommended), macOS or Windows. |
| **Docker** | Docker with Compose v2. **Linux:** the installer installs it for you if it is missing. **macOS / Windows:** install [Docker Desktop](https://docs.docker.com/get-docker/) and start it. |
| **Git** | To download this repository. Check with `git --version`. On Ubuntu: `sudo apt-get install -y git`. Or use **Code → Download ZIP** on GitHub instead. |
| **A domain name** (optional) | For example `node.example.com`. Without one the installer gives the node a free https address made from its public IP (`203-0-113-7.sslip.io`; sslip.io is a free public DNS service). For a node you mean to keep, use your own domain. On Azure you get one free; see [Step 2](#step-2-prepare-an-https-address). |
| **An account** | On [agentregistry-stg.synergetics.ai](https://agentregistry-stg.synergetics.ai/app), to create a join token. |

**Using a cloud server?** Follow the [cloud guide](docs/cloud.md) for AWS, Google Cloud or Azure. It shows how to create the server, open the ports and get a static IP, then sends you back to Step 3.

## Step 2. Prepare an https address

Clients reach your node over **https only**. Pick one option and get it ready **before** you run the installer.

**Option 1: a domain pointing at this machine (recommended).** The installer then gets and renews a free certificate automatically.

1. Give the machine a **static public IP**. On a cloud server, reserve it: an Elastic IP on AWS, a static external IP on Google Cloud, a static public IP on Azure.
2. At your DNS provider, create an **A record**, for example `node.example.com` → that IP.
3. Open inbound ports **80 and 443** to the internet: in the cloud firewall or security group, and in the OS firewall if it has one (`sudo ufw allow 80,443/tcp`).
4. Check that the record works: `nslookup node.example.com` must show the IP. New records can take a few minutes.

**Option 2: an https address you already have** that forwards to `http://127.0.0.1:8443` on this machine. For example your own reverse proxy (nginx, Traefik, a cloud load balancer), or a [Cloudflare Tunnel](https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/) when the machine has no public IP. Use a **fixed** hostname: your node's address should not change.

## Step 3. Create a join token

1. Sign in at [agentregistry-stg.synergetics.ai](https://agentregistry-stg.synergetics.ai/app).
2. Open the **Node console**.
3. Press **Create my install command** and copy it. The token in it looks like `arj_` followed by 43 characters.

The token works **once** and expires after **24 hours**. Create it just before Step 5, and do not share it.

## Step 4. Download this repository

On the machine that will run the node:

```sh
git clone https://github.com/synergeticsai/agentregistry-node.git
cd agentregistry-node
```

## Step 5. Run the installer

**Linux or macOS:**

```sh
./install.sh
```

**Windows** (PowerShell, with Docker Desktop running):

```powershell
powershell -ExecutionPolicy Bypass -File .\install.ps1
```

The installer asks:

| Question | Answer |
|---|---|
| Join token | the token from Step 3 |
| 1 or 2 | the option you chose in Step 2 (press Enter for 1) |
| Domain (or https address) | your domain, for example `node.example.com` (option 2: your https address) |
| Node name on the Nodes page | press Enter to use your domain, or type another name |

It then downloads and starts the node (the published image for your server: amd64 or arm64; if it cannot be downloaded, it is built on this machine instead, which takes a few minutes once) and waits until the node has joined the network. At the end it prints:

```
✓ Your node is running.
```

If something is wrong, the installer stops, says why and tells you what to do. See also [Troubleshooting](#troubleshooting).

> **No questions (scripts, cloud-init):** pass the answers as flags:
> `./install.sh --token arj_...` (free address from the machine's IP), or `./install.sh --token arj_... --domain node.example.com`
> With option 2, use `--public-url https://node.example.com` instead of `--domain`. `--label <name>` sets a different node name. On Windows: `.\install.ps1 -Token arj_... -Domain node.example.com`.

## Step 6. Check that your node is online

1. From **another** computer or network, open `https://<your domain>/health`. It should answer with JSON that shows your node's `mode` and `version`.
2. Open the [Nodes page](https://agentregistry-stg.synergetics.ai/nodes). Your node name shows as **online** within a few minutes.
3. In your **Node console**, the node's status, endpoint and last heartbeat appear.

New nodes become fully provable after the next hourly epoch. A `not_anchored` status in the first hour is normal.

## Step 7. Back up your node

Your node's identity (its keys) lives in the Docker volume `agentregistry-node_node-data`. If you lose it, the node is gone and you need a new join token. Back it up now and after any change:

```sh
docker run --rm -v agentregistry-node_node-data:/data -v "$PWD":/backup alpine tar czf /backup/node-data.tgz -C /data .
```

Windows PowerShell: `docker run --rm -v agentregistry-node_node-data:/data -v "${PWD}:/backup" alpine tar czf /backup/node-data.tgz -C /data .`

Keep `node-data.tgz` somewhere safe and private. Never run two copies of the node with the same keys at the same time.

**Your node is set up.** The sections below are optional or for later.

---

## Host an agent

Agents you add are listed in your node's registry:

```sh
docker compose exec node ar agent add --name "My Agent" --url https://my-agent.example.org
docker compose exec node ar agent list
```

## Stake (optional)

A staked online node counts as **active** and earns the hourly reward. The minimum stake is 1,000 tSGTX.

1. Get test tokens (tSGTX) for a **test** wallet from the **faucet** in the Node console, when the network offers it. Use a throwaway test wallet only.
2. Save that wallet's private key in a file `operator.key` in this folder (it is never committed: see `.gitignore`), and copy it into the node:
   ```sh
   docker compose exec -T node sh -c 'umask 077; cat > /data/operator.key' < operator.key
   ```
   Windows PowerShell: `Get-Content -Raw operator.key | docker compose exec -T node sh -c 'umask 077; cat > /data/operator.key'`

   Then delete the local copy (`rm operator.key`).
3. Add this line to `.env` and restart:
   ```sh
   echo "OPERATOR_KEY_FILE=/data/operator.key" >> .env
   docker compose up -d
   ```
   Windows PowerShell: `Add-Content .env "OPERATOR_KEY_FILE=/data/operator.key"`, then `docker compose up -d`.
4. Check what will be sent (a dry run), then send it:
   ```sh
   docker compose exec node ar node stake
   docker compose exec node ar node stake --yes
   ```
5. In the Node console, **link the wallet** by signing the message with the same wallet. The node shows as staked within a few minutes.

## Everyday commands

Run these in the `agentregistry-node` folder.

| Task | Command |
|---|---|
| Status | `docker compose ps` |
| Logs | `docker compose logs -f node` (press `Ctrl+C` to stop following) |
| Health | `curl http://localhost:8443/health` |
| Stop / start | `docker compose stop` / `docker compose start` |
| Change settings | `./install.sh --reconfigure` (Windows: `.\install.ps1 -Reconfigure`) |
| Node keys | `docker compose exec node ar keys show` |
| All node commands | `docker compose exec node ar --help` |

The node restarts by itself after a crash or a reboot.

## Upgrade

```sh
git pull
./install.sh          # Windows: .\install.ps1
```

Your settings and keys are kept. If the network requires a newer version, the logs and `/health` show `NODE_UPGRADE_REQUIRED`, and the node stops signing until you upgrade.

## Troubleshooting

| Problem | What to do |
|---|---|
| `Docker is not running` | Start Docker Desktop (macOS, Windows) or `sudo systemctl start docker` (Linux), then run the installer again. |
| `That is not a join token` | Copy the whole token from the Node console: `arj_` and 43 characters, no spaces. |
| Token expired, used or invalid | Tokens work once and last 24 hours. Create a new one and run `./install.sh --reconfigure`. |
| `join_disabled` | The network is not accepting new nodes right now. Your settings are saved; run `./install.sh` again later. |
| `PUBLIC_URL: must be an http(s) URL` | `.env` has neither `NODE_DOMAIN` nor `PUBLIC_URL`. Run `./install.sh --reconfigure`. |
| `PUBLIC_URL` refused by the network | It must be `https://` and reachable from the internet, not a private or local address. Test from another network: `curl https://<your domain>/health`. |
| No certificate (option 1) | Check the DNS record (`nslookup <your domain>` shows this machine's IP), and that ports 80 and 443 are open in the cloud firewall **and** the OS firewall. Logs: `docker compose logs https`. |
| The build fails or the machine freezes | Not enough memory. Use a machine with at least 2 GB RAM. |
| Node not on the Nodes page | `docker compose logs node`: the first `error:` line names the cause. |
| Port 8443 in use | Add `NODE_PORT=8444` (a free port) to `.env`, run `docker compose up -d`, and point your proxy at that port. |
| Permission denied on `docker` (Linux) | Log out and back in once after the installer added you to the `docker` group, or prefix commands with `sudo`. |
| Start over completely | `docker compose down -v` **deletes your node's keys and data**. You then need a new join token. |

## Settings

The installer writes `.env`. A normal node needs only **two** values in it: `AR_JOIN_TOKEN` and `NODE_DOMAIN`. Everything else has working defaults. You can edit `.env` by hand, then run `docker compose up -d`.

| Variable | Default | Meaning |
|---|---|---|
| `AR_JOIN_TOKEN` | (required at first start) | Join token from the Node console. Single use; ignored once the node has joined. |
| `NODE_DOMAIN` | (required for option 1) | Your node's domain. The node's address becomes `https://<NODE_DOMAIN>`. |
| `COMPOSE_PROFILES` | `https` in `.env.example` | Turns on the built-in HTTPS front for `NODE_DOMAIN`. Remove it for option 2. |
| `PUBLIC_URL` | `https://<NODE_DOMAIN>` | Set it only for option 2 (your own proxy or tunnel). |
| `NODE_LABEL` | your domain | A different name on the Nodes page. |
| `NODE_KEY_PASSPHRASE` | | Encrypts the key files (12+ characters). Needed on every start once set; do not lose it. |
| `API_URL` | `https://agentregistry-stg.synergetics.ai` | The registry the node follows. |
| `CHAIN_RPC_URL` | `https://sepolia.base.org` | Base Sepolia RPC. A private RPC (Alchemy, Infura, QuickNode) is more reliable. |
| `CHAIN_ID` | `84532` | Base Sepolia. |
| `MODE` | `resolver` | `resolver` serves lookups; `watcher` checks other nodes. |
| `NODE_PORT` / `NODE_BIND` | `8443` / `127.0.0.1` | Host port and interface of the node itself. |
| `OPERATOR_KEY_FILE` | | Test wallet key inside the node, only for `ar node stake`. |
| `LOG_LEVEL` | `info` | `debug`, `info`, `warn` or `error`. |

## Without the installer

```sh
cp .env.example .env      # then fill in two values: AR_JOIN_TOKEN and NODE_DOMAIN
docker compose up -d --build
docker compose logs -f node
```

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
| `install.sh`, `install.ps1` | The installers |
| `docker-compose.yml`, `Dockerfile`, `Caddyfile` | The node container and the built-in HTTPS front |
| `apps/node` | The node and the `ar` command line (entry point `src/main.ts`) |
| `packages/chain` | Contract ABIs and chain clients |
| `packages/merkle` | The registry's Merkle trees and proofs |
| `packages/card` | Agent card schema, hashing and signatures |
| `packages/verify` | Answer verification, node selection and drand rounds |
| `packages/shared` | Shared types |
| `apps/api/src/net` | The SSRF-safe HTTP client the node shares with the registry |
| `smartcontracts/abi` | Contract ABIs the chain package is generated from |
| `docs/cloud.md`, `deploy/cloud-init.yaml` | Cloud guide and hands-free cloud install |

### Releasing a new node version

1. Set the new version as `NODE_VERSION`'s default in `docker-compose.yml` (for example `${NODE_VERSION:-0.2.0}`) and commit.
2. Tag and push: `git tag v0.2.0 && git push origin v0.2.0`.
3. The **Release** workflow runs the tests, then publishes `ghcr.io/synergeticsai/agentregistry-node:0.2.0` (and `:0.2`) for amd64 and arm64.
4. Operators upgrade with `git pull` and `./install.sh`.

After the very first release, make the package public once: the organisation's **Packages** → `agentregistry-node` → **Package settings** → **Change visibility** → Public.

## Security

Report vulnerabilities privately; see [SECURITY.md](SECURITY.md). Your node's keys are created on your machine and never leave it.

## License

[Apache License 2.0](LICENSE).
