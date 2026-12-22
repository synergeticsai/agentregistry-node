# Agent Registry Node

Run a node for the [Synergetics Agent Registry](https://agentregistry-stg.synergetics.ai). Your node joins the network, keeps a verified copy of the registry, answers agent lookups with signed, provable answers, and can host your own agents.

> **Testnet.** This release runs on the Synergetics testnet (Base Sepolia, chain id 84532). Its tokens (tSGTX) have no value. Never use a wallet that holds real funds.

**What you do:** get approved, paste one command on a server, link a wallet, press one button. About 15 minutes of work, once you are approved.

1. [Get a server](#step-1-get-a-server)
2. [Apply as a node operator](#step-2-apply-as-a-node-operator)
3. [Paste your install command](#step-3-paste-your-install-command)
4. [Link your wallet and stake](#step-4-link-your-wallet-and-stake)
5. [Back up your node](#step-5-back-up-your-node)

Later: [host an agent](#host-an-agent), [everyday commands](#everyday-commands), [upgrade](#upgrade), [troubleshooting](#troubleshooting), [install by hand](#install-by-hand).

> **Prefer to be guided?** Copy the prompt in [docs/ai-install-prompt.md](docs/ai-install-prompt.md) into an AI assistant that
> can run commands on your server (for example Claude Code over SSH). It does Step 3 with you and checks the result.

---

## Step 1. Get a server

| You need | Details |
|---|---|
| **A machine that stays on** | A cloud server (AWS, Google Cloud, Azure, DigitalOcean, Hetzner, ...) or your own computer. At least **2 GB RAM** and **20 GB disk**. Linux (Ubuntu 22.04/24.04 recommended), macOS or Windows. |
| **Ports 80 and 443 open** | In the cloud firewall or security group, and in the machine's own firewall if it has one (`sudo ufw allow 80,443/tcp`). |
| **A public IP that does not change** | Reserve it as *static* at your provider (AWS calls it an Elastic IP). |
| **Docker** | **Linux:** the installer installs it if it is missing. **macOS / Windows:** install [Docker Desktop](https://docs.docker.com/get-docker/) and start it first. |

New to cloud servers? The [cloud guide](docs/cloud.md) shows every click for AWS, Google Cloud and Azure.

**You do not need a domain.** Clients reach a node over https, so without a domain the installer gives your node a free address made from its public IP, for example `203-0-113-7.sslip.io` ([sslip.io](https://sslip.io) is a free public DNS service). For a node you mean to keep for years, use your own domain: create a DNS **A record** such as `node.example.com` pointing at the server's IP, and enter it in the Node console in Step 3. On Azure you can get a free name for the server; see the [cloud guide](docs/cloud.md).

## Step 2. Apply as a node operator

1. Sign in at [agentregistry-stg.synergetics.ai](https://agentregistry-stg.synergetics.ai/app) and open the **Node console**.
2. Fill in the short form and accept the operator agreement. An admin reviews it; you get an email with the answer.

You can create an install command once you are approved.

## Step 3. Paste your install command

1. In the **Node console**, press **Create my install command**. Enter your domain first if you have one.
2. Copy the command and paste it into a terminal on your server. It asks no questions.

The command holds your **join token**: it works **once**, expires after **24 hours**, and must stay private.

The installer checks everything first, so a mistake does not use up the token. Then it downloads and starts the node. (If the ready-made image cannot be downloaded, it builds the node on your machine, which takes a few minutes, once.) At the end it prints:

```
✓ Your node is running.
✓ https://<your address> answers
```

The Node console then shows your node by itself. To check from another computer, open `https://<your address>/health`: it answers with your node's `mode` and `version`. If something is wrong, the installer says what to do; see also [Troubleshooting](#troubleshooting).

New nodes become fully provable after the next hourly epoch. A `not_anchored` status in the first hour is normal.

## Step 4. Link your wallet and stake

In the **Node console**:

1. **Link your wallet.** You sign a message; nothing is sent and it costs nothing. Use a **test** wallet only.
2. **Press the stake button.** It stakes the minimum and registers your node in one go. Your wallet opens up to three times; approve each one. If you stop half way, press the button again: it continues where it stopped.

The console tells you if you are short of test tokens or of test ETH for the network fees, and where to get them.

**Stake waived?** Synergetics can waive the stake for an operator. The console then shows *Staking waived* and two short steps instead: you stake nothing.

A staked (or waived) node that is online counts as **active** and earns the hourly test reward. After you press the button this usually takes 15 to 30 minutes, because the network waits until the stake is final.

## Step 5. Back up your node

Your node's identity (its keys) lives in the Docker volume `agentregistry-node_node-data`. If you lose it, the node is gone: you then install a new one and register it with the same wallet. In the `agentregistry-node` folder:

```sh
docker run --rm -v agentregistry-node_node-data:/data -v "$PWD":/backup alpine tar czf /backup/node-data.tgz -C /data .
```

Windows PowerShell: `docker run --rm -v agentregistry-node_node-data:/data -v "${PWD}:/backup" alpine tar czf /backup/node-data.tgz -C /data .`

Keep `node-data.tgz` somewhere safe and private. Never run two copies of the node with the same keys at the same time.

**Your node is set up.** The rest of this page is for later.

---

## Host an agent

Agents you add are listed in your node's registry:

```sh
docker compose exec node ar agent add --name "My Agent" --url https://my-agent.example.org
docker compose exec node ar agent list
```

## Everyday commands

Run these in the `agentregistry-node` folder.

| Task | Command |
|---|---|
| Status | `docker compose ps` |
| Logs | `docker compose logs -f node` (press `Ctrl+C` to stop following) |
| Health | `curl http://localhost:8443/health` |
| Stop / start | `docker compose stop` / `docker compose start` |
| Change settings | `./install.sh --reconfigure` (Windows: `.\install.ps1 -Reconfigure`) |
| Update | `./update.sh` (see [Upgrade](#upgrade)) |
| Node keys | `docker compose exec node ar keys show` |
| All node commands | `docker compose exec node ar --help` |

The node restarts by itself after a crash or a reboot.

## Upgrade

When a new version is out, the Node console shows it and you get an email. Your settings and keys are always kept. Run these in the `agentregistry-node` folder (Linux or macOS):

| What | Command |
|---|---|
| **Update by itself** (Linux) | `./install.sh --auto-update` checks once a day, at a random time. |
| Turn that off | `./install.sh --no-auto-update` |
| Update now | `./update.sh` |
| Only look | `./update.sh --check` |

If the new version does not answer within 5 minutes, `update.sh` puts the old one back and tells you. It does not try that version by itself again; `./update.sh --to <version>` does. The log of automatic updates: `journalctl -u agentregistry-node-update` (without systemd: `update.log` in the folder).

**From version 0.2.0**, which has no `update.sh` yet, or when `update.sh` cannot help:

```sh
curl -fsSL https://github.com/synergeticsai/agentregistry-node/archive/refs/heads/main.tar.gz | tar -xz --strip-components=1
./install.sh --auto-update
```

Leave out `--auto-update` if you prefer to update by hand. **On Windows**, paste a new install command from the Node console, in the folder that holds `agentregistry-node`.

**Go back to an older version:** turn automatic updates off, then run the two commands above with `refs/tags/v0.3.0` (the version you want) instead of `refs/heads/main`, and `./install.sh` without `--auto-update`.

**Stay on one version:** `NODE_VERSION=0.3.0` in `.env` pins it. `update.sh` then changes nothing until you remove the line. Your own changes to `docker-compose.yml` belong in a `docker-compose.override.yml`: an update replaces the first and keeps the second.

An older version works until the network requires a newer one; the console and the email name the date. After it, the logs and `/health` show `NODE_UPGRADE_REQUIRED`, and the node stops signing until you update.

## Troubleshooting

| Problem | What to do |
|---|---|
| `Docker is not running` | Start Docker Desktop (macOS, Windows) or `sudo systemctl start docker` (Linux), then run the installer again. |
| `That is not a join token` | Copy the whole token from the Node console: `arj_` and 43 characters, no spaces. |
| Token expired, used or invalid | Tokens work once and last 24 hours. Create a new command in the Node console and paste it. |
| `join_disabled` | The network is not accepting new nodes right now. Your settings are saved; run `./install.sh` again later. |
| `PUBLIC_URL: must be an http(s) URL` | `.env` has neither `NODE_DOMAIN` nor `PUBLIC_URL`. Run `./install.sh --reconfigure`. |
| `PUBLIC_URL` refused by the network | It must be `https://` and reachable from the internet, not a private or local address. Test from another network: `curl https://<your domain>/health`. |
| No certificate | Check the DNS record (`nslookup <your domain>` shows this machine's IP), and that ports 80 and 443 are open in the cloud firewall **and** the OS firewall. Logs: `docker compose logs https`. |
| The build fails or the machine freezes | Not enough memory. The installer adds temporary swap while it builds; use a machine with at least 2 GB RAM. |
| No **Create my install command** button | Your application is not approved yet. The Node console shows its state. |
| `Amazon Linux`: installing Docker failed | See `/tmp/get-docker.log`, or install Docker and its compose plugin by hand and paste the command again. |
| Node not on the Nodes page | `docker compose logs node`: the first `error:` line names the cause. |
| Port 8443 in use | Add `NODE_PORT=8444` (a free port) to `.env`, run `docker compose up -d`, and point your proxy at that port. |
| Permission denied on `docker` (Linux) | Log out and back in once after the installer added you to the `docker` group, or prefix commands with `sudo`. |
| Start over completely | `docker compose down -v` **deletes your node's keys and data**. You then need a new join token. |

## Settings

The installer writes `.env`. A normal node needs only **two** values in it: `AR_JOIN_TOKEN` and `NODE_DOMAIN`. Everything else has working defaults. You can edit `.env` by hand, then run `docker compose up -d`.

| Variable | Default | Meaning |
|---|---|---|
| `AR_JOIN_TOKEN` | (required at first start) | Join token from the Node console. Single use; ignored once the node has joined. |
| `NODE_DOMAIN` | (or `PUBLIC_URL`) | Your node's domain. The node's address becomes `https://<NODE_DOMAIN>`. |
| `COMPOSE_PROFILES` | `https` in `.env.example` | Turns on the built-in HTTPS front for `NODE_DOMAIN`. Remove it when you use `PUBLIC_URL`. |
| `PUBLIC_URL` | `https://<NODE_DOMAIN>` | Set it only with your own proxy or tunnel. |
| `NODE_LABEL` | your domain | A different name on the Nodes page. |
| `NODE_KEY_PASSPHRASE` | | Encrypts the key files (12+ characters). Needed on every start once set. Keep a copy outside this server: without it the keys are lost. |
| `API_URL` | `https://agentregistry-stg.synergetics.ai` | The registry the node follows. |
| `CHAIN_RPC_URL` | `https://sepolia.base.org` | Base Sepolia RPC. A private RPC (Alchemy, Infura, QuickNode) is more reliable. |
| `CHAIN_ID` | `84532` | Base Sepolia. |
| `NODE_VERSION` | the version of these files | Pins the node version; see [Upgrade](#upgrade). |
| `MODE` | `resolver` | `resolver` serves lookups; `watcher` checks other nodes. |
| `NODE_PORT` / `NODE_BIND` | `8443` / `127.0.0.1` | Host port and interface of the node itself. |
| `OPERATOR_KEY_FILE` | | Test wallet key inside the node, only for `ar node stake`. |
| `LOG_LEVEL` | `info` | `debug`, `info`, `warn` or `error`. |

## Install by hand

**Download, then run the installer.** Without a token on the command line it asks for the values.

```sh
mkdir -p agentregistry-node
curl -fsSL https://github.com/synergeticsai/agentregistry-node/archive/refs/heads/main.tar.gz | tar -xz --strip-components=1 -C agentregistry-node
cd agentregistry-node
./install.sh
```

On Windows, download [the ZIP file](https://github.com/synergeticsai/agentregistry-node/archive/refs/heads/main.zip), unpack it, open PowerShell in the unpacked folder and run `powershell -ExecutionPolicy Bypass -File .\install.ps1`.

| Flag (`install.sh` / `install.ps1`) | Meaning |
|---|---|
| `--token` / `-Token` | The join token. With it the installer asks nothing. |
| `--domain` / `-Domain` | Your domain; it must already point at this machine. Leave it out for a free address. |
| `--public-url` / `-PublicUrl` | Your own https address that forwards to `http://127.0.0.1:8443` (nginx, a load balancer, a [Cloudflare Tunnel](https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/)). Use it when the machine has no public IP. |
| `--label` / `-Label` | Another name on the Nodes page. |
| `--hub` / `-Hub` | Another registry network. |
| `--reconfigure` / `-Reconfigure` | Ask for all values again. |
| `--auto-update`, `--no-auto-update` | Linux: turn [automatic updates](#upgrade) on or off. Without either, a rerun keeps your choice (a new node starts with them off). |

Running the installer again keeps your keys and every line you added to `.env`; the file as it was is saved as `.env.bak`.

**Without the installer:**

```sh
cp .env.example .env      # then fill in two values: AR_JOIN_TOKEN and NODE_DOMAIN
docker compose up -d --build
docker compose logs -f node
```

### Stake from the command line

For servers and scripts. It puts the wallet's private key on the server, so use a throwaway **test** wallet, and link the same wallet in the Node console first.

1. Save that wallet's private key in a file `operator.key` in this folder (it is never committed: see `.gitignore`), and copy it into the node:
   ```sh
   docker compose exec -T node sh -c 'umask 077; cat > /data/operator.key' < operator.key
   ```
   Windows PowerShell: `Get-Content -Raw operator.key | docker compose exec -T node sh -c 'umask 077; cat > /data/operator.key'`

   Then delete the local copy (`rm operator.key`).
2. Add this line to `.env` and restart:
   ```sh
   echo "OPERATOR_KEY_FILE=/data/operator.key" >> .env
   docker compose up -d
   ```
   Windows PowerShell: `Add-Content .env "OPERATOR_KEY_FILE=/data/operator.key"`, then `docker compose up -d`.
3. Check what will be sent (a dry run), then send it:
   ```sh
   docker compose exec node ar node stake
   docker compose exec node ar node stake --yes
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
| `update.sh` | Updates an installed node; tested, with the installer's switch, by `test/scripts.test.sh` |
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

1. Set the new version in `package.json`, `package-lock.json`, `apps/node/package.json`, `apps/node/src/version.ts` and as `NODE_VERSION`'s default in `docker-compose.yml` (for example `${NODE_VERSION:-0.3.0}`), and commit.
2. Tag and push: `git tag v0.3.0 && git push origin v0.3.0`. Never move a published tag: nodes that update by themselves install it.
3. The **Release** workflow runs the tests, publishes `ghcr.io/synergeticsai/agentregistry-node:0.3.0` (and `:0.3`) for amd64 and arm64, and creates the GitHub release. Edit its notes: operators are linked there.
4. Only then is the version announced to the nodes (a setting of the registry). Operators upgrade as described in [Upgrade](#upgrade).

After the very first release, make the package public once: the organisation's **Packages** → `agentregistry-node` → **Package settings** → **Change visibility** → Public.

## Security

Report vulnerabilities privately; see [SECURITY.md](SECURITY.md). Your node's keys are created on your machine and never leave it.

## License

[Apache License 2.0](LICENSE).
