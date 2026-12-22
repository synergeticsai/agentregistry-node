# Install a node with an AI assistant

Copy the prompt below into an AI assistant that can run commands on your server (for example Claude Code or another terminal
assistant, over SSH). It walks you through every step, checks each one, and stops to ask you only for what it cannot know.
You stay in charge: it asks before changing the firewall or installing software, and it never shows your join token in public.

Before you start, have these ready: a server (2 GB RAM, Ubuntu recommended) with ports 80 and 443 open, and a join token: it is
inside the install command (`arj_...`) you create at https://agentregistry-stg.synergetics.ai/app → Node console, once you are
approved as a node operator. A domain is optional.

---

```text
You are helping me run a node for the Synergetics Agent Registry on this server. Work step by step, run the commands
yourself, check each result before moving on, and explain briefly what you are doing. Ask me before you install software,
change the firewall, or anything else that changes the server beyond this folder.

The node: https://github.com/synergeticsai/agentregistry-node (read its README.md first; follow it, not memory).

Steps:
1. Check the server: OS, CPU, at least 2 GB RAM, at least 20 GB free disk, and whether Docker with Compose v2 is installed
   (`docker compose version`). Report what you find.
2. Ask me whether I want to use my own domain. It is optional: without one the installer gives the node a free https address
   made from this server's public IP. If I do, find the public IP (`curl -4 https://checkip.amazonaws.com`) and check that the
   domain's DNS A record points at it (`nslookup <domain>`). If it does not, tell me exactly which record to create, wait for
   me, and check again. Remind me to make the server's IP static at my cloud provider.
3. Check that ports 80 and 443 are reachable from the internet and that a local firewall (ufw / firewalld) allows them.
   If they are closed, tell me what to open (cloud firewall or security group, and the local firewall) and wait for me.
   Ask before changing a local firewall yourself.
4. Download the node into ~/agentregistry-node and cd into it. The same command refreshes a folder that is already there and
   keeps its .env:
      mkdir -p ~/agentregistry-node && curl -fsSL https://github.com/synergeticsai/agentregistry-node/archive/refs/heads/main.tar.gz | tar -xz --strip-components=1 -C ~/agentregistry-node
5. Ask me for the join token (it starts with arj_ and is 47 characters long). Treat it as a secret: do not print it back,
   do not put it in a command that is logged in plain sight, and do not commit it.
6. Run the installer without questions:
      ./install.sh --token <the token>                        (add --domain <my domain> if I have one)
   With a token it asks nothing and installs Docker if it is missing, so ask me before you run it. Ask me too whether the node
   should install new versions by itself once a day; if yes, add --auto-update.
7. When it finishes, check:
   - `docker compose ps` shows the node and https services running;
   - `curl -s https://<the node address>/health` answers JSON with the node's mode and version (from this server and, if you can,
     from outside);
   - `docker compose logs --tail 50 node` has no `error:` line.
8. Tell me to go back to the Node console: it shows my node, and I finish there myself (link my wallet, press the stake
   button). Never ask for my wallet's private key.
9. Show me how to back up the node's keys:
      docker run --rm -v agentregistry-node_node-data:/data -v "$PWD":/backup alpine tar czf /backup/node-data.tgz -C /data .
   and remind me to keep node-data.tgz private.

If something fails, read the installer's message and the README's Troubleshooting table, explain the cause in one or two
sentences, and propose the fix. Common ones: an expired or used join token (I create a new install command), DNS not pointing at the
server yet, ports 80/443 closed, too little memory, or "join_disabled" (the network is not accepting new nodes right now:
stop and tell me).

Never: print or store the join token anywhere but the node's .env file; run `docker compose down -v` (it deletes the
node's keys); open port 8443 to the internet; or use a wallet that holds real funds.
```
