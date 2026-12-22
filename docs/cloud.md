# Run the node on AWS, Google Cloud, Azure or any Linux server

Any Linux server with a public IP works: AWS, Google Cloud, Azure, DigitalOcean, Hetzner, or your own machine. This guide covers Step 1 of the [README](../README.md) for a cloud server.

**A. Create the server** (details per provider below)

1. Ubuntu 24.04 (or 22.04), at least **2 GB RAM**, 20 GB disk.
2. Inbound firewall: ports **80 and 443** from anywhere, and port **22** (SSH) from your own IP only. Keep port 8443 closed: the built-in HTTPS front forwards to it.
3. A **static public IP**.

**B. Optional: point your own domain at the server's IP** with a DNS A record, for example `node.example.com`. On Azure you can use the free `<name>.<region>.cloudapp.azure.com` name instead. Check it with `nslookup node.example.com`. Without a domain the installer uses a free address made from the server's IP.

**C. Install the node.** Choose one way:

- **Paste one command.** Create your install command in the Node console ([README Step 3](../README.md#step-3-paste-your-install-command)), SSH into the server and paste it. It installs Docker for you and asks nothing. Then continue with [README Step 4](../README.md#step-4-link-your-wallet-and-stake).
- **Hands-free, while the server boots.** With your own domain, do B first, so it already points at the static IP. Without one, the server must have its final static IP from the start (Google Cloud and Azure commands below do this). On AWS the Elastic IP comes later, so there use a domain, or paste the command after associating the IP.
  1. Create your install command ([README Step 3](../README.md#step-3-paste-your-install-command)) and copy the join token (`arj_...`) out of it. It expires after 24 hours, so create it just before you launch.
  2. Open [`deploy/cloud-init.yaml`](../deploy/cloud-init.yaml) and replace the `CHANGE` value with the join token. With your own domain, also fill in the `--domain` line.
  3. Paste the whole file into the server's **user data** field when you create it (the field name per provider is below).
  4. The server installs Docker and the node, and starts it. To follow along, SSH in and run `sudo tail -f /var/log/cloud-init-output.log`.
  5. Continue with [README Step 4](../README.md#step-4-link-your-wallet-and-stake).

---

## AWS (EC2)

**Console:** EC2 → **Launch instance**

| Setting | Value |
|---|---|
| AMI | Ubuntu Server 24.04 LTS |
| Instance type | `t3.small` (2 GB) or larger |
| Key pair | yours, for SSH |
| Network settings → Security group | Allow SSH from **My IP**, and allow **HTTP** and **HTTPS** from anywhere |
| Storage | 20 GiB gp3 |
| Advanced details → User data | optional: the edited `deploy/cloud-init.yaml` |

Then **Elastic IPs → Allocate → Associate** it with the instance, so the address never changes, and point your domain's A record at it.

**CLI** (with a security group `sg-...` that already allows 80 and 443):

```sh
aws ec2 run-instances \
  --image-id resolve:ssm:/aws/service/canonical/ubuntu/server/24.04/stable/current/amd64/hvm/ebs-gp3/ami-id \
  --instance-type t3.small --key-name <your-key> --security-group-ids sg-... \
  --block-device-mappings '[{"DeviceName":"/dev/sda1","Ebs":{"VolumeSize":20}}]' \
  --user-data file://deploy/cloud-init.yaml \
  --tag-specifications 'ResourceType=instance,Tags=[{Key=Name,Value=agentregistry-node}]'
```

## Google Cloud (Compute Engine)

**Console:** Compute Engine → **Create instance**

| Setting | Value |
|---|---|
| Machine type | `e2-small` (2 GB) or larger |
| Boot disk | Ubuntu 24.04 LTS, 20 GB |
| Firewall | tick **Allow HTTP traffic** and **Allow HTTPS traffic** |
| Advanced → Management → Metadata | optional: key `user-data`, value = the edited `deploy/cloud-init.yaml` |

Under **VPC network → IP addresses**, reserve the instance's external IP as **static**. Then point your domain at it.

**CLI:**

```sh
gcloud compute addresses create agentregistry-node-ip --region=<region>
gcloud compute instances create agentregistry-node \
  --zone=<zone> --machine-type=e2-small \
  --image-family=ubuntu-2404-lts-amd64 --image-project=ubuntu-os-cloud --boot-disk-size=20GB \
  --address=agentregistry-node-ip --tags=http-server,https-server \
  --metadata-from-file=user-data=deploy/cloud-init.yaml
# only if your project has no rules for these tags yet:
gcloud compute firewall-rules create allow-http-https --allow=tcp:80,tcp:443 --target-tags=http-server,https-server
```

## Azure (Virtual Machines)

**Portal:** Virtual machines → **Create**

| Setting | Value |
|---|---|
| Image | Ubuntu Server 24.04 LTS |
| Size | `Standard_B1ms` (2 GB) or larger |
| Inbound ports | SSH (22), HTTP (80), HTTPS (443) |
| Disks | default (30 GB) is fine |
| Advanced → Custom data | optional: the edited `deploy/cloud-init.yaml` |

On the VM's **Public IP address** page, set the assignment to **Static**. Under **DNS name label**, enter a name to get a free domain: `<name>.<region>.cloudapp.azure.com`. Use that as your domain.

**CLI:**

```sh
az group create --name agentregistry-node --location <region>
az vm create --resource-group agentregistry-node --name agentregistry-node \
  --image Ubuntu2404 --size Standard_B1ms --admin-username azureuser --generate-ssh-keys \
  --public-ip-sku Standard --public-ip-address-dns-name <unique-name> \
  --custom-data deploy/cloud-init.yaml
az vm open-port --resource-group agentregistry-node --name agentregistry-node --port 80,443
```

Your domain is then `<unique-name>.<region>.cloudapp.azure.com`.

## DigitalOcean, Hetzner and other providers

Create an Ubuntu 24.04 server with 2 GB RAM. If the provider has a firewall, allow inbound 80 and 443 (and 22 from your IP). Point your domain at the server's IP. Paste `deploy/cloud-init.yaml` into **User data** (DigitalOcean) or **Cloud config** (Hetzner), or SSH in and paste your install command.

## No open ports

Behind NAT or on a home network where ports 80 and 443 cannot be opened: run a tunnel, for example a [Cloudflare Tunnel](https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/) with a fixed hostname that forwards to `http://localhost:8443`. Then [install by hand](../README.md#install-by-hand) with `--token <token> --public-url https://<that hostname>`.

## Checks if something does not work

| Symptom | Check |
|---|---|
| No certificate / the https address does not load | DNS A record points at the server's IP (`nslookup <domain>`), ports 80 and 443 are open in the cloud firewall **and** in any OS firewall (`sudo ufw status`). Logs: `sudo docker compose logs https`. |
| Build stops or the server freezes | Too little memory: use a 2 GB server. |
| cloud-init did nothing | `sudo cat /var/log/cloud-init-output.log`. Usually a `CHANGE` value was left in, or the token had expired. Fix it, then run `cd /opt/agentregistry-node && sudo ./install.sh`. |
