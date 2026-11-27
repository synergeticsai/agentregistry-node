# Run the node on AWS, Google Cloud, Azure or any Linux server

Any Linux server with a public IP works: AWS, Google Cloud, Azure, DigitalOcean, Hetzner, or your own machine. Every cloud uses the same three steps:

1. **Create a server:** Ubuntu 24.04 (or 22.04), at least **2 GB RAM**, 20 GB disk, and a **static public IP**.
2. **Open ports 80 and 443** to the internet, and port 22 (SSH) to your own IP only. The node's port 8443 stays closed: the built-in HTTPS front forwards to it.
3. **Point a domain at the IP** with a DNS A record, for example `node.example.com`. On Azure you can use the free `<name>.<region>.cloudapp.azure.com` name instead.

Then install in one of two ways:

- **By hand (SSH in):**
  ```sh
  git clone https://github.com/<your-org>/agentregistry-node.git
  cd agentregistry-node
  ./install.sh
  ```
  The installer installs Docker if it's missing. Choose option **1** and enter your domain.
- **Hands-free at launch:** open [`deploy/cloud-init.yaml`](../deploy/cloud-init.yaml), replace the three `CHANGE` values (join token, node name, domain), and paste the whole file into the server's user-data field when you create it. The server installs everything and starts the node by itself. Follow along with `sudo tail -f /var/log/cloud-init-output.log`.

> The join token works once and expires after 24 hours. Create it in the Node console just before you launch the server.

When it is running, check `https://<your domain>/health` from your own computer. Your node shows as online on the Nodes page within a few minutes.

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

Create an Ubuntu 24.04 server with 2 GB RAM. If the provider has a firewall, allow inbound 80 and 443 (and 22 from your IP). Point your domain at the server's IP. Paste `deploy/cloud-init.yaml` into **User data** (DigitalOcean) or **Cloud config** (Hetzner), or SSH in and run `./install.sh`.

## No domain and no open ports

Behind NAT, on a home network, or without a domain: run a tunnel, for example a [Cloudflare Tunnel](https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/) with a fixed hostname that forwards to `http://localhost:8443`. Then run `./install.sh` and choose option **2** with that hostname.

## Checks if something does not work

| Symptom | Check |
|---|---|
| No certificate / the https address does not load | DNS A record points at the server's IP (`nslookup <domain>`), ports 80 and 443 are open in the cloud firewall **and** in any OS firewall (`sudo ufw status`). Logs: `sudo docker compose logs https`. |
| Build stops or the server freezes | Too little memory: use a 2 GB server. |
| cloud-init did nothing | `sudo cat /var/log/cloud-init-output.log`. Usually a `CHANGE` value was left in, or the token had expired. Fix it, then run `cd /opt/agentregistry-node && sudo ./install.sh`. |
