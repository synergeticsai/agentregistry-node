#!/bin/sh
# Agent Registry node installer (Linux and macOS). Writes .env, builds and starts the node, and waits until it is online.
# With --token it asks nothing. Safe to run again: it keeps your settings and your node's keys.
#
#   ./install.sh --token arj_...                      no domain needed: a free https address made from this machine's IP
#   ./install.sh --token arj_... --domain node.example.com          your own domain, built-in HTTPS
#   ./install.sh --token arj_... --public-url https://node.example.com   your own proxy or tunnel
#   ./install.sh                      asks for the values instead (--label <name> sets the node's name, --hub <url> the network)
#   ./install.sh --reconfigure        ask again even if .env exists
#   ./install.sh --auto-update        install new versions by themselves, once a day (Linux); --no-auto-update turns it off.
#                                     Without either, a rerun keeps what you chose
set -eu

cd "$(dirname "$0")"

TOKEN=""; LABEL=""; DOMAIN=""; PUBLIC_URL=""; HUB=""; RECONFIGURE=0; AUTO=0; UPDATES=""
need() { [ $# -ge 2 ] || { echo "$1 needs a value" >&2; exit 2; }; }
while [ $# -gt 0 ]; do
  case "$1" in
    --token) need "$@"; TOKEN="$2"; shift 2 ;;
    --label) need "$@"; LABEL="$2"; shift 2 ;;
    --domain) need "$@"; DOMAIN="$2"; shift 2 ;;
    --public-url) need "$@"; PUBLIC_URL="$2"; shift 2 ;;
    --hub) need "$@"; HUB="$2"; shift 2 ;;
    --reconfigure) RECONFIGURE=1; shift ;;
    --auto-update) UPDATES=on; shift ;;
    --no-auto-update) UPDATES=off; shift ;;
    -h|--help) sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "Unknown option: $1 (see ./install.sh --help)" >&2; exit 2 ;;
  esac
done

if [ -t 1 ]; then B="$(printf '\033[1m')"; G="$(printf '\033[32m')"; R="$(printf '\033[31m')"; N="$(printf '\033[0m')"; else B=""; G=""; R=""; N=""; fi
say() { printf '%s\n' "$*"; }
warn() { printf '%s! %s%s\n' "$B" "$*" "$N" >&2; }
ok() { printf '%s✓%s %s\n' "$G" "$N" "$*"; }
die() { printf '%s✗ %s%s\n' "$R" "$*" "$N" >&2; exit 1; }
ask() { # ask <prompt> <default>: reads from the terminal even when stdin is a pipe
  printf '%s' "$1" >&2
  [ -n "$2" ] && printf ' [%s]' "$2" >&2
  printf ': ' >&2
  # no terminal (cloud-init, CI): take the default if there is one, else stop instead of asking forever
  if { IFS= read -r a </dev/tty; } 2>/dev/null; then :; elif [ -t 0 ] && IFS= read -r a; then :
  elif [ -n "$2" ]; then a="$2"; printf '%s\n' "$a" >&2
  else printf '\n' >&2; die "No terminal to ask \"$1\". Pass it as a flag (./install.sh --help)."; fi
  [ -z "$a" ] && a="$2"
  printf '%s' "$a"
}

valid_token() { printf '%s' "$1" | grep -Eq '^arj_[A-Za-z0-9_-]{43}$'; }
valid_label() { printf '%s' "$1" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$'; }
valid_domain() { printf '%s' "$1" | grep -Eq '^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$'; }
valid_url() { printf '%s' "$1" | grep -Eq '^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?/?$'; }

# where a node without a domain gets its name: <ip with dashes>.sslip.io always resolves to that IP (a free public DNS service)
FREE_DNS="${AR_FREE_DNS:-sslip.io}"
fetch() { # fetch <seconds> <url>
  if command -v curl >/dev/null 2>&1; then curl -fsS -m "$1" "$2" 2>/dev/null
  elif command -v wget >/dev/null 2>&1; then wget -qO- -T "$1" -t 1 "$2" 2>/dev/null
  else return 1; fi
}
public_ip() { # this machine's public IPv4 as the internet sees it, or nothing
  for u in https://checkip.amazonaws.com https://api.ipify.org https://ipv4.icanhazip.com; do
    ip="$(fetch 8 "$u" | tr -d ' \r\n' || true)"
    if printf '%s' "$ip" | grep -Eq '^([0-9]{1,3}\.){3}[0-9]{1,3}$'; then printf '%s' "$ip"; return 0; fi
  done
  return 1
}
resolve() { # the IPv4 addresses of a name, one per line; empty when it has none; fails when no tool can tell
  if command -v getent >/dev/null 2>&1; then { getent ahostsv4 "$1" 2>/dev/null || true; } | awk '{print $1}' | sort -u
  elif command -v dig >/dev/null 2>&1; then dig +short A "$1" 2>/dev/null | grep -E '^[0-9.]+$' || true
  else return 1; fi
}
port_taken() { command -v ss >/dev/null 2>&1 && ss -Hltn 2>/dev/null | awk '{print $4}' | grep -Eq "[:.]$1\$"; }

# everything is checked before anything is installed or started, so a typo never costs a join token
if [ -n "$TOKEN" ]; then
  valid_token "$TOKEN" || die "That is not a join token (arj_ followed by 43 characters). Copy the whole command from the Node console again."
  AUTO=1
fi
[ -z "$DOMAIN" ] || valid_domain "$DOMAIN" || die "--domain takes a domain name only, for example node.example.com."
[ -z "$PUBLIC_URL" ] || valid_url "$PUBLIC_URL" || die "--public-url takes an https address with no path, for example https://node.example.com."
[ -z "$LABEL" ] || valid_label "$LABEL" || die "--label takes 1-63 letters, digits, dots, dashes or underscores, no spaces."
[ -z "$HUB" ] || printf '%s' "$HUB" | grep -Eq '^https?://[A-Za-z0-9.-]+(:[0-9]{1,5})?/?$' || die "--hub takes the network's address, for example https://agentregistry.example.com."

say "${B}Agent Registry node installer${N}"
say ""

# 0. Automatic updates: update.sh once a day, as a systemd timer, else a cron line. It runs on this machine, not in a
# container: no container gets the Docker socket. Whatever goes wrong here is said and never stops the installation.
UNIT=agentregistry-node-update
UNITS="${AR_SYSTEMD_DIR:-/etc/systemd/system}"
CRON_MARK="# agentregistry-node automatic updates"
cron_lines() { $1 crontab -l 2>/dev/null || true; } # cron_lines <sudo or nothing>
updates_on() { [ -e "$UNITS/$UNIT.timer" ] || cron_lines "" | grep -qF "$CRON_MARK" || { [ -n "$SUDO" ] && $SUDO -n crontab -l 2>/dev/null | grep -qF "$CRON_MARK"; }; }
updates_off() {
  if [ -e "$UNITS/$UNIT.timer" ]; then
    $SUDO systemctl disable --now "$UNIT.timer" >/dev/null 2>&1 || true
    $SUDO rm -f "$UNITS/$UNIT.timer" "$UNITS/$UNIT.service" || return 1
    $SUDO systemctl daemon-reload >/dev/null 2>&1 || true
  fi
  if cron_lines "" | grep -qF "$CRON_MARK"; then cron_lines "" | grep -vF "$CRON_MARK" | crontab - || return 1; fi
  if [ -n "$SUDO" ] && $SUDO -n crontab -l 2>/dev/null | grep -qF "$CRON_MARK"; then cron_lines "$SUDO" | grep -vF "$CRON_MARK" | $SUDO crontab - || return 1; fi
}
updates_setup() { # prints why when it cannot
  [ "$(uname -s)" = "Linux" ] || { say "they work on Linux only"; return 1; }
  [ -f update.sh ] || { say "update.sh is missing from this folder"; return 1; }
  chmod +x update.sh 2>/dev/null || true
  # the path goes into a unit file or a crontab, where spaces, % and quotes mean something
  case "$PWD" in *[!A-Za-z0-9/._-]*) say "the path of this folder holds a space or a special character"; return 1 ;; esac
  # as this user when it may use Docker (the updated files stay yours), else as root
  ME="$(id -un)"
  if [ "$D" != "docker" ] && ! id -nG "$ME" 2>/dev/null | tr ' ' '\n' | grep -qx docker; then ME=root; fi
  if command -v systemctl >/dev/null 2>&1 && systemctl list-timers >/dev/null 2>&1 && { [ "$(id -u)" -eq 0 ] || [ -n "$SUDO" ]; }; then
    updates_off || true # an earlier choice of the other kind
    {
      say "[Unit]"; say "Description=Agent Registry node: install a new version if there is one"
      say "Wants=network-online.target"; say "After=network-online.target docker.service"; say ""
      say "[Service]"; say "Type=oneshot"; say "User=$ME"; say "WorkingDirectory=$PWD"; say "ExecStart=/bin/sh $PWD/update.sh"
      # a slow machine may have to build the image; when stopped it puts the old version back first
      say "TimeoutStartSec=2h"; say "TimeoutStopSec=12min"
    } | $SUDO tee "$UNITS/$UNIT.service" >/dev/null || { say "the systemd service could not be written"; return 1; }
    {
      say "[Unit]"; say "Description=Agent Registry node: daily update check"; say ""
      # the random delay keeps the network's nodes from restarting at the same time
      say "[Timer]"; say "OnCalendar=daily"; say "RandomizedDelaySec=8h"; say "Persistent=true"; say ""
      say "[Install]"; say "WantedBy=timers.target"
    } | $SUDO tee "$UNITS/$UNIT.timer" >/dev/null || { say "the systemd timer could not be written"; return 1; }
    $SUDO chmod 644 "$UNITS/$UNIT.service" "$UNITS/$UNIT.timer" 2>/dev/null || true
    $SUDO systemctl daemon-reload >/dev/null 2>&1 && $SUDO systemctl enable --now "$UNIT.timer" >/dev/null 2>&1 || { updates_off || true; say "systemd refused the timer"; return 1; }
    return 0
  fi
  if command -v crontab >/dev/null 2>&1; then
    updates_off || true
    AS=""; [ "$ME" = "$(id -un)" ] || AS="$SUDO"
    # a fixed time of this machine's own, somewhere between 0:00 and 7:59
    R="$(od -An -N2 -tu2 /dev/urandom 2>/dev/null | tr -d ' ')"; R=$((${R:-$$} % 480))
    { cron_lines "$AS"; say "$((R % 60)) $((R / 60)) * * * cd $PWD && /bin/sh ./update.sh >>update.log 2>&1 $CRON_MARK"; } | $AS crontab - 2>/dev/null || { say "the cron line could not be added"; return 1; }
    return 0
  fi
  say "this machine has neither systemd nor cron"; return 1
}
updates_apply() { # once the node runs
  if [ "$UPDATES" = on ]; then
    if WHY="$(updates_setup)"; then ok "Automatic updates are on: once a day, at a random time. Turn off: ./install.sh --no-auto-update"
    else warn "Automatic updates could not be turned on: $WHY. Update by hand instead: ./update.sh"; fi
  elif [ -z "$UPDATES" ] && [ "$(uname -s)" = "Linux" ]; then
    if updates_on; then ok "Automatic updates stay on. Turn off: ./install.sh --no-auto-update"
    else say "  Updates         ./update.sh, or let the node update itself: ./install.sh --auto-update"; fi
  fi
}

# 1. Docker (installed for you on Linux if missing: Ubuntu, Debian, Fedora, RHEL, ... via get.docker.com; Amazon Linux from its own packages)
SUDO=""; [ "$(id -u)" -ne 0 ] && command -v sudo >/dev/null 2>&1 && SUDO="sudo"
# off at once, whatever happens to the rest of this run
if [ "$UPDATES" = off ]; then
  if ! updates_on; then ok "Automatic updates are off"
  elif updates_off; then ok "Automatic updates are now off"
  else warn "Automatic updates could not be turned off. By hand: sudo systemctl disable --now $UNIT.timer, or remove the line from: crontab -e"; fi
fi
install_amazon() { # Docker from the distribution, and the compose plugin from its release page, checked against its checksum
  if command -v dnf >/dev/null 2>&1; then $SUDO dnf install -y docker; else $SUDO yum install -y docker; fi || return 1
  f="docker-compose-linux-$(uname -m)"; d="$(mktemp -d)" || return 1; u="https://github.com/docker/compose/releases/latest/download/$f"
  curl -fsSL "$u" -o "$d/$f" && curl -fsSL "$u.sha256" -o "$d/$f.sha256" && (cd "$d" && sha256sum -c "$f.sha256") || { rm -rf "$d"; return 1; }
  $SUDO mkdir -p /usr/local/lib/docker/cli-plugins && $SUDO install -m 0755 "$d/$f" /usr/local/lib/docker/cli-plugins/docker-compose || { rm -rf "$d"; return 1; }
  rm -rf "$d"
}
if ! command -v docker >/dev/null 2>&1; then
  [ "$(uname -s)" = "Linux" ] || die "Docker is not installed. Install Docker Desktop from https://docs.docker.com/get-docker/ and run this again."
  if [ "$AUTO" -eq 1 ]; then A=y; say "Docker is not installed on this machine: installing it from get.docker.com."
  else A="$(ask "Docker is not installed. Install it now? (y/n)" "y")"; fi
  case "$A" in y|Y|yes|YES) ;; *) die "Install Docker (https://docs.docker.com/engine/install/) and run this again." ;; esac
  say "Installing Docker (1-2 minutes)..."
  if grep -Eq '^ID="?amzn"?$' /etc/os-release 2>/dev/null; then
    # Amazon Linux: get.docker.com does not support it; Docker is in its own repository, the compose plugin is not
    install_amazon >/tmp/get-docker.log 2>&1 || { tail -n 15 /tmp/get-docker.log >&2; die "Installing Docker failed (full output in /tmp/get-docker.log). See https://docs.docker.com/engine/install/"; }
  else
    if command -v curl >/dev/null 2>&1; then curl -fsSL https://get.docker.com -o /tmp/get-docker.sh
    elif command -v wget >/dev/null 2>&1; then wget -qO /tmp/get-docker.sh https://get.docker.com
    else die "Neither curl nor wget is installed. Install one of them, or Docker itself, and run this again."; fi
    $SUDO sh /tmp/get-docker.sh >/tmp/get-docker.log 2>&1 || { tail -n 15 /tmp/get-docker.log >&2; die "Installing Docker failed (full output in /tmp/get-docker.log). See https://docs.docker.com/engine/install/"; }
  fi
  rm -f /tmp/get-docker.sh /tmp/get-docker.log
  $SUDO systemctl enable --now docker >/dev/null 2>&1 || true
  [ -n "$SUDO" ] && $SUDO usermod -aG docker "$(id -un)" >/dev/null 2>&1 || true
  ok "Docker installed"
fi
# this user may not be in the docker group yet (a fresh install takes effect at the next login): use sudo for now
D="docker"
if ! docker info >/dev/null 2>&1; then
  if [ -n "$SUDO" ] && $SUDO docker info >/dev/null 2>&1; then D="$SUDO docker"
  else die "Docker is not running, or this user may not use it. Start Docker and run this again."; fi
fi
$D compose version >/dev/null 2>&1 || die "Docker Compose v2 is missing (the 'docker compose' command). Update Docker and run this again."
ok "Docker is ready"

# 2. Settings
if [ -f .env ] && [ "$RECONFIGURE" -eq 0 ] && [ -z "$TOKEN$LABEL$DOMAIN$PUBLIC_URL" ]; then
  ok "Using the settings in .env (run ./install.sh --reconfigure to change them)"
else
  if [ "$AUTO" -eq 0 ]; then
    say ""
    say "You need a ${B}join token${N}: sign in at https://agentregistry-stg.synergetics.ai/app and open the Node console."
    say "Its install command holds the token (arj_...). It works once and is valid for 24 hours."
  fi
  while ! valid_token "$TOKEN"; do
    [ -n "$TOKEN" ] && say "${R}That is not a join token (arj_ followed by 43 characters).${N}"
    TOKEN="$(ask "Join token" "")"
  done

  # run again with a new token and no address: the address this node already has stays
  if [ "$AUTO" -eq 1 ] && [ -z "$DOMAIN$PUBLIC_URL" ] && [ -f .env ]; then
    DOMAIN="$(sed -n 's/^NODE_DOMAIN=//p' .env | tail -n 1)"
    [ -n "$DOMAIN" ] || PUBLIC_URL="$(sed -n 's/^PUBLIC_URL=//p' .env | tail -n 1)"
    [ -n "$LABEL" ] || LABEL="$(sed -n 's/^NODE_LABEL=//p' .env | tail -n 1)"
  fi
  if [ "$AUTO" -eq 1 ] && [ -z "$DOMAIN$PUBLIC_URL" ]; then
    IP="$(public_ip)" || die "This machine's public IP address could not be found, so the node cannot get a free address. Nothing was started and your token is unused. Run the command again with --domain <your domain>, or --public-url <your https address>."
    DOMAIN="$(printf '%s' "$IP" | tr . -).$FREE_DNS"
    ok "No domain given: your node's address is https://$DOMAIN (free, made from this machine's IP $IP)"
    warn "Keep this IP address (reserve it as static at your cloud provider): the node's address changes with it."
  fi

  if [ -z "$DOMAIN$PUBLIC_URL" ]; then
    say ""
    say "Clients reach your node over ${B}https${N}. Choose one:"
    say "  1) I have a domain pointing at this machine (ports 80 and 443 open): get a certificate automatically"
    say "  2) I already have an https address that forwards to port 8443 here (my own proxy or a tunnel)"
    CHOICE="$(ask "1 or 2" "1")"
  else
    [ -n "$DOMAIN" ] && CHOICE=1 || CHOICE=2
  fi
  case "$CHOICE" in
    1) while ! valid_domain "$DOMAIN"; do
         [ -n "$DOMAIN" ] && say "${R}Enter a domain name only, for example node.example.com.${N}"
         DOMAIN="$(ask "Domain" "")"
       done
       PUBLIC_URL="https://$DOMAIN" ;;
    2) DOMAIN=""
       while ! valid_url "$PUBLIC_URL"; do
         [ -n "$PUBLIC_URL" ] && say "${R}Enter an https address with no path, for example https://node.example.com.${N}"
         PUBLIC_URL="$(ask "Public https address" "")"
       done
       PUBLIC_URL="${PUBLIC_URL%/}" ;;
    *) die "Choose 1 or 2." ;;
  esac

  # the name on the Nodes page: press Enter to use the domain
  HOST="${PUBLIC_URL#https://}"; HOST="${HOST%%:*}"
  [ "$AUTO" -eq 1 ] && [ -z "$LABEL" ] && LABEL="$(printf '%.63s' "$HOST")"

  # the domain must point here before the certificate can be made; the token is not used yet
  if [ -n "$DOMAIN" ] && ADDRS="$(resolve "$DOMAIN")"; then
    if [ -z "$ADDRS" ]; then
      die "$DOMAIN does not point anywhere yet. Create a DNS A record for it with this machine's public IP, wait a few minutes, then run the same command again. Nothing was started and your token is unused."
    fi
    [ -n "${IP:-}" ] || IP="$(public_ip || true)"
    if [ -n "$IP" ] && ! printf '%s\n' "$ADDRS" | grep -qxF "$IP"; then
      warn "$DOMAIN points to $(printf '%s' "$ADDRS" | tr '\n' ' ') but this machine's public IP is $IP. Correct only if a proxy stands in between."
    fi
  fi
  while ! valid_label "$LABEL"; do
    [ -n "$LABEL" ] && say "${R}Use 1-63 letters, digits, dots, dashes or underscores, no spaces.${N}"
    LABEL="$(ask "Node name on the Nodes page" "$HOST")"
  done

  umask 077
  # only this installer's own lines are replaced: anything you added (key passphrase, RPC, port, ...) stays, and the
  # file as it was is kept in .env.bak
  KEEP=""
  if [ -f .env ]; then
    cp .env .env.bak && chmod 600 .env.bak
    OWN='^(# Written by install|AR_JOIN_TOKEN=|NODE_DOMAIN=|COMPOSE_PROFILES=|PUBLIC_URL=|NODE_LABEL='
    [ -z "$HUB" ] || OWN="$OWN|API_URL="
    KEEP="$(grep -Ev "$OWN)" .env || true)"
  fi
  {
    say "# Written by install.sh. Keep this file private: it holds your join token."
    say "AR_JOIN_TOKEN=$TOKEN"
    if [ -n "$DOMAIN" ]; then say "NODE_DOMAIN=$DOMAIN"; say "COMPOSE_PROFILES=https"; else say "PUBLIC_URL=$PUBLIC_URL"; fi
    [ "$LABEL" = "$HOST" ] || say "NODE_LABEL=$LABEL"
    [ -z "$HUB" ] || say "API_URL=${HUB%/}"
    [ -z "$KEEP" ] || printf '%s\n' "$KEEP"
  } > .env.new
  mv .env.new .env
  ok "Settings saved in .env"
fi

# 3. Build and start
# another web server on 80/443 would stop the built-in https (our own, from an earlier run, does not count)
if grep -q '^NODE_DOMAIN=..*' .env && [ -z "$($D compose ps -q https 2>/dev/null)" ]; then
  for p in 80 443; do
    port_taken "$p" && die "Port $p is already used by another program on this machine (see: sudo ss -ltnp | grep ':$p '). Stop it, or put the node behind it with --public-url. Nothing was started and your token is unused."
  done
fi
say ""
say "Downloading and starting the node..."
# the published image when it can be pulled; otherwise `up` builds it from this folder (a few minutes, once)
$D compose pull --quiet --ignore-pull-failures >/dev/null 2>&1 || true
# building needs more memory than running: on a small machine, swap for the time of the build only (gone afterwards)
SWAP=""
no_swap() { [ -z "$SWAP" ] || { $SUDO swapoff "$SWAP" 2>/dev/null || true; $SUDO rm -f "$SWAP"; SWAP=""; }; }
trap no_swap EXIT
trap 'exit 130' INT TERM
if [ -r /proc/meminfo ] && [ -z "$($D compose images -q node 2>/dev/null)" ] && ! $D image inspect "$($D compose config --images 2>/dev/null | grep agentregistry-node | head -n 1)" >/dev/null 2>&1; then
  FREE_KB="$(awk '/^MemTotal:|^SwapTotal:/{s+=$2} END{print s+0}' /proc/meminfo)"
  if [ "$FREE_KB" -lt 3500000 ] && [ ! -e /swapfile.agentregistry-build ]; then
    say "Little memory on this machine: using 2 GB of temporary swap while the node is built."
    SWAP=/swapfile.agentregistry-build
    { $SUDO dd if=/dev/zero of="$SWAP" bs=1M count=2048 && $SUDO chmod 600 "$SWAP" && $SUDO mkswap "$SWAP" && $SUDO swapon "$SWAP"; } >/dev/null 2>&1 || { no_swap; warn "No swap could be added; the build may run out of memory."; }
  fi
fi
# only what the node logs from now on counts below: an error from an earlier run must not stop this one
SINCE="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
$D compose up -d >/dev/null 2>build.log || { tail -n 20 build.log >&2; die "Starting the node failed (full output in build.log)."; }
rm -f build.log
no_swap
ok "Node started"

# 4. Wait until it answers
say "Waiting for the node to join the network and come online..."
i=0
while [ $i -lt 60 ]; do
  if $D compose exec -T node node -e "fetch('http://127.0.0.1:8443/health').then(r=>process.exit(r.ok?0:1),()=>process.exit(1))" >/dev/null 2>&1; then
    PUB="$(grep '^PUBLIC_URL=' .env | cut -d= -f2-)"; [ -n "$PUB" ] || PUB="https://$(grep '^NODE_DOMAIN=' .env | cut -d= -f2-)"
    # the certificate takes a moment; an address nobody can open is the most common problem, so say it here
    say "Checking $PUB from here (the certificate can take a minute)..."
    j=0; REACHED=0
    while [ $j -lt 24 ]; do
      if fetch 8 "$PUB/health" >/dev/null; then REACHED=1; break; fi
      j=$((j + 1)); sleep 5
    done
    say ""
    ok "${B}Your node is running.${N}"
    if [ "$REACHED" -eq 1 ]; then ok "$PUB answers"
    else
      warn "$PUB does not answer yet, so others cannot reach your node."
      warn "Open ports 80 and 443 to the internet in your cloud provider's firewall (security group) and in this machine's"
      warn "own (sudo ufw allow 80,443/tcp). It then starts to work by itself. Details: docker compose logs https"
    fi
    say ""
    say "  Next            go back to the Node console: it shows your node and the last two steps (wallet, stake)"
    say "  Public address  $PUB  (check from another network: curl $PUB/health)"
    say "  Nodes page      https://agentregistry-stg.synergetics.ai/nodes  (shows online within a few minutes)"
    say "  Logs            docker compose logs -f node"
    say "  Stop / start    docker compose stop / docker compose start"
    updates_apply
    say ""
    say "Back up the Docker volume 'agentregistry-node_node-data': it holds your node's keys."
    [ "$D" = "docker" ] || say "Docker commands need sudo until you log out and back in (you were just added to the docker group)."
    exit 0
  fi
  if $D compose logs --no-log-prefix --since "$SINCE" --tail 5 node 2>/dev/null | grep -q '^error:'; then
    ERR="$($D compose logs --no-log-prefix --since "$SINCE" --tail 20 node 2>/dev/null | grep '^error:' | tail -n 1)"
    case "$ERR" in
      *join_disabled*) HINT="The network is not accepting new nodes right now. Try again later; your settings are saved, so just run ./install.sh" ;;
      *token*|*join*) HINT="Create a new join token in the Node console, then run: ./install.sh --reconfigure" ;;
      *PUBLIC_URL*|*endpoint*) HINT="Check your https address, then run: ./install.sh --reconfigure" ;;
      *) HINT="Full log: docker compose logs node" ;;
    esac
    $D compose stop node >/dev/null 2>&1 || true
    die "The node stopped: ${ERR#*error: }
  $HINT"
  fi
  i=$((i + 1)); sleep 5
done
die "The node did not come online within 5 minutes. See: docker compose logs node"
