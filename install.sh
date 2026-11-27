#!/bin/sh
# Agent Registry node installer (Linux and macOS). Asks for three values, writes .env, builds and starts the node, and
# waits until it is online. Safe to run again: it keeps your settings and your node's keys.
#
#   ./install.sh                      interactive
#   ./install.sh --token arj_... --label my-node --domain node.example.com          built-in HTTPS
#   ./install.sh --token arj_... --label my-node --public-url https://node.example.com   your own proxy or tunnel
#   ./install.sh --reconfigure        ask again even if .env exists
set -eu

cd "$(dirname "$0")"

TOKEN=""; LABEL=""; DOMAIN=""; PUBLIC_URL=""; RECONFIGURE=0
need() { [ $# -ge 2 ] || { echo "$1 needs a value" >&2; exit 2; }; }
while [ $# -gt 0 ]; do
  case "$1" in
    --token) need "$@"; TOKEN="$2"; shift 2 ;;
    --label) need "$@"; LABEL="$2"; shift 2 ;;
    --domain) need "$@"; DOMAIN="$2"; shift 2 ;;
    --public-url) need "$@"; PUBLIC_URL="$2"; shift 2 ;;
    --reconfigure) RECONFIGURE=1; shift ;;
    -h|--help) sed -n '2,9p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "Unknown option: $1 (see ./install.sh --help)" >&2; exit 2 ;;
  esac
done

if [ -t 1 ]; then B="$(printf '\033[1m')"; G="$(printf '\033[32m')"; R="$(printf '\033[31m')"; N="$(printf '\033[0m')"; else B=""; G=""; R=""; N=""; fi
say() { printf '%s\n' "$*"; }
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

say "${B}Agent Registry node installer${N}"
say ""

# 1. Docker (installed for you on Linux if missing: Ubuntu, Debian, Amazon Linux, RHEL, ... via get.docker.com)
SUDO=""; [ "$(id -u)" -ne 0 ] && command -v sudo >/dev/null 2>&1 && SUDO="sudo"
if ! command -v docker >/dev/null 2>&1; then
  [ "$(uname -s)" = "Linux" ] || die "Docker is not installed. Install Docker Desktop from https://docs.docker.com/get-docker/ and run this again."
  A="$(ask "Docker is not installed. Install it now? (y/n)" "y")"
  case "$A" in y|Y|yes|YES) ;; *) die "Install Docker (https://docs.docker.com/engine/install/) and run this again." ;; esac
  if command -v curl >/dev/null 2>&1; then curl -fsSL https://get.docker.com -o /tmp/get-docker.sh
  elif command -v wget >/dev/null 2>&1; then wget -qO /tmp/get-docker.sh https://get.docker.com
  else die "Neither curl nor wget is installed. Install one of them, or Docker itself, and run this again."; fi
  say "Installing Docker (1-2 minutes)..."
  $SUDO sh /tmp/get-docker.sh >/tmp/get-docker.log 2>&1 || { tail -n 15 /tmp/get-docker.log >&2; die "Installing Docker failed (full output in /tmp/get-docker.log). See https://docs.docker.com/engine/install/"; }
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
  say ""
  say "You need a ${B}join token${N}: sign in at https://agentregistry-stg.synergetics.ai/app, open the Node console"
  say "and click Create join token. It works once and is valid for 24 hours."
  while ! valid_token "$TOKEN"; do
    [ -n "$TOKEN" ] && say "${R}That is not a join token (arj_ followed by 43 characters).${N}"
    TOKEN="$(ask "Join token" "")"
  done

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
  while ! valid_label "$LABEL"; do
    [ -n "$LABEL" ] && say "${R}Use 1-63 letters, digits, dots, dashes or underscores, no spaces.${N}"
    LABEL="$(ask "Node name on the Nodes page" "$HOST")"
  done

  umask 077
  {
    say "# Written by install.sh. Keep this file private: it holds your join token."
    say "AR_JOIN_TOKEN=$TOKEN"
    if [ -n "$DOMAIN" ]; then say "NODE_DOMAIN=$DOMAIN"; say "COMPOSE_PROFILES=https"; else say "PUBLIC_URL=$PUBLIC_URL"; fi
    [ "$LABEL" = "$HOST" ] || say "NODE_LABEL=$LABEL"
  } > .env
  ok "Settings saved in .env"
fi

# 3. Build and start
say ""
say "Downloading and starting the node..."
# the published image when it can be pulled; otherwise `up` builds it from this folder (a few minutes, once)
$D compose pull --quiet --ignore-pull-failures >/dev/null 2>&1 || true
$D compose up -d >/dev/null 2>build.log || { tail -n 20 build.log >&2; die "Starting the node failed (full output in build.log)."; }
rm -f build.log
ok "Node started"

# 4. Wait until it answers
say "Waiting for the node to join the network and come online..."
i=0
while [ $i -lt 60 ]; do
  if $D compose exec -T node node -e "fetch('http://127.0.0.1:8443/health').then(r=>process.exit(r.ok?0:1),()=>process.exit(1))" >/dev/null 2>&1; then
    PUB="$(grep '^PUBLIC_URL=' .env | cut -d= -f2-)"; [ -n "$PUB" ] || PUB="https://$(grep '^NODE_DOMAIN=' .env | cut -d= -f2-)"
    say ""
    ok "${B}Your node is running.${N}"
    say ""
    say "  Public address  $PUB  (check from another network: curl $PUB/health)"
    say "  Nodes page      https://agentregistry-stg.synergetics.ai/nodes  (shows online within a few minutes)"
    say "  Logs            docker compose logs -f node"
    say "  Stop / start    docker compose stop / docker compose start"
    say ""
    say "Back up the Docker volume 'agentregistry-node_node-data': it holds your node's keys."
    [ "$D" = "docker" ] || say "Docker commands need sudo until you log out and back in (you were just added to the docker group)."
    exit 0
  fi
  if $D compose logs --no-log-prefix --tail 5 node 2>/dev/null | grep -q '^error:'; then
    ERR="$($D compose logs --no-log-prefix --tail 20 node 2>/dev/null | grep '^error:' | tail -n 1)"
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
