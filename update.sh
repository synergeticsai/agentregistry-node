#!/bin/sh
# Updates this Agent Registry node to the newest version, keeps your settings and keys, and goes back by itself when the
# new version does not come up. The node's own /health says which version is wanted.
#
#   ./update.sh               update now, if there is a newer version
#   ./update.sh --check       only say what would happen
#   ./update.sh --to 0.4.0    update to this version
# Every day by itself (Linux): ./install.sh --auto-update      off again: ./install.sh --no-auto-update
# NODE_VERSION in .env pins the version: this script then changes nothing until you remove that line.
set -eu

REPO="https://github.com/synergeticsai/agentregistry-node"
# cron starts with a short PATH; a NODE_VERSION of the shell would win over .env and the compose file
PATH="$PATH:/usr/local/bin:/usr/sbin:/sbin"; export PATH
unset NODE_VERSION
WAIT="${AR_UPDATE_WAIT:-300}" # seconds the new version may take to answer
STEP="${AR_UPDATE_STEP:-5}"

say() { printf '%s\n' "$*"; }
warn() { printf '! %s\n' "$*" >&2; }
die() { printf 'x %s\n' "$*" >&2; exit 1; }

is_version() { # strictly 1.2.3: the value becomes part of an address and a file check
  case "$1" in ''|*[!0-9.]*) return 1 ;; esac
  printf '%s' "$1" | grep -Eq '^(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})$'
}
newer() { # newer <a> <b>: a is above b
  awk -v a="$1" -v b="$2" 'BEGIN { split(a, x, "."); split(b, y, "."); for (i = 1; i <= 3; i++) if (x[i] + 0 != y[i] + 0) exit !(x[i] + 0 > y[i] + 0); exit 1 }'
}
file_version() { sed -n 's/.*agentregistry-node:\${NODE_VERSION:-\([0-9.]*\)}.*/\1/p' "$1" 2>/dev/null | head -n 1; }

# "<version> <wanted version>" from the running node, "-" for a missing one; fails when the node does not answer. A node the
# network already refuses has its wanted version in update too; upgradeRequired is what an older hub sends.
HEALTH_JS="fetch('http://127.0.0.1:8443/health',{signal:AbortSignal.timeout(8000)}).then(r=>r.json()).then(h=>console.log(h.version||'-',(h.update&&h.update.latest)||(h.upgradeRequired&&h.upgradeRequired.minVersion)||'-')).catch(()=>process.exit(1))"
health() { $D compose exec -T node node -e "$HEALTH_JS" 2>/dev/null </dev/null | tail -n 1; }
running() { h="$(health || true)"; printf '%s' "${h%% *}"; }
wait_for() { # wait_for <version>: until the node answers with it
  t=0
  while :; do
    [ "$(running)" = "$1" ] && return 0
    [ "$t" -lt "$WAIT" ] || return 1
    sleep "$STEP"; t=$((t + STEP))
  done
}

# ---- the files: moved, never copied over. The old ones wait in .previous/files; .previous/list says what belongs to the
# update ("old <name>" was there before, "new <name>" was not), and .previous/open exists while an update is not finished.
mine() { # yours or this script's, never part of an update
  case "$1" in .env|.env.bak|.git|.previous|.update*|update.log|docker-compose.override.yml|*.key|node-data*) return 0 ;; esac
  return 1
}
swap_in() { # swap_in <folder with the new files>
  rm -rf .previous && mkdir -p .previous/files || die "The folder .previous cannot be replaced (does it belong to another user?). Nothing was changed."
  for p in "$1"/* "$1"/.[!.]*; do
    [ -e "$p" ] || continue
    f="${p##*/}"; mine "$f" && continue
    if [ -e "$f" ]; then say "old $f"; else say "new $f"; fi
  done > .previous/list
  : > .previous/open; SWAPPED=1
  while read -r kind f; do
    [ "$kind" = new ] || mv "$f" ".previous/files/$f"
    mv "$1/$f" "$f"
  done < .previous/list
  # run as root (sudo) in someone's folder: the files stay that user's
  [ "$(id -u)" -ne 0 ] || { own="$(ls -nd . | awk '{ print $3 ":" $4 }')"; chown -R "$own" .previous 2>/dev/null || true; while read -r _ f; do chown -R "$own" "$f" 2>/dev/null || true; done < .previous/list; }
}
put_back() {
  while read -r kind f; do
    if [ -e ".previous/files/$f" ]; then rm -rf "./$f"; mv ".previous/files/$f" "$f"
    elif [ "$kind" = new ]; then rm -rf "./$f"; fi
  done < .previous/list
  rm -f .previous/open
}
# the https front reads ./Caddyfile when it starts: a changed one needs a new container
start() { # start [<Caddyfile it ran with>]
  $D compose up -d >"$TMP/up.log" 2>&1 </dev/null || { tail -n 20 "$TMP/up.log" >&2; return 1; }
  if [ -f "${1:-}" ] && ! cmp -s "$1" Caddyfile && [ -n "$($D compose ps -q https 2>/dev/null </dev/null)" ]; then
    $D compose up -d --force-recreate https >/dev/null 2>&1 </dev/null || warn "The https front could not be restarted: docker compose up -d --force-recreate https"
  fi
}

rollback() {
  warn "Version $WANT did not come up. Going back to $CURRENT."
  $D compose logs --no-log-prefix --tail 15 node >&2 2>/dev/null </dev/null || true
  cp Caddyfile "$TMP/Caddyfile" 2>/dev/null || true
  put_back
  if start "$TMP/Caddyfile" && wait_for "$CURRENT"; then
    die "The update to $WANT failed. Your node runs $CURRENT again, with its keys and settings. Tell us: $REPO/issues"
  fi
  die "The update to $WANT failed, and version $CURRENT does not answer yet either. Its files are back. See: docker compose logs node"
}

# building the image needs more memory than running it: on a small machine, swap for the time of the build only (as install.sh does)
SWAP=""
no_swap() { [ -z "$SWAP" ] || { $SUDO swapoff "$SWAP" 2>/dev/null || true; $SUDO rm -f "$SWAP"; SWAP=""; }; }
get_image() { # before anything is changed: the published image, else one built from the new files
  img="$(sed -n 's/^ *image: *\([^ ]*agentregistry-node\):.*/\1/p' "$TMP/new/docker-compose.yml" | head -n 1):$WANT"
  $D pull -q "$img" >/dev/null 2>&1 </dev/null && return 0
  say "The ready-made image cannot be downloaded: building it here (a few minutes)."
  if [ -r /proc/meminfo ] && [ "$(awk '/^MemAvailable:|^SwapFree:/{s+=$2} END{print s+0}' /proc/meminfo)" -lt 3000000 ] && [ ! -e /swapfile.agentregistry-build ]; then
    SWAP=/swapfile.agentregistry-build
    { $SUDO dd if=/dev/zero of="$SWAP" bs=1M count=2048 && $SUDO chmod 600 "$SWAP" && $SUDO mkswap "$SWAP" && $SUDO swapon "$SWAP"; } >/dev/null 2>&1 || no_swap
  fi
  $D build -t "$img" "$TMP/new" >"$TMP/build.log" 2>&1 </dev/null || { tail -n 20 "$TMP/build.log" >&2; no_swap; return 1; }
  no_swap
}

TMP=""; LOCKDIR=""; SWAPPED=0
cleanup() {
  rc=$?
  trap - EXIT; trap '' INT TERM HUP
  # stopped half way, or a command failed that should not: the old version comes back
  if [ "$SWAPPED" -eq 1 ]; then SWAPPED=0; (rollback) || true; [ "$rc" -ne 0 ] || rc=1; fi
  no_swap
  [ -z "$TMP" ] || rm -rf "$TMP"
  [ -z "$LOCKDIR" ] || rmdir "$LOCKDIR" 2>/dev/null || true
  exit "$rc"
}

main() {
  TO=""; CHECK=0
  while [ $# -gt 0 ]; do
    case "$1" in
      --to) [ $# -ge 2 ] || die "--to needs a version, for example 0.4.0"; TO="$2"; shift 2 ;;
      --check) CHECK=1; shift ;;
      -h|--help) sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
      *) echo "Unknown option: $1 (see ./update.sh --help)" >&2; exit 2 ;;
    esac
  done
  [ -z "$TO" ] || is_version "$TO" || die "--to takes a version such as 0.4.0."
  cd "$(dirname "$0")"
  [ -f docker-compose.yml ] && [ -f .env ] || die "There is no installed node in this folder. Run ./install.sh first."

  SUDO=""; [ "$(id -u)" -eq 0 ] || ! command -v sudo >/dev/null 2>&1 || SUDO="sudo -n"
  D="docker"
  if ! docker info >/dev/null 2>&1; then
    if [ -n "$SUDO" ] && $SUDO docker info >/dev/null 2>&1; then D="$SUDO docker"
    else die "Docker is not running, or this user may not use it (try: sudo ./update.sh)."; fi
  fi

  trap cleanup EXIT; trap 'exit 130' INT TERM HUP
  if [ "$CHECK" -eq 0 ]; then
    # one update at a time. flock lets go by itself when a run is killed; without it (macOS) a folder is the lock
    if command -v flock >/dev/null 2>&1; then exec 9<.; flock -n 9 || die "Another update is running."
    else mkdir .update.lock.d 2>/dev/null || die "Another update is running. If none is, delete the folder .update.lock.d and try again."; LOCKDIR=.update.lock.d; fi
    if [ -e .previous/open ]; then warn "An earlier update was cut off (a restart?). Its old files are put back first."; put_back; fi
    rm -rf .update-tmp.*
  fi

  H="$(health || true)"; CURRENT="${H%% *}"; WANT="${H#* }"
  if [ -z "$H" ]; then
    # a node that is down can still be updated by hand: its version is the one in the files
    [ -n "$TO" ] || die "The node does not answer, so it cannot say which version is wanted. See: docker compose logs node. To update it anyway: ./update.sh --to <version> ($REPO/releases)"
    CURRENT="$(file_version docker-compose.yml)"
  fi
  is_version "$CURRENT" || die "The node's version \"$CURRENT\" is not a released one (1.2.3), so it is not updated by this script."
  [ -z "$TO" ] || WANT="$TO"
  if [ -z "$WANT" ] || [ "$WANT" = "-" ]; then say "Your node runs $CURRENT, the newest version."; exit 0; fi
  is_version "$WANT" || die "The network asks for version \"$WANT\", which is not a released version (1.2.3). Nothing was changed."
  if ! newer "$WANT" "$CURRENT"; then
    [ "$WANT" = "$CURRENT" ] || die "$WANT is older than $CURRENT, the version your node runs. To go back to an older version see \"Upgrade\" in README.md."
    say "Your node already runs $CURRENT."; exit 0
  fi
  PIN="$(sed -n 's/^[[:space:]]*NODE_VERSION=//p' .env | tail -n 1 | tr -d "\"' \r")"
  if [ -n "$PIN" ] && [ "$PIN" != "$WANT" ]; then
    say "Version $WANT is out; your node runs $CURRENT. NODE_VERSION=$PIN in .env pins the version, so nothing was changed. Remove that line to update."
    exit 0
  fi
  # a version that did not come up here is not tried again by itself: that would stop the node for some minutes every day
  if [ -z "$TO" ] && [ "$(cat .update-failed 2>/dev/null)" = "$WANT" ]; then
    die "Version $WANT did not come up on this machine last time, so your node stays on $CURRENT. To try again: ./update.sh --to $WANT"
  fi
  if [ "$CHECK" -eq 1 ]; then say "Version $WANT is out; your node runs $CURRENT. Update with: ./update.sh"; exit 0; fi

  say "Updating the node from $CURRENT to $WANT..."
  # inside this folder, so the new files are moved into place, not copied: no half-written file
  TMP="$(mktemp -d "$PWD/.update-tmp.XXXXXX")"; mkdir "$TMP/new"
  URL="$REPO/archive/refs/tags/v$WANT.tar.gz"
  if command -v curl >/dev/null 2>&1; then curl -fsSL --proto '=https' --proto-redir '=https' --max-time 600 -o "$TMP/new.tar.gz" "$URL" || die "Version $WANT could not be downloaded ($URL). Nothing was changed."
  elif command -v wget >/dev/null 2>&1; then wget -q -O "$TMP/new.tar.gz" "$URL" || die "Version $WANT could not be downloaded ($URL). Nothing was changed."
  else die "Neither curl nor wget is installed. Nothing was changed."; fi
  tar -xzf "$TMP/new.tar.gz" -C "$TMP/new" --strip-components=1 || die "The download is damaged. Nothing was changed."
  GOT="$(file_version "$TMP/new/docker-compose.yml")"
  [ "$GOT" = "$WANT" ] || die "The download holds version \"$GOT\", not $WANT. Nothing was changed."
  get_image || die "The image of version $WANT could not be downloaded or built. Nothing was changed; your node still runs $CURRENT."

  swap_in "$TMP/new"
  if start .previous/files/Caddyfile && wait_for "$WANT"; then
    SWAPPED=0; rm -f .previous/open .update-failed
    say "Your node runs $WANT. The files of $CURRENT are in .previous."
    exit 0
  fi
  SWAPPED=0; say "$WANT" > .update-failed
  rollback
}
# read whole before it runs: an update replaces this file
main "$@"; exit
