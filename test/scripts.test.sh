#!/bin/sh
# Tests update.sh and install.sh's automatic updates with stand-ins for docker, curl, systemctl, crontab and sudo, in a
# temporary folder. Nothing real is started, downloaded or installed.   sh test/scripts.test.sh
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
W="$(mktemp -d)"; W="$(cd "$W" && pwd)"
trap 'rm -rf "$W"' EXIT
PASS=0; FAIL=0
export S="$W/state" # what the stand-ins remember
ok() { PASS=$((PASS + 1)); printf 'ok    %s\n' "$1"; }
bad() { FAIL=$((FAIL + 1)); printf 'FAIL  %s\n' "$1"; sed 's/^/      | /' "$W/out"; }
is() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1 (got \"$2\", wanted \"$3\")"; fi; }
has() { if grep -qF -- "$2" "$W/out"; then ok "$1"; else bad "$1 (no \"$2\" in the output)"; fi; }
there() { if [ -e "$2" ]; then ok "$1"; else bad "$1 ($2 is missing)"; fi; }
gone() { if [ ! -e "$2" ]; then ok "$1"; else bad "$1 ($2 is there)"; fi; }
calls() { grep -c -- "$1" "$S/calls" 2>/dev/null || true; }

# ---------------------------------------------------------------- the stand-ins
mkdir -p "$W/bin"
stub() { cat > "$W/bin/$1"; chmod +x "$W/bin/$1"; }
stub docker <<'X'
#!/bin/sh
echo "docker $*" >> "$S/calls"
of_file() { v="$(sed -n 's/^NODE_VERSION=//p' .env | tail -n 1)"; [ -n "$v" ] || v="$(sed -n 's/.*NODE_VERSION:-\([0-9.]*\)}.*/\1/p' docker-compose.yml)"; echo "$v"; }
case "$*" in
  info|"compose version") exit 0 ;;
  "compose exec "*) # /health: the running version and the wanted one; a broken version never answers
    r="$(cat "$S/running")"; grep -qxF "$r" "$S/broken" 2>/dev/null && exit 1
    [ -n "$r" ] || exit 1
    case "$*" in *h.version*) echo "$r $(cat "$S/latest")" ;; esac ;;
  "compose up -d --force-recreate https") ;;
  "compose up -d") v="$(of_file)"; grep -qxF "$v" "$S/upfails" 2>/dev/null && { echo "no such port" >&2; exit 1; }; echo "$v" > "$S/running" ;;
  "compose ps -q "*) echo c0ffee ;;
  "compose logs "*) echo "the node's log" ;;
  "pull -q "*) [ -e "$S/slow" ] && sleep 3; [ ! -e "$S/nopull" ] ;;
  "build -t "*) [ ! -e "$S/nobuild" ] ;;
esac
X
stub curl <<'X'
#!/bin/sh
echo "curl $*" >> "$S/calls"
out=""; url=""
while [ $# -gt 0 ]; do case "$1" in -o) out="$2"; shift 2 ;; -m|--max-time|--proto|--proto-redir) shift 2 ;; -*) shift ;; *) url="$1"; shift ;; esac; done
case "$url" in
  https://github.com/synergeticsai/agentregistry-node/archive/refs/tags/v*) f="$S/releases/${url##*/v}"; [ -f "$f" ] || exit 22; cp "$f" "$out" ;;
  *) echo ok ;;
esac
X
stub systemctl <<'X'
#!/bin/sh
echo "systemctl $*" >> "$S/calls"
[ -e "$S/systemd" ]
X
stub crontab <<'X'
#!/bin/sh
[ ! -e "$S/nocron" ] || exit 1
case "$1" in -l) cat "$S/crontab" 2>/dev/null ;; -) cat > "$S/crontab.new" && mv "$S/crontab.new" "$S/crontab" ;; esac
X
stub sudo <<'X'
#!/bin/sh
[ "$1" = -n ] && shift
exec "$@"
X
stub uname <<'X'
#!/bin/sh
case "${1:-}" in -m) echo x86_64 ;; *) echo Linux ;; esac
X
export PATH="$W/bin:$PATH"
export AR_UPDATE_WAIT=2 AR_UPDATE_STEP=1

# ---------------------------------------------------------------- a node folder, and releases to download
files() { # files <folder> <version of the compose file>
  mkdir -p "$1/apps"
  sed "s/NODE_VERSION:-[0-9.]*}/NODE_VERSION:-$2}/" "$ROOT/docker-compose.yml" > "$1/docker-compose.yml"
  cp "$ROOT/install.sh" "$ROOT/update.sh" "$1/"; cp "$ROOT/.env.example" "$1/"
  echo "caddy" > "$1/Caddyfile"; echo "$2" > "$1/apps/marker"
}
release() { # release <version> [<version of its compose file>]
  r="$W/make/agentregistry-node-$1"; rm -rf "$W/make"; files "$r" "${2:-$1}"; echo new > "$r/only-in-$1"; echo "caddy $1" > "$r/Caddyfile"
  echo "stolen" > "$r/.env"; mkdir -p "$S/releases"; (cd "$W/make" && tar -czf "$S/releases/$1.tar.gz" "agentregistry-node-$1")
}
fresh() { # fresh <running version> <wanted version>
  rm -rf "$S" "$W/node"; mkdir -p "$S" "$W/node"; : > "$S/calls"; touch "$S/systemd"; echo "$1" > "$S/running"; echo "$2" > "$S/latest"
  files "$W/node" "$1"; printf 'AR_JOIN_TOKEN=secret\nNODE_DOMAIN=node.example.com\nCOMPOSE_PROFILES=https\n' > "$W/node/.env"
  echo mine > "$W/node/docker-compose.override.yml"
  cd "$W/node" || exit 1
}
run() { "$@" > "$W/out" 2>&1; RC=$?; }
unchanged() { # unchanged <what> <version>
  is "$1: the files are those of $2" "$(cat apps/marker) $(sed -n 's/.*NODE_VERSION:-\([0-9.]*\)}.*/\1/p' docker-compose.yml) $(cat Caddyfile)" "$2 $2 caddy"
  is "$1: $2 runs" "$(cat "$S/running")" "$2"
  is "$1: the settings are kept" "$(head -n 1 .env)" "AR_JOIN_TOKEN=secret"
}
left() { is "$1: no temporary files stay" "$(ls -d .update-tmp.* .update.lock.d .previous/open 2>/dev/null)" ""; }

# ---------------------------------------------------------------- update.sh
fresh 0.3.0 0.4.0; release 0.4.0
run ./update.sh
is "update: exit code" "$RC" 0
has "update: says it" "Your node runs 0.4.0."
is "update: the new version runs" "$(cat "$S/running")" 0.4.0
is "update: the new files are in place" "$(cat apps/marker) $(cat only-in-0.4.0) $(cat Caddyfile)" "0.4.0 new caddy 0.4.0"
is "update: .env is never taken from the download" "$(head -n 1 .env)" "AR_JOIN_TOKEN=secret"
is "update: your compose override stays" "$(cat docker-compose.override.yml)" mine
is "update: the old files are saved" "$(cat .previous/files/apps/marker)" 0.3.0
is "update: a changed Caddyfile restarts the https front" "$(calls 'force-recreate https')" 1
is "update: the image comes before the restart" "$(grep -n 'pull -q\|up -d$' "$S/calls" | sed 's/^[0-9]*://' | head -n 1)" "docker pull -q ghcr.io/synergeticsai/agentregistry-node:0.4.0"
is "update: nothing is built when the image can be downloaded" "$(calls 'docker build')" 0
is "update: https only" "$(calls "--proto =https --proto-redir =https .*https://github.com/synergeticsai/agentregistry-node/archive/refs/tags/v0.4.0.tar.gz")" 1
left "update"

echo - > "$S/latest"; : > "$S/calls"
run ./update.sh
is "current: exit code" "$RC" 0; has "current: says it" "the newest version"; is "current: nothing is restarted" "$(calls 'up -d')" 0
echo 0.4.0 > "$S/latest"; run ./update.sh; is "same version: exit code" "$RC" 0; has "same version: says it" "already runs 0.4.0"

fresh 0.3.0 0.4.0; release 0.4.0; echo 0.4.0 > "$S/broken"
run ./update.sh
is "bad health: exit code" "$RC" 1
has "bad health: says it plainly" "The update to 0.4.0 failed. Your node runs 0.3.0 again"
unchanged "bad health" 0.3.0
gone "bad health: a file only the new version had" only-in-0.4.0
left "bad health"
: > "$S/calls"; run ./update.sh
is "bad health: not tried again by itself" "$RC $(calls 'up -d')" "1 0"; has "bad health: says how to try again" "./update.sh --to 0.4.0"
: > "$S/broken"; run ./update.sh --to 0.4.0
is "bad health: --to tries again" "$RC $(cat "$S/running")" "0 0.4.0"; gone "bad health: and clears the mark" .update-failed

fresh 0.3.0 0.4.0; release 0.4.0; echo 0.4.0 > "$S/upfails"
run ./update.sh
is "start fails: exit code" "$RC" 1; unchanged "start fails" 0.3.0; left "start fails"

fresh 0.3.0 0.4.0; release 0.4.0 0.3.9
run ./update.sh
is "wrong version inside: exit code" "$RC" 1; has "wrong version inside: says it" 'holds version "0.3.9", not 0.4.0'
unchanged "wrong version inside" 0.3.0; is "wrong version inside: nothing is restarted" "$(calls 'up -d')" 0; left "wrong version inside"

fresh 0.3.0 0.4.0
run ./update.sh
is "no such release: exit code" "$RC" 1; has "no such release: says it" "could not be downloaded"; unchanged "no such release" 0.3.0; left "no such release"

fresh 0.3.0 0.4.0; release 0.4.0; touch "$S/nopull"
run ./update.sh
is "no ready-made image: it is built, then started" "$RC $(calls 'docker build -t ghcr.io/synergeticsai/agentregistry-node:0.4.0') $(cat "$S/running")" "0 1 0.4.0"
fresh 0.3.0 0.4.0; release 0.4.0; touch "$S/nopull" "$S/nobuild"
run ./update.sh
is "no image at all: exit code" "$RC" 1; unchanged "no image at all" 0.3.0; is "no image at all: nothing is restarted" "$(calls 'up -d')" 0

fresh 0.3.0 0.4.0; release 0.4.0; echo "NODE_VERSION=0.3.0" >> .env
run ./update.sh
is "pinned: exit code" "$RC" 0; has "pinned: says it" "NODE_VERSION=0.3.0 in .env pins the version"; unchanged "pinned" 0.3.0
is "pinned: nothing is downloaded" "$(calls refs/tags)" 0
sed -i.x 's/^NODE_VERSION=.*/NODE_VERSION="0.4.0"/' .env && rm -f .env.x; sed -i.x 's/"//g' .env && rm -f .env.x
run ./update.sh; is "pinned to the wanted version: updated" "$RC $(cat "$S/running")" "0 0.4.0"

fresh 0.3.0 0.4.0; release 0.4.0
run ./update.sh --check
is "check: exit code" "$RC" 0; has "check: says it" "Version 0.4.0 is out; your node runs 0.3.0"; unchanged "check" 0.3.0; is "check: nothing is downloaded" "$(calls refs/tags)" 0

for v in '0.4.0;reboot' '../../x' 'v0.4.0' '0.4' '0.4.0-rc.1' '00.4.0' '9999999.0.0'; do
  fresh 0.3.0 "$v"; run ./update.sh; is "a wanted version of \"$v\" is refused" "$RC $(calls refs/tags)" "1 0"
  run ./update.sh --to "$v"; is "--to \"$v\" is refused" "$RC" 1
done
fresh 0.10.0 0.9.0; run ./update.sh; is "never to an older version" "$RC $(calls refs/tags)" "1 0"
fresh 0.9.0 0.10.0; release 0.10.0; run ./update.sh; is "0.10.0 is newer than 0.9.0" "$RC $(cat "$S/running")" "0 0.10.0"

fresh 0.3.0 0.4.0; release 0.4.0; : > "$S/running"
run ./update.sh; is "node down: exit code" "$RC" 1; has "node down: says what to do" "./update.sh --to <version>"
run ./update.sh --to 0.4.0; is "node down: --to updates it" "$RC $(cat "$S/running")" "0 0.4.0"

fresh 0.3.0 0.4.0; release 0.4.0; touch "$S/slow"
./update.sh > "$W/first" 2>&1 & first=$!
sleep 1.5; run ./update.sh
is "two at once: the second one stops" "$RC" 1; has "two at once: says it" "Another update is running"
wait "$first"; is "two at once: the first one finishes" "$? $(cat "$S/running")" "0 0.4.0"; left "two at once"

fresh 0.3.0 0.4.0; release 0.4.0; echo 0.4.0 > "$S/broken"
AR_UPDATE_WAIT=60 ./update.sh > "$W/out" 2>&1 & p=$!
i=0; while [ "$(cat "$S/running")" != 0.4.0 ] && [ $i -lt 20 ]; do sleep 1; i=$((i + 1)); done
kill -TERM "$p"; wait "$p"; RC=$?
is "stopped while it waits: exit code" "$RC" 130; unchanged "stopped while it waits" 0.3.0; left "stopped while it waits"

fresh 0.3.0 0.4.0; release 0.4.0; mkdir -p .previous/files/apps
echo 0.3.0 > .previous/files/apps/marker; echo half > apps/marker; echo junk > junk
printf 'old apps\nnew junk\nold Caddyfile\n' > .previous/list; : > .previous/open; echo - > "$S/latest"
run ./update.sh
has "cut off by a restart: says it" "earlier update was cut off"; unchanged "cut off by a restart" 0.3.0; gone "cut off by a restart: its new file" junk; left "cut off by a restart"

# the real question to /health, asked by a real node
if command -v node >/dev/null 2>&1; then
  js="$(sed -n 's/^HEALTH_JS="\(.*\)"$/\1/p' "$ROOT/update.sh" | sed 's/8443/18443/')"
  ask() { node -e "const s=require('http').createServer((q,r)=>r.end(process.argv[1])).listen(18443,'127.0.0.1',async()=>{await eval(process.argv[2]);s.close();s.closeAllConnections()})" "$1" "$js"; }
  : > "$W/out"
  is "health: no update" "$(ask '{"version":"0.3.0","update":null,"upgradeRequired":null}')" "0.3.0 -"
  is "health: an update" "$(ask '{"version":"0.3.0","update":{"latest":"0.4.0"},"upgradeRequired":null}')" "0.3.0 0.4.0"
  is "health: refused by the network" "$(ask '{"version":"0.3.0","update":null,"upgradeRequired":{"minVersion":"0.5.0"}}')" "0.3.0 0.5.0"
fi

# ---------------------------------------------------------------- install.sh: automatic updates
export AR_SYSTEMD_DIR="$W/units"
T="$AR_SYSTEMD_DIR/agentregistry-node-update.timer"; V="$AR_SYSTEMD_DIR/agentregistry-node-update.service"
rm -rf "$AR_SYSTEMD_DIR"; mkdir -p "$AR_SYSTEMD_DIR"
fresh 0.3.0 -
run ./install.sh
is "install: exit code" "$RC" 0; has "install: off unless asked for" "./install.sh --auto-update"; gone "install: no timer" "$T"
run ./install.sh --auto-update
is "auto-update: exit code" "$RC" 0; has "auto-update: says it" "Automatic updates are on"
there "auto-update: a timer" "$T"
is "auto-update: a random delay of hours" "$(grep -c '^RandomizedDelaySec=8h$' "$T") $(grep -c '^OnCalendar=daily$' "$T")" "1 1"
is "auto-update: it runs this folder's script" "$(grep '^ExecStart=' "$V")" "ExecStart=/bin/sh $W/node/update.sh"
is "auto-update: as this user" "$(grep '^User=' "$V")" "User=$(id -un)"
is "auto-update: the timer is started" "$(calls 'enable --now agentregistry-node-update.timer')" 1
run ./install.sh
is "rerun without a flag: exit code" "$RC" 0; there "rerun without a flag: the choice stays" "$T"; has "rerun without a flag: says it" "Automatic updates stay on"
run ./install.sh --no-auto-update
is "no-auto-update: exit code" "$RC" 0; gone "no-auto-update: no timer" "$T"; gone "no-auto-update: no service" "$V"; is "no-auto-update: the timer is stopped" "$(calls 'disable --now')" 1
run ./install.sh; gone "rerun without a flag: stays off" "$T"

rm -f "$S/systemd"; echo "5 5 * * * /home/me/own-job" > "$S/crontab"
run ./install.sh --auto-update
is "cron: exit code" "$RC" 0
is "cron: one line, at a time of its own" "$(grep -Ec '^[0-5]?[0-9] [0-7] \* \* \* cd /[^ ]* && /bin/sh ./update.sh >>update.log 2>&1 # agentregistry-node automatic updates$' "$S/crontab")" 1
run ./install.sh --auto-update; run ./install.sh
is "cron: a rerun adds no second one" "$(grep -c agentregistry "$S/crontab")" 1; has "cron: a rerun keeps it" "stay on"
run ./install.sh --no-auto-update
is "cron: off again, your own lines stay" "$(cat "$S/crontab")" "5 5 * * * /home/me/own-job"

touch "$S/nocron"
run ./install.sh --auto-update
is "neither works: the install succeeds" "$RC" 0; has "neither works: says so" "Automatic updates could not be turned on"; has "neither works: the node runs" "Your node is running."
touch "$S/systemd"; mkdir -p "$W/with space"; cp -R "$W/node/." "$W/with space/"; cd "$W/with space" || exit 1
run ./install.sh --auto-update
is "a folder with a space: the install succeeds" "$RC" 0; has "a folder with a space: says why" "a space or a special character"; gone "a folder with a space: no timer" "$T"

printf '\n%s passed, %s failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
