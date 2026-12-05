#!/usr/bin/env bash
# keisi-deploy <app> <new-binary> — receive a built static binary and make it live.
#
# Runs as root on a keisi app box (invoked over ssh: `sudo keisi-deploy <app> /tmp/<app>.bin`).
# The on-box contract (shared by the NixOS `app@` unit and Caddy):
#   /opt/apps/<app>/releases/<ts>/<app>   timestamped releases
#   /opt/apps/<app>/current               symlink → the live release
#   /var/lib/apps/<app>/<app>.db          SQLite DB (+ backups/)
#   /run/apps/<app>/app.sock              the unix socket Caddy proxies to
#   /etc/apps/<app>.env                   optional secrets (EnvironmentFile)
#   systemd unit: app@<app>.service       templated, one per app
#
# Mirrors the legacy deploy.sh guarantees: pre-swap online backup, atomic
# symlink flip, health-gate over the socket, automatic rollback, prune.
#
# Finishes even if whoever started it goes away. keisi-ship runs it in its own
# unit (`systemd-run --wait --pipe`), so a dropped ssh connection or a Ctrl-C
# on the Mac leaves stdout/stderr pointing at a dead pipe, and a direct
# `ssh … sudo keisi-deploy` can also see SIGHUP. So: SIGPIPE and SIGHUP are
# ignored, nothing written to the caller can fail a step (command output is
# captured, then passed on), and every step also goes to the journal:
#   journalctl -t keisi-deploy
set -euo pipefail
trap '' PIPE HUP

app="${1:?usage: keisi-deploy <app> <new-binary>}"
src="${2:?usage: keisi-deploy <app> <new-binary>}"
keep="${KEEP_RELEASES:-5}"

# say <message>: to the journal, and to the caller if it is still there.
say() {
  logger -t keisi-deploy -- "$app: $*" 2>/dev/null || true
  printf 'keisi-deploy: %s\n' "$*" >&2 2>/dev/null || true
}

# quiet <command…>: run it with its output captured, then say that output.
# Returns the command's status.
quiet() {
  local out rc=0
  out="$("$@" 2>&1)" || rc=$?
  [ -z "$out" ] || say "$out"
  return "$rc"
}

base="/opt/apps/$app"
data="/var/lib/apps/$app"
sock="/run/apps/$app/app.sock"

[ -f "$src" ] || { say "no binary at $src"; exit 1; }

ts="$(date +%Y%m%d-%H%M%S)"
rel="$base/releases/$ts"
say "installing $src as release $ts"
quiet install -d "$rel"
quiet install -m0755 "$src" "$rel/$app"
rm -f "$src" || true

# as_apps <command…>: run it as the `apps` user, which owns everything under
# /var/lib/apps. The app itself runs as `apps` and can put anything there —
# a symlink in place of the database, of backups/, of a backup's name — so
# root must never open, create, chown or delete anything in that tree: as
# root, any of those would follow the app's symlinks out of its sandbox.
as_apps() {
  setpriv --reuid=apps --regid=apps --clear-groups --inh-caps=-all -- "$@"
}

# Pre-swap snapshot via the online backup API — NEVER cp a live SQLite file.
if as_apps test -f "$data/$app.db"; then
  say "backing up $data/$app.db"
  if quiet as_apps mkdir -p "$data/backups" &&
    quiet as_apps sqlite3 "$data/$app.db" ".backup '$data/backups/$app-$ts.db'"; then
    # Prune only after a good backup, so failures never rotate out good ones.
    # shellcheck disable=SC2016 # expanded by the inner shell
    as_apps "$BASH" -c 'ls -1t "$1"/*.db 2>/dev/null | tail -n +"$2" | xargs -r rm -f' \
      prune "$data/backups" "$((keep + 1))" || true
  else
    as_apps rm -f "$data/backups/$app-$ts.db" || true
    say "WARNING backup failed (partial file removed, older backups kept); continuing"
  fi
fi

prev="$(readlink "$base/current" 2>/dev/null || true)"
quiet ln -sfn "$rel/$app" "$base/current"
say "current -> $rel/$app (was: ${prev:-none})"

rollback() {
  say "$1 — rolling back"
  if [ -n "$prev" ]; then
    quiet ln -sfn "$prev" "$base/current"
    say "current -> $prev"
    # A crash-looping bad release trips systemd's start-rate limit within
    # seconds (Restart=always); without reset-failed the restart below would
    # be refused ("start request repeated too quickly") and the app stays down.
    systemctl reset-failed "app@$app" >/dev/null 2>&1 || true
    quiet systemctl restart "app@$app" || true
    # Confirm the rollback actually came back up.
    for _ in $(seq 1 20); do
      if curl -sf --unix-socket "$sock" http://localhost/healthz >/dev/null 2>&1; then
        say "rollback healthy (previous release restored)"
        exit 1
      fi
      sleep 1
    done
    say "WARNING rollback did NOT come healthy — check journalctl -u app@$app"
  else
    say "no previous release to roll back to; app@$app is down"
  fi
  exit 1
}

systemctl reset-failed "app@$app" >/dev/null 2>&1 || true
say "restarting app@$app"
# The unit's ExecStartPost already health-gates; a failed start returns non-zero.
quiet systemctl restart "app@$app" || rollback "restart/health failed"

# Belt-and-suspenders: confirm /healthz over the socket ourselves.
ok=""
for _ in $(seq 1 20); do
  if curl -sf --unix-socket "$sock" http://localhost/healthz >/dev/null 2>&1; then ok=1; break; fi
  sleep 1
done
[ -n "$ok" ] || rollback "healthz never came up"
say "healthy"

# Prune old releases.
# shellcheck disable=SC2012
ls -1dt "$base/releases"/*/ 2>/dev/null | tail -n +"$((keep + 1))" | xargs -r rm -rf

say "$app live @ $ts"
