#!/usr/bin/env bash
# keisi-deploy <app> <new-binary> — receive a built static binary and make it live.
#
# Runs as root on a keisi app box (invoked over ssh: `sudo keisi-deploy <app> /tmp/<app>.bin`).
# The on-box contract (shared by the NixOS `app@` unit and Caddy):
#   /opt/apps/<app>/releases/<ts>/<app>   timestamped releases
#   /opt/apps/<app>/current               symlink → the live release
#   /var/lib/apps/<app>/<app>.db          SQLite DB (+ backups/)
#   PostgreSQL database <app>             instead, for apps listed in
#                                         services.keisi.postgres.databases
#   /run/apps/<app>/app.sock              the unix socket Caddy proxies to
#   /etc/apps/<app>.env                   optional secrets (EnvironmentFile)
#   systemd unit: app@<app>.service       templated, one per app
#
# Mirrors the legacy deploy.sh guarantees: pre-swap online backup, atomic
# symlink flip, health-gate over the socket, automatic rollback, prune.
#
# No deploy without a backup. It refuses, with nothing deployed and the old
# version never stopped, when the app's data cannot be copied first (the
# SQLite backup or the pg_dump fails, or whether there is a database cannot
# be found out), and, for an app with services.keisi.backupCheck.<app>
# .requireForDeploy, when its off-site copy is not proven to be good
# (modules/backup-check.nix). An app with no database yet still deploys.
# `sudo keisi-deploy-without-backup <app>` lets one deploy past.
#
#   exit 0    live and healthy
#   exit 74   refused: no backup; nothing deployed, the old version never stopped
#   exit 1    anything else; after the swap, the previous release is put back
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

# This layout, releases/<YYYYmmdd-HHMMSS>/<app>, is what release_pat in
# keisi-ship-state.sh matches (keisi-ship's live record): change both together.
ts="$(date +%Y%m%d-%H%M%S)"
# A name of its own, never that of a release made this same second: a refused
# deploy removes its release again.
while [ -e "$base/releases/$ts" ]; do
  sleep 1
  ts="$(date +%Y%m%d-%H%M%S)"
done
rel="$base/releases/$ts"
say "installing $src as release $ts"
quiet install -d "$rel"
quiet install -m0755 "$src" "$rel/$app"

@backupState@

# keisi-deploy-without-backup (root, by hand) left a marker: one deploy of
# this app, within the hour, may go ahead without a backup, and this is it.
# The marker is taken away now, whether this deploy turns out to need it or
# not, so it cannot be waiting for a later one nobody had in mind; of two
# deploys at once only one can remove it. What can be backed up still is.
without_backup=''
marker="/run/keisi-deploy-without-backup/$app"
if [ -e "$marker" ]; then
  asked="$(stat -c %Y -- "$marker" 2>/dev/null || echo 0)"
  age="$(($(date +%s) - asked))"
  if ! quiet rm -- "$marker"; then
    say "could not take $marker away, so it does not count"
  elif [ "$age" -ge 0 ] && [ "$age" -le 3600 ]; then
    without_backup=1
    say "WARNING keisi-deploy-without-backup was run for $app: this one deploy goes ahead even without a backup (the next one will not)"
  else
    say "keisi-deploy-without-backup was run for $app more than an hour ago: it no longer counts"
  fi
fi

# no_backup <why> <what to do>: refuse the deploy, before anything was
# swapped; or, with the marker, warn and return. The binary at $src stays, so
# that the same command can be run again.
no_backup() {
  if [ -n "$without_backup" ]; then
    say "WARNING $1: deploying WITHOUT a backup, as asked with keisi-deploy-without-backup"
    return 0
  fi
  quiet rm -rf -- "$rel" || true
  say "REFUSED, no backup: $1. Nothing was deployed; the version that was live still is, and was not stopped."
  say "To fix it: $2. Or, to deploy $app once without a backup: sudo keisi-deploy-without-backup $app, then deploy again within the hour."
  exit 74
}

# as_apps <command…>: run it as the `apps` user, which owns everything under
# /var/lib/apps. The app itself runs as `apps` and can put anything there —
# a symlink in place of the database, of backups/, of a backup's name — so
# root must never open, create, chown or delete anything in that tree: as
# root, any of those would follow the app's symlinks out of its sandbox.
as_apps() {
  setpriv --reuid=apps --regid=apps --clear-groups --inh-caps=-all -- "$@"
}

# Is there a SQLite database to back up? Anything by that name counts (a
# dangling symlink, say: its backup then fails, below). And "no" must be an
# answer, not a directory the app's user cannot open or write: that is how a
# data directory looks that the app has not taken over, after
# services.keisi.perAppUsers was turned on or off or data was put there by
# hand. app@<app> takes it over when it starts, which it only does with a
# release; this one cannot go live first, so without an older release it is
# done by hand.
db=''
if as_apps test -e "$data/$app.db" || as_apps test -L "$data/$app.db"; then
  db=1
elif { [ -e "$data" ] || [ -L "$data" ]; } && ! { as_apps test -x "$data" && as_apps test -w "$data"; }; then
  me="$(as_apps id -un)"
  if [ -e "$base/current" ]; then
    fix="start the app once, which makes $data its own (sudo systemctl restart app@$app), then deploy again"
  else
    fix="give it to the app's user (sudo chown -hR $me:$me $data), then deploy again"
  fi
  no_backup "$data is $(stat -c %U -- "$data" 2>/dev/null || echo "someone else")'s and $me cannot open it, so what is in it cannot be backed up" "$fix"
fi

# Is the off-site copy good? Asked before the snapshot, which should be as
# close to the swap as possible. A proof can also be missing only because
# nobody looked yet (the box was down, the check is new), so the check is run
# once before refusing. It is given five minutes: one that takes longer
# carries on by itself, and the next deploy finds its result.
if [ -n "${backup_required[$app]-}" ]; then
  if [ -n "$db" ]; then
    backup_state "$app"
    if [ "$backup" != ok ] && [ -z "$without_backup" ]; then
      say "the off-site backup of $app is not proven (last: $backup_when); checking it now"
      quiet timeout 300 systemctl start "keisi-backup-check-$app.service" || true
      found=''
      read -r _ found 2>/dev/null <"/run/keisi-backup-check/$app" || true
      say "the check says: ${found:-nothing yet, it is still running or did not start}"
      backup_state "$app"
    fi
    if [ "$backup" = ok ]; then
      say "the off-site backup of $app was proven at $backup_when"
    else
      no_backup "the off-site backup of $app is not proven to be good (last: $backup_when; at most ${backup_max_age[$app]} hours ago is required)" \
        "see what sudo keisi-backup-check $app says (is litestream.service running?), then deploy again"
    fi
  elif [ -e "$backup_dir/$app" ]; then
    no_backup "$data/$app.db is not there, though its off-site backup was proven before" \
      "find out where the database went, and restore it"
  else
    say "$app has no database yet, so there is no off-site backup to ask for"
  fi
fi

# Pre-swap snapshot via the online backup API — NEVER cp a live SQLite file.
# It waits for an app that is writing just then, but not forever: what is at
# that name is the app's to choose.
snapshot=''
if [ -n "$db" ]; then
  say "backing up $data/$app.db"
  if quiet as_apps mkdir -p "$data/backups" &&
    quiet as_apps timeout -k 10 900 sqlite3 -cmd '.timeout 30000' "$data/$app.db" ".backup '$data/backups/$app-$ts.db'"; then
    snapshot=1
    # Prune only after a good backup, so failures never rotate out good ones.
    # shellcheck disable=SC2016 # expanded by the inner shell
    as_apps "$BASH" -c 'ls -1t "$1"/*.db 2>/dev/null | tail -n +"$2" | xargs -r rm -f' \
      prune "$data/backups" "$((keep + 1))" || true
  else
    as_apps rm -f "$data/backups/$app-$ts.db" || true
    no_backup "the backup of $data/$app.db failed (what it said is above; older backups are kept)" \
      "if it says the database is locked, deploy again; otherwise free some disk space, or repair $data/backups or the database, whichever it names"
  fi
fi

# The same pre-swap snapshot for an app whose database is PostgreSQL: such an
# app has no <app>.db, so the block above skips it.
#
# A database named after the app is the box contract (services.keisi.postgres
# .databases). pg_dump's custom format is consistent while the app is writing
# and restores with pg_restore.
#
# The dump runs as `apps`, logging in as the database's owning role through
# the same peer map the app uses — not as the postgres superuser. It sees
# exactly what the app's role owns and nothing else, and it writes its file
# directly, as `apps`, like the SQLite snapshot above: root never opens,
# creates or renames anything under /var/lib/apps/<app>. Only the question
# "does this app have a database?" goes to the superuser, because root has no
# database role of its own and a failed login could not tell "no database"
# from "PostgreSQL is down". Both from /, so neither complains about a
# working directory it cannot read.
as_postgres() { (cd / && runuser -u postgres -- "$@"); }

if command -v pg_dump >/dev/null 2>&1; then
  if dbs="$(as_postgres psql -XAtc 'SELECT datname FROM pg_database' postgres 2>/dev/null)"; then
    if grep -qxF -- "$app" <<<"$dbs"; then
      dump="$data/backups/$app-$ts.dump"
      say "dumping PostgreSQL database $app"
      # Written under another name and renamed only when complete, so a dump
      # that died halfway never sits in backups/ looking like a good one. A
      # dump is the whole database: readable by its owner only (umask 077),
      # not by everything else in the apps group.
      dumped=0
      if quiet as_apps mkdir -p "$data/backups"; then
        # shellcheck disable=SC2016 # expanded by the inner shell
        as_apps "$BASH" -c 'rm -f "$1"/*.dump.partial' clean "$data/backups" || true
        # shellcheck disable=SC2016 # expanded by the inner shell
        if quiet as_apps "$BASH" -c 'cd / && umask 077 &&
            exec pg_dump -Fc -U "$1" -h /run/postgresql -d "$1" -f "$2"' \
          dump "$app" "$dump.partial"; then
          quiet as_apps mv "$dump.partial" "$dump" && dumped=1
        fi
      fi
      if [ "$dumped" = 1 ]; then
        # Prune only after a good dump, so failures never rotate out good ones.
        # shellcheck disable=SC2016 # expanded by the inner shell
        as_apps "$BASH" -c 'ls -1t "$1"/*.dump 2>/dev/null | tail -n +"$2" | xargs -r rm -f' \
          prune "$data/backups" "$((keep + 1))" || true
      else
        as_apps rm -f "$dump.partial" || true
        no_backup "the pg_dump of $app failed (what it said is above; older dumps are kept)" \
          "free some disk space, or repair $data/backups or the database, whichever it names"
      fi
    fi
  elif [ -n "$snapshot" ]; then
    # An app keeps its data in one of the two (the box contract), and this
    # one's SQLite database was just copied.
    say "PostgreSQL did not answer; $app's SQLite database is backed up, so going on"
  else
    # PostgreSQL is installed but did not answer, so whether this app has a
    # database is unknown.
    no_backup "PostgreSQL did not answer, so whether $app has a database there to back up is unknown" \
      "get PostgreSQL running (systemctl status postgresql), then deploy again"
  fi
fi

# From here on this deploy happens.
rm -f "$src" || true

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
