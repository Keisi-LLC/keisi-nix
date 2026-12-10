#!/usr/bin/env bash
# keisi-stage-load <app> <sha256>   (the database on stdin)
# keisi-stage-reset <app>
# keisi-stage-expire                (run by keisi-stage-expire.timer)
#
# A production copy of a staging app's SQLite database, on a staging box
# only (keisi-nix modules/staging-copy.nix). Run as root: the operator runs
#
#   ssh deploy@<staging box> sudo keisi-stage-load <app> <sha256> < <app>.db
#
# from keisi-infra tools/keisi-stage-copy, which makes the copy on the
# production box and computes the SHA-256.
#
# keisi-stage-load:
#   1. <app> must be one of keisi.stagingCopy.apps (fixed when the box is
#      built), deployed (a live binary under /opt/apps/<app> that provides
#      `staging-scrub`), and flagged APP_STAGING=1 (its env file or its
#      unit). Checked before anything is read.
#   2. Reads stdin, up to maxBytes, into a fresh root-only directory under
#      /var/lib/keisi-stage and checks the SHA-256.
#   3. PRAGMA integrity_check on it (read-only, -safe).
#   4. Writes the marker /var/lib/keisi-staging/prodcopy-<app> ("loaded=" and
#      "expires=" lines). While it exists, Caddy refuses Forge for that app.
#   5. Masks app@<app> for now (--runtime) and stops it, so nothing (a deploy,
#      a secret's restartUnits) can start it until step 8.
#   6. Runs `<live binary> staging-scrub <copy>` as `apps` in a transient unit
#      with no network and only the copy writable, in the app's own
#      configuration (see "The scrub's environment" below). The copy stays in
#      the root-only directory (bound into the unit), out of reach of every
#      other app, which all run as `apps` too. The scrub counts only if it
#      exits 0 AND its last line on stdout is exactly `staging-scrub: ok`.
#      Then VACUUMs it, so the deleted rows are not left in free pages.
#   7. Copies it, as `apps`, into /var/lib/apps/<app>/ and renames it to
#      <app>.db, keeping the previous database (and its -wal/-shm) in
#      stage-previous/ for this one load.
#   8. Unmasks and starts app@<app>, and waits for /healthz, as keisi-deploy
#      does.
#
#   On a failure before 7 the copy is deleted and the app is started again on
#   its previous database. On a failure at 8 the app is stopped, the copy is
#   deleted and the previous database is put back. The app never runs on a
#   copy that staging-scrub has not acknowledged: the unscrubbed copy never
#   leaves the root-only directory.
#
# The scrub's environment. The contract (each app's `staging-scrub`):
#   (a) it refuses unless APP_STAGING=1 is in its environment;
#   (b) it migrates the database to the binary's schema first, then scrubs;
#   (c) on success its last line on stdout is exactly `staging-scrub: ok`.
# Migrating may need the app's normal configuration, so staging-scrub (and
# staging-seed) run with what app@<app> runs with, and nothing more:
#   - EnvironmentFile=-/etc/apps/<app>.env, as on app@<app>. systemd reads it
#     as root when the unit starts, so the file stays root-only; its contents
#     are never on a command line, in this script, or in `systemctl show`
#     (which shows only the path). The process that receives them is the
#     app's own live binary, which gets the same file every time it runs as
#     app@<app>, here with no network at all.
#   - APP_ENV (services.keisi.env) and APP_TRUSTED_PROXY, as on app@<app>
#     (the env file may override them, as it may there).
#   - APP_STAGING=1, APP_DB (the copy) and APP_ADDR (a socket path inside
#     the sandbox), set on the command line through env(1), so neither the
#     env file nor anything else can change them: APP_STAGING=1 must be what
#     the scrub sees, and APP_DB must not point at the live database.
# /var/lib/apps, /run/apps and /etc/apps are hidden from the unit: the scrub
# needs none of them, and every app shares the `apps` user.
#
# keisi-stage-reset: makes a seed first (`<live binary> staging-seed`, in a
# root-only directory as for the scrub), then masks and stops the app,
# deletes everything under /var/lib/apps/<app> (the copy, -wal/-shm,
# stage-previous/, backups/, uploads: whatever the app or keisi-deploy wrote
# there), puts the seed in place, removes the marker, starts the app. With no
# production copy loaded and no seed to be had, it changes nothing. With a
# production copy loaded, the copy goes even when there is no seed: the app is
# then left stopped.
#
# keisi-stage-expire: keisi-stage-reset for every marker whose expiry has
# passed (or cannot be read), checked again once the app's lock is held.
#
# Exit status:
#   0    done
#   2    refused (arguments, app, preconditions); nothing read, nothing changed
#   75   a load or reset of this app (or a keisi-ship deploy of it) is under
#        way; nothing changed
#   97   the upload is damaged, empty, too large, or not a sound database;
#        nothing changed
#   1    failed; the output says what state the app is in
#
# Like keisi-deploy, it ignores SIGHUP, SIGPIPE (and SIGINT), so a dropped ssh
# connection cannot stop it half-way, and every step also goes to the
# journal: journalctl -t keisi-stage
#
# Nothing under /var/lib/apps is opened, created, moved or deleted as root:
# the apps own that tree and could leave symlinks there. That is all done as
# `apps` (setpriv), as keisi-deploy does.
#
# The values below are filled in by keisi-stage.nix.
mode=@mode@
apps=(@apps@)
max_bytes=@maxBytes@
app_env=@appEnv@
expiry_secs=@expirySecs@
scrub_timeout=@scrubTimeout@
state_dir=@stateDir@
marker_dir=@markerDir@
ship_lock_dir=@shipLockDir@
mailpit_purge=@mailpitPurge@

trap '' PIPE HUP INT
umask 077
# Run from /, not the caller's directory: commands run as `apps` (as_apps)
# inherit it, and over ssh it is the deploy user's home, which apps cannot
# enter. find then exits non-zero after doing its work ("Failed to restore
# initial working directory"), and a reset stopped with the app down.
cd / || exit 1
LC_ALL=C
export LC_ALL

app=''
me=keisi-stage-$mode
# Inside the transient units: where the work directory is bound.
inner=/tmp/keisi-stage

# say <message>: to the journal, and to the caller if it is still there.
say() {
  logger -t keisi-stage -- "$me${app:+ $app}: $*" 2>/dev/null || true
  printf '%s: %s\n' "$me" "$*" >&2 2>/dev/null || true
}

# quiet <command…>: run it with its output captured, then say that output.
quiet() {
  local out rc=0
  out=$("$@" 2>&1) || rc=$?
  [ -z "$out" ] || say "${out:0:4000}"
  return "$rc"
}

refuse() { say "refused: $1"; exit 2; }
busy() { say "$1; nothing changed"; exit 75; }
damaged() { say "$1; nothing loaded"; exit 97; }

as_apps() {
  setpriv --reuid=apps --regid=apps --clear-groups --inh-caps=-all -- "$@"
}

# check_app <name>: sets app and the paths that go with it, or refuses.
check_app() {
  [[ $1 =~ ^[a-z][a-z0-9-]{0,31}$ ]] || refuse "bad app name"
  local a known=''
  for a in "${apps[@]}"; do
    if [ "$a" = "$1" ]; then known=1; fi
  done
  [ -n "$known" ] || refuse "$1 is not a staging app on this box (keisi.stagingCopy.apps: ${apps[*]})"
  app=$1
  data=/var/lib/apps/$app
  db=$data/$app.db
  sock=/run/apps/$app/app.sock
  marker=$marker_dir/prodcopy-$app
  aside=$data/stage-previous
}

# root_dir <dir>: a real directory, owned by root, writable only by root.
root_dir() {
  [ -d "$1" ] && [ ! -L "$1" ] || return 1
  local st
  st=$(stat -c '%u %a' -- "$1") || return 1
  [ "${st%% *}" = 0 ] && (((8#${st#* } & 8#022) == 0))
}

# live_binary: prints the release binary /opt/apps/<app>/current points at.
# /opt/apps is root's (apps.nix tmpfiles; keisi-deploy installs as root).
live_binary() {
  local t st
  t=$(readlink -e -- "/opt/apps/$app/current") || return 1
  case $t in "/opt/apps/$app/releases/"*"/$app") ;; *) return 1 ;; esac
  [ -f "$t" ] && [ -x "$t" ] || return 1
  st=$(stat -c '%u %a' -- "$t") || return 1
  [ "${st%% *}" = 0 ] && (((8#${st#* } & 8#022) == 0)) || return 1
  printf '%s\n' "$t"
}

# provides <binary> <subcommand>: the binary contains the subcommand's name.
# A positive check, so that an older binary that ignores its arguments (and
# exits 0, or starts serving) is never taken for one that scrubbed.
provides() {
  grep -a -q -F -e "$2" -- "$1"
}

# staging_flagged: app@<app> runs with APP_STAGING=1. An APP_STAGING line in
# /etc/apps/<app>.env wins over the unit's own Environment= (as in systemd),
# so if the file has any, EVERY one must be exactly APP_STAGING=1 (or "1" or
# '1'), with nothing that systemd would read differently: spaces around the
# name or `=`, an empty value, or a line continued with a trailing backslash
# anywhere in the file all count as not flagged. Without one, the unit's.
staging_flagged() {
  local f=/etc/apps/$app.env line w env seen='' cont=''
  if [ -f "$f" ]; then
    while IFS= read -r line || [ -n "$line" ]; do
      case $line in *\\) cont=1 ;; esac
      if [[ $line =~ ^[[:space:]]*APP_STAGING[[:space:]]*= ]]; then
        seen=1
        case $line in APP_STAGING=1 | 'APP_STAGING="1"' | "APP_STAGING='1'") ;; *) return 1 ;; esac
      fi
    done <"$f"
  fi
  [ -z "$cont" ] || return 1
  [ -z "$seen" ] || return 0
  env=$(systemctl show --property=Environment --value "app@$app.service" 2>/dev/null) || return 1
  for w in $env; do
    [ "$w" != APP_STAGING=1 ] || return 0
  done
  return 1
}

# preconditions [any]: root, the two directories, and (unless "any": a
# production copy is loaded, so it must be possible to take it away) the
# APP_STAGING flag, since a reset deletes everything under /var/lib/apps/<app>.
preconditions() {
  [ "$(id -u)" = 0 ] || refuse "run as root (sudo $me …)"
  root_dir "$state_dir" || refuse "$state_dir is missing or not root's alone"
  root_dir "$marker_dir" ||
    refuse "$marker_dir is missing or not root's alone, so Caddy cannot be refusing Forge for staging apps"
  [ "${1-}" = any ] || staging_flagged ||
    refuse "$app is not flagged APP_STAGING=1 (in /etc/apps/$app.env or on app@$app); not touching its data"
}

# lock: one load or reset per app at a time, and no keisi-ship deploy of it
# meanwhile (keisi-ship-deploy takes the same lock).
lock() {
  exec 8>"$state_dir/$app.lock" || busy "cannot open the lock for $app"
  flock -n 8 || busy "a load or reset of $app is already under way on this box"
  if [ -n "$ship_lock_dir" ] && [ -d "$ship_lock_dir" ]; then
    exec 9>"$ship_lock_dir/$app.lock" || busy "cannot open the deploy lock for $app"
    flock -n 9 || busy "a keisi-ship deploy of $app is under way on this box"
  fi
}

# Leftovers of a load or reset that was killed (a reboot, say). With the lock.
clean_leftovers() {
  rm -rf -- "$state_dir/load-$app".* "$state_dir/reset-$app".* || true
  if as_apps test -d "$data"; then
    # shellcheck disable=SC2016 # expanded by the inner shell
    as_apps "$BASH" -c 'rm -rf -- "$1"/.stage-incoming.*' clean "$data" || true
  fi
}

# workdir <kind>: a fresh root-only directory with an apps-owned w/ inside.
# Nothing running as apps can reach w/ (its parent is root's, 0700) except
# the transient unit it is bound into.
workdir() {
  local d
  d=$(mktemp -d "$state_dir/$1-$app.XXXXXXXXXX") || return 1
  install -d -o apps -g apps -m 0700 -- "$d/w" || return 1
  printf '%s\n' "$d"
}

# sandboxed <name> <work dir> [-p <property>…] -- <command…>: run it as apps
# in a transient unit with no network, a read-only system, the work dir's w/
# bound at $inner (and nothing else writable), /var/lib/apps, /run/apps and
# /etc/apps hidden, for at most scrub_timeout seconds. Its exit status comes
# back; its stdout and stderr are this script's.
sandboxed() {
  local name=$1 dir=$2
  shift 2
  local props=()
  while [ "$#" -gt 0 ] && [ "$1" != -- ]; do
    props+=("$1")
    shift
  done
  shift
  systemd-run --wait --pipe --collect --quiet --service-type=exec \
    --unit="keisi-stage-$name-$app" \
    -p User=apps -p Group=apps -p UMask=0077 \
    -p PrivateTmp=yes -p BindPaths="$dir/w:$inner" -p WorkingDirectory="$inner" \
    -p InaccessiblePaths="-/var/lib/apps -/run/apps -/etc/apps" \
    "${props[@]}" \
    -p PrivateNetwork=yes -p RestrictAddressFamilies=AF_UNIX \
    -p ProtectSystem=strict -p ProtectHome=yes -p PrivateDevices=yes \
    -p NoNewPrivileges=yes -p CapabilityBoundingSet= -p SystemCallFilter=@system-service \
    -p MemoryDenyWriteExecute=yes -p LockPersonality=yes -p RestrictNamespaces=yes \
    -p ProtectKernelTunables=yes -p ProtectKernelModules=yes -p ProtectControlGroups=yes \
    -p RuntimeMaxSec="$scrub_timeout" \
    -- "$@" </dev/null
}

# settle <work dir> <sql…>: sqlite3 on w/<app>.db in the sandbox. Prints its
# output.
settle() {
  local dir=$1
  shift
  sandboxed sqlite "$dir" -- "$(command -v sqlite3)" -batch -bail "$inner/$app.db" "$@" 2>&1
}

# app_run <work dir> <subcommand>: `<live binary> <subcommand> <copy>` in the
# sandbox, with the app's own configuration (see "The scrub's environment"
# at the top). Uses $bin.
app_run() {
  local dir=$1 sub=$2
  sandboxed "${sub#staging-}" "$dir" \
    -p EnvironmentFile="-/etc/apps/$app.env" \
    -p Environment="APP_ENV=$app_env APP_TRUSTED_PROXY=true" \
    -- "$(command -v env)" APP_STAGING=1 APP_DB="$inner/$app.db" APP_ADDR="$inner/app.sock" \
    "$bin" "$sub" "$inner/$app.db"
}

# regular_db <work dir>: w/<app>.db is a regular file and not a symlink, as
# the sandbox sees it. Root itself never opens, stats or reads anything in
# w/ once the app's code has run there (staging-scrub, staging-seed): the
# app could have left a symlink that means one thing in the sandbox (whose
# working directory is w/) and another to root. Nothing of the app's runs
# meanwhile: systemd-run --wait returns once the unit has stopped, and
# stopping it kills every process left in its cgroup.
regular_db() {
  # shellcheck disable=SC2016 # expanded by the inner shell
  sandboxed check "$1" -- "$BASH" -c '[ -f "$1" ] && [ ! -L "$1" ]' check "$inner/$app.db"
}

# scrubbed <work dir>: staging-scrub on w/<app>.db. True only if it exits 0
# and the last line it writes to stdout is exactly `staging-scrub: ok`
# (compared byte for byte, so a NUL or CR fails it). Each stream is kept to
# its first MiB (more fails the ack: it is then not the last line). Says
# what it wrote (the last 4000 bytes of each).
scrubbed() {
  local dir=$1 rc=0 out err cap=1048576
  # stderr through one head, stdout through the other; both have finished
  # when the pipeline returns. pipefail: the scrub's own status comes back.
  if { app_run "$dir" staging-scrub 2>&1 1>&3 3>&- | head -c "$cap" >"$dir/scrub.err"; } 3>&1 |
    head -c "$cap" >"$dir/scrub.out"; then
    rc=0
  else
    rc=$?
  fi
  err=$(tail -c 4000 -- "$dir/scrub.err" 2>/dev/null | tr -d '\000') || err=''
  out=$(tail -c 4000 -- "$dir/scrub.out" 2>/dev/null | tr -d '\000') || out=''
  [ -z "$err" ] || say "staging-scrub stderr: $err"
  [ -z "$out" ] || say "staging-scrub stdout: $out"
  if [ "$rc" -ne 0 ]; then
    say "staging-scrub exited with status $rc"
    return 1
  fi
  if ! cmp -s <(tail -n 1 -- "$dir/scrub.out") <(printf 'staging-scrub: ok\n') &&
    ! cmp -s <(tail -n 1 -- "$dir/scrub.out") <(printf 'staging-scrub: ok'); then
    say "staging-scrub exited 0, but its last line on stdout is not 'staging-scrub: ok', so it did not acknowledge a scrub"
    return 1
  fi
}

masked=''
mask_app() {
  quiet systemctl mask --runtime "app@$app.service" && masked=1
}
unmask_app() {
  if [ -n "$masked" ]; then
    quiet systemctl unmask --runtime "app@$app.service" && masked=''
  fi
}

stop_app() {
  quiet systemctl stop "app@$app.service" || return 1
  local st
  st=$(systemctl show --property=ActiveState --value "app@$app.service") || return 1
  case $st in inactive | failed) return 0 ;; esac
  say "app@$app is $st after stop"
  return 1
}

# start_healthy: as keisi-deploy does: the unit's ExecStartPost health gate,
# then /healthz over the socket ourselves.
start_healthy() {
  unmask_app || return 1
  systemctl reset-failed "app@$app.service" >/dev/null 2>&1 || true
  quiet systemctl start "app@$app.service" || return 1
  local _
  for _ in $(seq 1 20); do
    if curl -sf --unix-socket "$sock" http://localhost/healthz >/dev/null 2>&1; then return 0; fi
    sleep 1
  done
  return 1
}

iso() { date -u -d "@$1" +%Y-%m-%dT%H:%M:%SZ; }

write_marker() {
  local now tmp=$marker_dir/.prodcopy-$app.new
  now=$(date -u +%s) || return 1
  printf 'loaded=%s\nexpires=%s\n' "$(iso "$now")" "$(iso "$((now + expiry_secs))")" >"$tmp" &&
    chmod 0644 -- "$tmp" && mv -f -- "$tmp" "$marker"
}

# marker_expiry [file]: the marker's expiry in seconds since the epoch; 0 if
# it cannot be read (so an unreadable marker counts as expired).
marker_expiry() {
  local f=${1:-$marker} line exp=''
  while IFS= read -r line || [ -n "$line" ]; do
    case $line in expires=*) exp=${line#expires=} ;; esac
  done <"$f" 2>/dev/null || true
  [[ $exp =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$ ]] || { echo 0; return; }
  date -u -d "$exp" +%s 2>/dev/null || echo 0
}

# integrity_ok <file>: PRAGMA integrity_check says exactly "ok". The file is
# in a root-only directory; sqlite3 opens it read-only, with -safe (no
# ATTACH, no extensions, no shell) and untrusted schema.
integrity_ok() {
  local out rc=0
  out=$(sqlite3 -batch -bail -readonly -safe -init /dev/null "$1" 'PRAGMA trusted_schema=OFF;' 'PRAGMA integrity_check;' 2>&1) || rc=$?
  if [ "$rc" -ne 0 ] || [ "$out" != ok ]; then
    say "PRAGMA integrity_check: ${out:0:2000}"
    return 1
  fi
}

# incoming <work dir>: copy w/<app>.db, as apps, to a new
# /var/lib/apps/<app>/.stage-incoming.* file; prints its path. The sandbox
# reads the source (a regular file, not a symlink) and root only passes the
# bytes on; apps creates and writes the destination.
incoming() {
  local dir=$1 dest
  if ! as_apps test -d "$data"; then
    as_apps mkdir -m 0750 -- "$data" || return 1
  fi
  if as_apps test -L "$data"; then
    say "$data is a symlink"
    return 1
  fi
  dest=$(as_apps mktemp "$data/.stage-incoming.XXXXXXXXXX") || return 1
  # shellcheck disable=SC2016 # expanded by the inner shells
  if ! sandboxed copy "$dir" -- "$BASH" -c '[ -f "$1" ] && [ ! -L "$1" ] && exec "$2" -- "$1"' \
    copy "$inner/$app.db" "$(type -P cat)" | as_apps "$BASH" -c 'exec cat >"$1"' copy "$dest"; then
    as_apps rm -f -- "$dest" || true
    return 1
  fi
  printf '%s\n' "$dest"
}

# place <incoming file>: as apps, the previous database (and -wal, -shm,
# -journal) into stage-previous/ (replacing the one kept from the load
# before), then the incoming file renamed to <app>.db.
#   0  in place
#   1  not in place; the previous database is where it was
#   2  not in place, and the previous database could not all be put back
place() {
  # shellcheck disable=SC2016 # expanded by the inner shell
  as_apps "$BASH" -c '
    data=$1 app=$2 new=$3 aside=$4 moved=""
    undo() {
      local s rc=1
      for s in $moved; do
        mv -T -- "$aside/$app$s" "$data/$app$s" || rc=2
      done
      exit "$rc"
    }
    { rm -rf -- "$aside" && mkdir -m 0700 -- "$aside"; } || exit 1
    for s in .db .db-wal .db-shm .db-journal; do
      if [ -e "$data/$app$s" ] || [ -L "$data/$app$s" ]; then
        mv -T -- "$data/$app$s" "$aside/$app$s" || undo
        moved="$moved $s"
      fi
    done
    mv -T -- "$new" "$data/$app.db" || undo
  ' place "$data" "$app" "$1" "$aside"
}

# restore_previous: as apps, delete the copy and put stage-previous/ back.
restore_previous() {
  # shellcheck disable=SC2016 # expanded by the inner shell
  as_apps "$BASH" -c '
    data=$1 app=$2 aside=$3 rc=0
    for s in .db .db-wal .db-shm .db-journal; do rm -f -- "$data/$app$s" || rc=1; done
    for s in .db .db-wal .db-shm .db-journal; do
      if [ -e "$aside/$app$s" ] || [ -L "$aside/$app$s" ]; then
        mv -T -- "$aside/$app$s" "$data/$app$s" || rc=1
      fi
    done
    [ "$rc" -ne 0 ] || rmdir -- "$aside"
  ' restore "$data" "$app" "$aside"
}

# mailpit_reminder: after a marker is removed.
mailpit_reminder() {
  if [ -n "$mailpit_purge" ]; then
    say "Mailpit may hold mail the copy sent, and stays closed to Forge until it is emptied: once no production copy is loaded, run systemctl start keisi-mailpit-purge"
  fi
}

# ---- load ----------------------------------------------------------------------

# undo_marker: the marker as it was before this load. Only once no copy from
# this load is left anywhere.
undo_marker() {
  if [ -n "$had_marker" ]; then
    printf '%s\n' "$old_marker" >"$marker.new" && chmod 0644 -- "$marker.new" && mv -f -- "$marker.new" "$marker"
  else
    rm -f -- "$marker"
  fi
}

# abort_before_place <why>: the copy never became <app>.db. Delete it, put
# the marker back as it was, start the app on its previous database.
abort_before_place() {
  say "$1"
  local copy_left=''
  rm -rf -- "$d/w" || copy_left=1
  if [ -n "$inc" ]; then
    as_apps rm -f -- "$inc" || true
    if as_apps test -e "$inc"; then copy_left=1; fi
  fi
  if [ -n "$copy_left" ]; then
    say "WARNING could not delete the copy; the marker stays until keisi-stage-reset $app"
  else
    undo_marker || say "WARNING could not put the marker $marker back as it was"
    mailpit_reminder
  fi
  if start_healthy; then
    say "app@$app is running on its previous database; nothing loaded"
  else
    say "WARNING app@$app did not come back healthy on its previous database (journalctl -u app@$app); nothing loaded"
  fi
  exit 1
}

load() {
  [ "$#" -eq 2 ] || refuse "usage: keisi-stage-load <app> <sha256> < <app>.db"
  check_app "$1"
  local sha=$2
  [[ $sha =~ ^[0-9a-f]{64}$ ]] || refuse "bad sha256"
  preconditions
  local bin
  bin=$(live_binary) || refuse "$app has no live release under /opt/apps/$app (deploy it first)"
  provides "$bin" staging-scrub ||
    refuse "$app's live binary ($bin) does not provide staging-scrub; deploy one that does"

  lock
  clean_leftovers

  # ---- 2. the upload, into a root-only directory; size and SHA-256
  d=$(workdir load) || busy "cannot make a work directory under $state_dir"
  trap 'unmask_app || true; rm -rf -- "$d"' EXIT
  local up=$d/upload.db read_rc=0 size got
  timeout 1800 head -c "$((max_bytes + 1))" >"$up" || read_rc=$?
  [ "$read_rc" -eq 0 ] || damaged "the upload did not complete (status $read_rc)"
  size=$(stat -c %s -- "$up")
  [ "$size" -gt 0 ] || damaged "the upload is empty"
  [ "$size" -le "$max_bytes" ] || damaged "the upload is larger than $max_bytes bytes"
  got=$(sha256sum -- "$up")
  got=${got%% *}
  [ "$got" = "$sha" ] || damaged "the upload does not match SHA-256 $sha"

  # ---- 3. a sound database
  integrity_ok "$up" || damaged "the upload fails PRAGMA integrity_check"
  say "upload verified: $size bytes, SHA-256 and integrity check"

  # ---- 4. the marker, before anything runs on the copy
  had_marker='' old_marker='' inc=''
  if [ -e "$marker" ]; then
    had_marker=1
    old_marker=$(cat -- "$marker") || old_marker=''
  fi
  write_marker || { rm -f -- "$marker_dir/.prodcopy-$app.new"; say "cannot write $marker; nothing changed"; exit 1; }
  # Mailpit is tainted from now on (the path unit does it too; this does not
  # depend on it): Forge is refused its UI until keisi-mailpit-purge.
  if [ -n "$mailpit_purge" ]; then
    touch -- "$marker_dir/mailpit-tainted" || say "WARNING could not write $marker_dir/mailpit-tainted"
  fi
  say "marker $marker: $(tr '\n' ' ' <"$marker")"

  # ---- 5. mask and stop the app
  mask_app || abort_before_place "could not mask app@$app"
  stop_app || abort_before_place "could not stop app@$app"

  # ---- 6. scrub, as apps, with no network, in the root-only directory
  install -o apps -g apps -m 0600 -- "$up" "$d/w/$app.db" || abort_before_place "cannot hand the copy to the scrub"
  rm -f -- "$up"
  say "running $bin staging-scrub (as apps, no network, at most ${scrub_timeout}s)"
  scrubbed "$d" || abort_before_place "staging-scrub failed; the copy is deleted"
  regular_db "$d" || abort_before_place "staging-scrub left no regular file at the path it was given; the copy is deleted"
  local out
  out=$(settle "$d" 'PRAGMA journal_mode=DELETE;' 'VACUUM;' 'PRAGMA integrity_check;') || out="failed: $out"
  if [ "$out" != "$(printf 'delete\nok')" ]; then
    say "after staging-scrub: ${out:0:2000}"
    abort_before_place "the scrubbed copy did not VACUUM and check cleanly; the copy is deleted"
  fi
  say "scrubbed and vacuumed"

  # ---- 7. into place, the previous database kept aside
  inc=$(incoming "$d") || { inc=''; abort_before_place "cannot copy the scrubbed copy into $data"; }
  rm -rf -- "$d/w"
  local prc=0
  place "$inc" || prc=$?
  case $prc in
  0) inc='' ;;
  1) abort_before_place "could not move the copy into place; the previous database is where it was" ;;
  *)
    as_apps rm -f -- "$inc" || true
    unmask_app || true
    say "could not move the copy into place, nor put all of the previous database back from $aside; app@$app left stopped; the marker stays. Run keisi-stage-reset $app"
    exit 1
    ;;
  esac
  say "the scrubbed copy is $db; the previous database is in $aside"

  # ---- 8. start, health-gated
  if start_healthy; then
    say "$app is healthy on the production copy; it expires $(iso "$(marker_expiry)") (keisi-stage-reset $app clears it sooner)"
    exit 0
  fi
  say "app@$app did not come up healthy on the copy; putting the previous database back"
  mask_app || true
  if ! stop_app; then
    say "WARNING could not stop app@$app; it may be running on the (scrubbed) copy. Run keisi-stage-reset $app"
    exit 1
  fi
  if ! restore_previous; then
    say "WARNING could not put the previous database back; app@$app is stopped. Run keisi-stage-reset $app"
    exit 1
  fi
  if start_healthy; then
    say "app@$app is running on its previous database"
  else
    say "WARNING app@$app did not come back healthy on its previous database (journalctl -u app@$app)"
  fi
  say "the marker stays: the app ran on the copy and may have written files from it. Run keisi-stage-reset $app"
  exit 1
}

# ---- reset -----------------------------------------------------------------------

# reset_app [expired]: with "expired", only if the marker has expired (checked
# again with the lock held).
reset_app() {
  if [ -e "$marker" ]; then preconditions any; else preconditions; fi
  lock
  if [ "${1-}" = expired ]; then
    if [ ! -e "$marker" ] || [ "$(date -u +%s)" -lt "$(marker_expiry)" ]; then
      say "the marker changed meanwhile; nothing to do"
      exit 0
    fi
  fi
  clean_leftovers
  local loaded=''
  [ ! -e "$marker" ] || loaded=1

  # A seed first, so nothing is deleted for want of one.
  local bin seed=''
  d=$(workdir reset) || { say "cannot make a work directory under $state_dir; nothing changed"; exit 1; }
  trap 'unmask_app || true; rm -rf -- "$d"' EXIT
  if ! bin=$(live_binary); then
    say "$app has no live release under /opt/apps/$app, so no seed"
  elif ! provides "$bin" staging-seed; then
    say "$app's live binary ($bin) does not provide staging-seed"
  elif ! quiet app_run "$d" staging-seed; then
    say "staging-seed failed"
  elif ! regular_db "$d" || [ "$(settle "$d" 'PRAGMA journal_mode=DELETE;' 'PRAGMA integrity_check;')" != "$(printf 'delete\nok')" ]; then
    say "staging-seed made no sound database at the path it was given"
  else
    seed=1
  fi
  if [ -z "$seed" ] && [ -z "$loaded" ]; then
    say "no production copy is loaded and there is no seed to reset to; nothing changed"
    exit 1
  fi
  [ -n "$seed" ] || say "a production copy is loaded: deleting it all the same; app@$app will be left stopped"

  mask_app || { say "could not mask app@$app; nothing deleted"; exit 1; }
  stop_app || { say "could not stop app@$app; nothing deleted"; exit 1; }

  if as_apps test -L "$data"; then
    say "$data is a symlink; app@$app left stopped, the marker stays"
    exit 1
  fi
  if as_apps test -d "$data"; then
    # find -delete works depth-first and never follows symlinks.
    quiet as_apps find "$data" -mindepth 1 -delete || true
    local left
    left=$(as_apps find "$data" -mindepth 1 -print -quit 2>&1) || left="cannot list $data"
    if [ -n "$left" ]; then
      say "could not delete everything under $data (${left:0:300}); app@$app left stopped, the marker stays"
      exit 1
    fi
  fi
  say "deleted everything under $data"

  # The copy and everything derived from it are gone: the marker can go.
  if [ -e "$marker" ]; then
    rm -f -- "$marker" || { say "WARNING could not remove $marker; app@$app left stopped"; exit 1; }
    say "removed $marker"
    mailpit_reminder
  fi

  if [ -z "$seed" ]; then
    unmask_app || true
    say "app@$app left stopped with an empty $data"
    exit 1
  fi
  local inc
  if ! inc=$(incoming "$d") || ! as_apps mv -T -- "$inc" "$db"; then
    unmask_app || true
    say "could not put the seed in place; app@$app left stopped with an empty $data"
    exit 1
  fi
  if start_healthy; then
    say "$app is healthy on a fresh seed database"
    exit 0
  fi
  say "WARNING app@$app did not come up healthy on the seed (journalctl -u app@$app)"
  exit 1
}

reset() {
  [ "$#" -eq 1 ] || refuse "usage: keisi-stage-reset <app>"
  check_app "$1"
  reset_app
}

# ---- expire ----------------------------------------------------------------------

expire() {
  [ "$#" -eq 0 ] || refuse "usage: keisi-stage-expire"
  [ "$(id -u)" = 0 ] || refuse "run as root"
  local m a now exp r rc=0 known
  # Every marker, not only those of the apps configured now: a copy loaded
  # before an app left keisi.stagingCopy.apps must not be forgotten.
  for m in "$marker_dir"/prodcopy-*; do
    [ -e "$m" ] || continue
    a=${m##*/prodcopy-}
    now=$(date -u +%s)
    exp=$(marker_expiry "$m")
    if [ "$now" -lt "$exp" ]; then continue; fi
    known=''
    for r in "${apps[@]}"; do
      if [ "$r" = "$a" ]; then known=1; fi
    done
    if [ -z "$known" ]; then
      say "ERROR $m has expired, but $a is not in keisi.stagingCopy.apps, so it cannot be reset here; deal with /var/lib/apps/$a by hand"
      rc=1
      continue
    fi
    app=$a
    say "the production copy's marker has expired ($(iso "$exp")); resetting"
    # 75: a load or reset of it is under way; try again on the next run.
    (check_app "$a" && reset_app expired) || { r=$?; [ "$r" -eq 75 ] || rc=1; }
    app=''
  done
  return "$rc"
}

case $mode in
load) load "$@" ;;
reset) reset "$@" ;;
expire) expire "$@" ;;
*) exit 2 ;;
esac
