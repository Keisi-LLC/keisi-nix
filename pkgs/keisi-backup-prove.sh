#!/usr/bin/env bash
# keisi-backup-prove <app> — restore <app>'s off-site copy and compare it
# with the live database; record the time if they hold the same.
#
# Run by keisi-backup-check-<app>.service only (modules/backup-check.nix),
# as root with few capabilities, every few hours. A Litestream that says it
# is running proves nothing; a restored copy that matches does. One try:
#
#   1. copy the live database (sqlite3 .backup, opened read-only) and hash
#      what it holds;
#   2. `litestream restore` the off-site copy, checked for damage, and hash
#      what that holds;
#   3. if they differ, copy and hash the live database once more: the app
#      may have written between 1 and 2.
#
# The restored copy must match one of the two live ones. Replication runs a
# second or so behind the app, so it tries a few times before it fails. Only
# a match is a proof: then, and only then, the stamp (keisi-backup-state.sh)
# is replaced, with the time the matching try started.
#
# Who does what. The app can put anything in its directory (a symlink in
# place of the database), so the live database is read as the app's own data
# user, never as root; that also makes what SQLite leaves beside it (-shm,
# -wal) the app's to open. The bucket's credentials are in this unit's
# environment, and the restore gets them as a user of its own,
# keisi-backup-check: a process of the app's user could be looked into by the
# app. What runs as the app's user gets an empty environment. The stamp is root's, in a
# directory only root can write, so no app can make one.
#
# Both copies are the app's real data: on disk (not in RAM), each in a 0700
# directory, removed at the end, however it ends (the unit's ExecStopPost
# does it too).
#
# The values below are filled in by keisi-backup-prove.nix.
declare -A data_users=(@dataUsers@)
check_user=@checkUser@
config=@config@
result_dir=/run/keisi-backup-check
tries=5
pause=10
# No new try after this many seconds: Litestream itself spends nearly two
# minutes before it gives up on a bucket it cannot reach, and a deploy waits
# for this for five (keisi-deploy).
enough=150

@backupState@

app=${1:?usage: keisi-backup-prove <app>}
data_user=${data_users[$app]:?no off-site check is set up for this app}
db=/var/lib/apps/$app/$app.db
work=$backup_dir/.work-$app
umask 077

# as_user <user> <command…>: with no capabilities and no extra groups.
as_user() {
  local user=$1
  shift
  setpriv --reuid="$user" --regid="$user" --clear-groups --inh-caps=-all -- "$@"
}

# as_data <command…>: as the app's user, with an empty environment. It is
# emptied before the user changes: from then on the app could read it
# (/proc/<pid>/environ).
as_data() {
  env -i PATH="$PATH" setpriv --reuid="$data_user" --regid="$data_user" --clear-groups --inh-caps=-all -- "$@"
}

# as_check <command…>: as the user of the restore, for what reads the restored
# copy (its content is the app's) and so does not get the credentials.
as_check() {
  env -i PATH="$PATH" setpriv --reuid="$check_user" --regid="$check_user" --clear-groups --inh-caps=-all -- "$@"
}

# result <word> <message>: the outcome, for the journal and for
# keisi-backup-check (only root reads it there).
result() {
  printf '%s: %s\n' "$app" "$2"
  printf '%s %s\n' "$1" "$2" >"$result_dir/$app"
}

# content <database> <as whom…>: prints a hash of everything the database
# holds, its schema included. Fails if it cannot be read.
content() {
  local out db=$1
  shift
  out=$("$@" sqlite3 -batch -readonly "$db" '.sha3sum --schema') || return 1
  [[ $out =~ ^[0-9a-f]{56,}$ ]] || return 1
  printf '%s\n' "$out"
}

# live_content: the same for the live database, through a copy.
live_content() {
  as_data find "${work:?}/live" -mindepth 1 -delete &&
    as_data sqlite3 -batch -readonly -cmd '.timeout 30000' \
      "$db" ".backup '$work/live/copy.db'" >&2 &&
    content "$work/live/copy.db" as_data
}

# try_once: 0 if proven; otherwise says in `why` what went wrong.
why=''
try_once() {
  local before restored after
  if ! before=$(live_content); then
    why="cannot read the live database $db"
    return 1
  fi
  if ! as_check find "${work:?}/restored" -mindepth 1 -delete; then
    why="cannot clear $work/restored"
    return 1
  fi
  if ! as_user "$check_user" litestream restore -config "$config" -integrity-check full \
    -o "$work/restored/copy.db" "$db" >&2; then
    why="the off-site copy cannot be restored"
    return 1
  fi
  if ! restored=$(content "$work/restored/copy.db" as_check); then
    why="the restored off-site copy cannot be read"
    return 1
  fi
  if [ "$restored" = "$before" ]; then return 0; fi
  if after=$(live_content) && [ "$restored" = "$after" ]; then return 0; fi
  why="the off-site copy restores, but the live database holds something else: replication is behind or has stopped"
  return 1
}

rm -f -- "${result_dir:?}/${app:?}"
rm -rf -- "${work:?}"

if ! as_data test -f "$db"; then
  if [ ! -e "$backup_dir/$app" ] && [ ! -e "/opt/apps/$app/current" ]; then
    result new "nothing to check yet: never deployed, and no database"
    exit 0
  fi
  result failed "there is no database at $db (or $data_user cannot see it)"
  exit 1
fi

trap 'rm -rf -- "${work:?}"' EXIT
mkdir -- "$work" "$work/live" "$work/restored"
chmod 0711 -- "$work" # both users pass through it to their own
chown -- "$data_user:$data_user" "$work/live"
chown -- "$check_user:$check_user" "$work/restored"

proven=''
for ((i = 1; i <= tries; i++)); do
  if [ "$i" -gt 1 ]; then
    if [ "$SECONDS" -ge "$enough" ]; then break; fi
    sleep "$pause"
  fi
  started=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  if try_once; then
    proven=1
    break
  fi
  printf '%s: try %s: %s\n' "$app" "$i" "$why" >&2
done
if [ -z "$proven" ]; then
  result failed "$why"
  exit 1
fi

# The stamp, whole or not at all, then read back as everyone else reads it.
printf '%s\n' "$started" >"$work/stamp"
chmod 0644 -- "$work/stamp"
sync -- "$work/stamp"
mv -fT -- "$work/stamp" "$backup_dir/$app"
backup_state "$app"
if [ "$backup $backup_when" != "ok $started" ]; then
  result failed "the off-site copy matches, but the stamp reads back as $backup $backup_when"
  exit 1
fi
result ok "the off-site copy restores and matches"
