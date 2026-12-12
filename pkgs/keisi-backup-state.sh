# keisi-backup-state.sh — not a script of its own. keisi-backup-state.nix
# fills in the values below, and the result is spliced in at @backupState@:
# into keisi-deploy (may this app be deployed?), keisi-receive-hub (the
# `backup <app>` request), keisi-backup-prove (which writes the stamp) and
# keisi-backup-check. So the gate and what the hub shows are one rule.
#
# The stamp: /var/lib/keisi-backup-check/<app>, written by
# keisi-backup-prove (root) only, one line, the UTC time of the last proof
# that the app's off-site copy restores and holds what the live database
# holds (modules/backup-check.nix):
#
#   YYYY-MM-DDTHH:MM:SSZ
backup_dir=/var/lib/keisi-backup-check
# Each app in services.keisi.backupCheck, and its maxAgeHours.
declare -A backup_max_age=(@maxAges@)

# backup_state <app>: sets backup (off | ok | bad) and backup_when:
#   off            no check is set up for the app here
#   ok <when>      proven at <when>, at most maxAgeHours ago
#   bad <when>     last proven at <when>, longer ago than that
#   bad never      no stamp, or one that says nothing: unreadable, malformed,
#                  or more than five minutes in the future (the clock was
#                  wrong then or is now, so its age is unknown)
# Never fails.
# shellcheck disable=SC2034 # not every script uses both
backup_state() {
  local stamp=$backup_dir/$1 content='' when proven now
  backup=off
  backup_when=''
  if [ -z "${backup_max_age[$1]-}" ]; then return 0; fi
  backup=bad
  backup_when=never
  if [ -L "$stamp" ] || ! [ -f "$stamp" ]; then return 0; fi
  # The whole file: read succeeds on a NUL or at 64 bytes, and fails at the
  # end of the file.
  if IFS= read -r -d '' -n 64 content 2>/dev/null <"$stamp"; then return 0; fi
  if ! [[ $content =~ ^([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z)$'\n'$ ]]; then return 0; fi
  when=${BASH_REMATCH[1]}
  if ! proven=$(date -u -d "$when" +%s 2>/dev/null) || ! now=$(date -u +%s); then return 0; fi
  if [ "$proven" -gt "$((now + 300))" ]; then return 0; fi
  backup_when=$when
  if [ "$((now - proven))" -le "$((backup_max_age[$1] * 3600))" ]; then backup=ok; fi
  return 0
}
