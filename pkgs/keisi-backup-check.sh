#!/usr/bin/env bash
# keisi-backup-check [<app>] — is the off-site backup good? Asked by a person,
# on the box: sudo keisi-backup-check
#
# Runs every check the box has (or <app>'s) now, the same unit its timer runs
# (keisi-backup-check-<app>.service), and says one line per app. Exits 0 only
# if every one of them passed, 1 if any failed, 2 if asked for something else.
#
# The values below are filled in by keisi-backup-check.nix.
apps=(@apps@)

@backupState@

if [ "$#" -gt 1 ] || [[ ${1-} == -* ]]; then
  echo "usage: keisi-backup-check [<app>]" >&2
  exit 2
fi
if [ "$#" -eq 1 ]; then
  if [ -z "$1" ] || [ -z "${backup_max_age[$1]-}" ]; then
    echo "keisi-backup-check: no off-site check is set up for '$1' (services.keisi.backupCheck); there is one for: ${apps[*]}" >&2
    exit 2
  fi
  apps=("$1")
fi
if [ "$(id -u)" -ne 0 ]; then
  echo "keisi-backup-check: run it as root: sudo keisi-backup-check" >&2
  exit 2
fi

rc=0
for app in "${apps[@]}"; do
  unit=keisi-backup-check-$app.service
  # Already running (its timer)? Then this waits for that run.
  started=0
  systemctl start "$unit" >/dev/null 2>&1 || started=$?
  word='' what=''
  read -r word what 2>/dev/null <"/run/keisi-backup-check/$app" || true
  if [ "$started" -eq 0 ] && [ "$word" = ok ]; then
    printf '%s: ok, %s\n' "$app" "$what"
    continue
  fi
  # Never deployed and no database: nothing to lose, nothing to prove.
  if [ "$started" -eq 0 ] && [ "$word" = new ]; then
    printf '%s: %s\n' "$app" "$what"
    continue
  fi
  rc=1
  if [ "$word" != failed ]; then what="the check did not finish"; fi
  backup_state "$app"
  if [ "$backup_when" = never ]; then last="never proven"; else last="last proven $backup_when"; fi
  printf '%s: FAILED, %s; %s (more: journalctl -u %s)\n' "$app" "$what" "$last" "$unit"
done
exit "$rc"
