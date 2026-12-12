#!/usr/bin/env bash
# keisi-deploy-without-backup <app> — let the next deploy of <app> go ahead
# without a backup: one deploy, within the hour. Run by hand, on the box:
#   sudo keisi-deploy-without-backup <app>
#
# keisi-deploy refuses (exit 74) when it cannot take its pre-swap snapshot,
# or when the app's off-site copy is not proven (services.keisi.backupCheck,
# requireForDeploy). This is the way past it when the deploy is the repair.
# It leaves a marker only root can make. The next keisi-deploy of <app>,
# whoever sends it, takes the marker away whether it needed it or not, still
# takes its snapshot if it can, and says so loudly. After an hour the marker
# no longer counts.
#
# The values below are filled in by keisi-deploy-without-backup.nix.
apps=(@apps@)
# keisi-deploy.sh reads it: change both together.
marker_dir=/run/keisi-deploy-without-backup

if [ "$#" -ne 1 ] || [[ $1 == -* ]]; then
  echo "usage: keisi-deploy-without-backup <app>" >&2
  exit 2
fi
app=$1
# An app of this box: listed, or deployed (keisi-deploy takes any name where
# the apps share one user). A misspelt name is refused, not waited for.
known=''
for a in "${apps[@]}"; do
  if [ "$a" = "$app" ]; then known=1; fi
done
if [[ $app =~ ^[A-Za-z0-9][A-Za-z0-9_-]*$ ]] && [ -d "/opt/apps/$app" ]; then known=1; fi
if [ -z "$known" ]; then
  echo "keisi-deploy-without-backup: $app is not an app on this box (it has: ${apps[*]}); nothing changed" >&2
  exit 2
fi
if [ "$(id -u)" -ne 0 ]; then
  echo "keisi-deploy-without-backup: run it as root: sudo keisi-deploy-without-backup $app" >&2
  exit 2
fi

umask 077
mkdir -p -- "$marker_dir"
touch -- "$marker_dir/$app"
logger -t keisi-deploy -- "$app: WARNING ${SUDO_USER:-root} ran keisi-deploy-without-backup: the next deploy of $app, within the hour, may go ahead without a backup" || true
echo "The next deploy of $app, within the hour, goes ahead even without a backup. One deploy only, however it arrives."
