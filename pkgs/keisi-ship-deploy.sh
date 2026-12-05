#!/usr/bin/env bash
# keisi-ship-deploy <app> <sha256> — take a release binary on stdin and hand
# it to keisi-deploy, as root.
#
# The only command the `ship` user may run through sudo (one sudoers rule),
# reached only through keisi-receive. It trusts neither its caller nor its
# arguments: it checks both again, then reads the binary itself, as root, into
# a fresh root-only directory, so nothing the `ship` user owns can be swapped
# in between the hash check and the deploy.
#
#   exit 97   the upload is damaged, incomplete, empty or too large; nothing deployed
#   exit 75   a deploy of this app is already under way, or the deploy could
#             not be prepared; nothing deployed
#   exit 2    bad arguments; nothing read, nothing deployed
#   other     keisi-deploy's own status (0: live), except that 2, 75, 97 and
#             255 become 1, so those always mean "nothing deployed" (or, for
#             255, a lost connection) to keisi-ship
#
# keisi-deploy runs in its own transient unit, keisi-deploy-<app>, so a
# dropped connection cannot stop a deploy or a rollback halfway, and a second
# deploy of the same app is refused while one runs. Its output comes back
# through --pipe while the caller is connected, and always goes to the journal
# (journalctl -t keisi-deploy).
#
# The values below are filled in by keisi-ship-deploy.nix.
apps=(@apps@)
max_bytes=@maxBytes@
keisi_deploy=@keisiDeploy@
path_for_deploy=@deployPath@
state_dir=@stateDir@

# A dropped connection must not stop us between starting the deploy unit and
# cleaning up after it (keisi-deploy ignores these too).
trap '' PIPE HUP
umask 077
LC_ALL=C

refuse() {
  printf 'keisi-ship-deploy: refused: %s\n' "$1" >&2
  exit 2
}

[ "$#" -eq 2 ] || refuse "usage: keisi-ship-deploy <app> <sha256>"
app=$1
sha=$2
[[ $app =~ ^[a-z][a-z0-9-]{0,31}$ ]] || refuse "bad app name"
[[ $sha =~ ^[0-9a-f]{64}$ ]] || refuse "bad sha256"
known=''
for a in "${apps[@]}"; do
  if [ "$a" = "$app" ]; then known=1; fi
done
[ -n "$known" ] || refuse "$app is not an app on this box"

not_now() {
  printf 'keisi-ship: %s; nothing deployed\n' "$1" >&2
  exit 75
}

# One upload and deploy per app at a time, held from before the upload until
# keisi-deploy has finished (also when the connection drops mid-deploy).
exec 9>"$state_dir/$app.lock" || not_now "cannot open the deploy lock for $app"
flock -n 9 || not_now "a deploy of $app is already under way on this box"

d=$(mktemp -d "$state_dir/upload.XXXXXXXXXX") || not_now "cannot make a temporary directory"
trap 'rm -rf -- "$d"' EXIT
bin=$d/$app.bin

damaged() {
  printf 'keisi-ship: %s; nothing deployed\n' "$1" >&2
  exit 97
}

# At most max_bytes + 1 bytes, so an oversized upload is seen without storing
# it, and a stalled one gives up rather than holding the lock forever.
read_rc=0
timeout 900 head -c "$((max_bytes + 1))" >"$bin" || read_rc=$?
[ "$read_rc" -eq 0 ] || damaged "the upload did not complete (status $read_rc)"
size=$(stat -c %s -- "$bin")
[ "$size" -gt 0 ] || damaged "the upload is empty"
[ "$size" -le "$max_bytes" ] || damaged "the upload is larger than $max_bytes bytes"

got=$(sha256sum -- "$bin")
got=${got%% *}
[ "$got" = "$sha" ] || damaged "the upload does not match SHA-256 $sha"

echo 'keisi-ship: upload verified; deploying' >&2
rc=0
systemd-run --wait --pipe --collect --service-type=exec --unit="keisi-deploy-$app" \
  --setenv=PATH="$path_for_deploy" "$keisi_deploy" "$app" "$bin" </dev/null || rc=$?
case $rc in 2 | 75 | 97 | 255) rc=1 ;; esac
exit "$rc"
