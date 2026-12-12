#!/usr/bin/env bash
# keisi-ship-deploy <app> <sha256> [<commit> <tag> <expect>] — take a release
# binary on stdin and hand it to keisi-deploy, as root; with the last three,
# also keep the app's live record.
#
# The only command the `ship` user may run through sudo (one sudoers rule),
# reached only through keisi-receive. It trusts neither its caller nor its
# arguments: it checks both again, then reads the binary itself, as root, into
# a fresh root-only directory, so nothing the `ship` user owns can be swapped
# in between the hash check and the deploy.
#
# With <commit> <tag> <expect> (keisi-receive's 5-word request), after taking
# the app's lock and before reading a byte of stdin, the app's state (none:
# no record and nothing live; unknown; or a commit; keisi-ship-state.sh)
# must be exactly <expect>, or nothing is deployed (exit 76). After keisi-deploy exits 0, the record
#   /var/lib/keisi-ship-live/<app>:  <commit> <tag> <when, UTC> <release> <sha256>
# is replaced atomically (0644 root), still under the lock, with <release>
# what `readlink /opt/apps/<app>/current` prints then and <sha256> the
# upload's, checked above. It is read back as `live` would: the file at
# <release> must hash to <sha256>, so a release swapped in meanwhile (a manual
# keisi-deploy) reads as `unknown`. If it cannot be written or does not read
# back, the deploy still exits 0, loudly; the state is then `unknown`. With two
# arguments (an old keisi-ship) no record is written, and since `current`
# moves, the state becomes `unknown` by itself.
#
#   exit 97   the upload is damaged, incomplete, empty or too large; nothing deployed
#   exit 76   the app's state is not <expect>; nothing read, nothing deployed
#   exit 75   a deploy of this app is already under way, or the deploy could
#             not be prepared; nothing deployed
#   exit 74   keisi-deploy refused: there is no backup of the app's data to go
#             back to; nothing deployed, the old version never stopped
#   exit 2    bad arguments; nothing read, nothing deployed
#   other     keisi-deploy's own status (0: live), except that 2, 75, 76, 97
#             and 255 become 1, so those always mean "nothing deployed" (or,
#             for 255, a lost connection) to keisi-ship
#
#auto# # This is the build keisi-hub-auto-deploy runs (keisi.shipHub.automatic), for
#auto# # deploys nobody approved; `ship` and approved deploys have their own. It also
#auto# # refuses while a production copy is on the box (keisi-prodcopy.sh):
#auto# #   exit 79   a production copy is loaded or loading, or that could not be
#auto# #             determined; nothing deployed. Checked with the app's lock held
#auto# #             before anything is read, and again once the upload is verified.
#auto# #             (keisi-deploy's own 79 becomes 1, as above.)
#auto# #
# keisi-deploy runs in its own transient unit, keisi-deploy-<app>, so a
# dropped connection cannot stop a deploy or a rollback halfway, and a second
# deploy of the same app is refused while one runs. Its output comes back
# through --pipe while the caller is connected, and always goes to the journal
# (journalctl -t keisi-deploy). Record writes and refusals go to the journal
# too (journalctl -t keisi-ship).
#
# The values below are filled in by keisi-ship-deploy.nix.
apps=(@apps@)
max_bytes=@maxBytes@
keisi_deploy=@keisiDeploy@
path_for_deploy=@deployPath@
state_dir=@stateDir@

@shipState@

# A dropped connection must not stop us between starting the deploy unit and
# cleaning up after it (keisi-deploy ignores these too).
trap '' PIPE HUP
umask 077
LC_ALL=C

refuse() {
  printf 'keisi-ship-deploy: refused: %s\n' "$1" >&2
  exit 2
}

case $# in
  2) app=$1 sha=$2 commit='' tag='' expect='' ;;
  5) app=$1 sha=$2 commit=$3 tag=$4 expect=$5 ;;
  *) refuse "usage: keisi-ship-deploy <app> <sha256> [<commit> <tag> <expect>]" ;;
esac
[[ $app =~ ^$app_re$ ]] || refuse "bad app name"
[[ $sha =~ ^$sha_re$ ]] || refuse "bad sha256"
if [ "$#" -eq 5 ]; then
  [[ $commit =~ ^$commit_re$ ]] || refuse "bad commit"
  [[ $tag =~ ^$tag_re$ ]] || refuse "bad tag"
  [[ $expect =~ ^($commit_re|none|unknown)$ ]] || refuse "bad expect"
fi
known=''
for a in "${apps[@]}"; do
  if [ "$a" = "$app" ]; then known=1; fi
done
[ -n "$known" ] || refuse "$app is not an app on this box"

# note <message>: to the journal, best effort.
note() {
  logger -t keisi-ship -- "$app: $1" 2>/dev/null || true
}

not_now() {
  printf 'keisi-ship: %s; nothing deployed\n' "$1" >&2
  exit 75
}

# One upload and deploy per app at a time, held from before the upload until
# keisi-deploy has finished and the record is written (also when the
# connection drops mid-deploy).
exec 9>"$state_dir/$app.lock" || not_now "cannot open the deploy lock for $app"
flock -n 9 || not_now "a deploy of $app is already under way on this box"

#auto# @prodcopy@
#auto#
#auto# # keisi-stage-load holds this same lock while it loads a copy into this app,
#auto# # so none can start for it from here on.
#auto# no_prodcopy
#auto#
# Not one byte of stdin is read unless the record is what the caller expects.
if [ -n "$commit" ]; then
  ship_state "$app"
  if [ "$state" != "$expect" ]; then
    note "refused a deploy of $commit $tag: expected $expect, the record is $state_line"
    printf "keisi-ship: %s's record changed: expected %s, it is %s; nothing deployed\n" \
      "$app" "$expect" "$state" >&2 || true
    exit 76
  fi
fi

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

# record_failed <why>: the deploy is live but has no record; say so loudly.
record_failed() {
  note "WARNING $commit $tag is live but its record was NOT written ($1); the state is now unknown"
  printf 'keisi-ship: WARNING %s is live but its record was NOT written (%s); its state is now unknown\n' \
    "$app" "$1" >&2 || true
}

# write_record: after keisi-deploy exited 0, record <commit> <tag> <when>
# <release> <sha256> for the release `current` now points at. Never fails
# the script (errexit is off in here, as it is called in a condition; each
# step is checked).
write_record() {
  local when tmp
  if ! current_release "$app"; then
    record_failed "cannot read /opt/apps/$app/current"
    return 1
  fi
  release_pat "$app"
  if ! [[ $cur =~ ^$release_pat$ ]]; then
    record_failed "/opt/apps/$app/current is not a release of $app: ${cur@Q}"
    return 1
  fi
  if ! when=$(date -u +%Y-%m-%dT%H:%M:%SZ) || ! [[ $when =~ ^$when_re$ ]]; then
    record_failed "cannot read the clock"
    return 1
  fi
  # Leftovers of an earlier write that died (we hold the app's lock).
  rm -f -- "$live_dir/.$app."* || true
  if ! tmp=$(mktemp "$live_dir/.$app.XXXXXXXXXX"); then
    record_failed "cannot make a temporary file in $live_dir"
    return 1
  fi
  if ! { printf '%s %s %s %s %s\n' "$commit" "$tag" "$when" "$cur" "$sha" >"$tmp" &&
    chmod 0644 -- "$tmp" && sync -- "$tmp" &&
    mv -fT -- "$tmp" "$live_dir/$app"; }; then
    rm -f -- "$tmp"
    record_failed "cannot write $live_dir/$app"
    return 1
  fi
  # Read it back the way `live` and the next <expect> check will: this also
  # proves the binary at <release> is the upload.
  ship_state "$app"
  if [ "$state" != "$commit" ]; then
    record_failed "it reads back as $state"
    return 1
  fi
  note "recorded $commit $tag $when $cur $sha"
  printf 'keisi-ship: recorded %s %s as live for %s\n' "$commit" "$tag" "$app" >&2 || true
}

#auto# # Again: the upload can take 15 minutes, and another app's copy needs only
#auto# # that app's lock.
#auto# no_prodcopy
echo 'keisi-ship: upload verified; deploying' >&2
rc=0
systemd-run --wait --pipe --collect --service-type=exec --unit="keisi-deploy-$app" \
  --setenv=PATH="$path_for_deploy" "$keisi_deploy" "$app" "$bin" </dev/null || rc=$?
if [ "$rc" -eq 0 ] && [ -n "$commit" ]; then
  write_record || true
fi
case $rc in 2 | 75 | 76 | 97 | 255) rc=1 ;; esac
#auto# case $rc in 79) rc=1 ;; esac
exit "$rc"
