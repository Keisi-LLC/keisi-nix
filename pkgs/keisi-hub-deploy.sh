#!/usr/bin/env bash
# keisi-hub-deploy <app> <sha256> <commit> <tag> <expect> <notafter> <nonce> <credid> <authdata> <clientdata> <sig>
# — deploy a release binary that an enrolled WebAuthn key approved, as root.
#
# The only command the `shiphub` user may run through sudo (one sudoers
# rule), reached only through keisi-receive-hub. It trusts neither its caller
# nor its arguments. Before reading a byte of stdin, it
#
#   1. checks every argument's syntax again, and that <app> is an app here;
#   2-4. runs keisi-approve-verify, as the unprivileged user shiphub-verify with
#      no capabilities and stdin /dev/null, which builds the statement
#        keisi-approve-v1 <this box's hostName> <app> <sha256> <commit> <tag> <expect> <notafter> <nonce>
#      checks now <= notafter <= now + 900, and verifies the assertion
#      against the enrolled keys (keisi.shipHub.approvalKeys), the rpId and
#      the origin, all fixed when this script was built;
#   5. consumes the nonce: under a root-only lock, renames
#      <nonce dir>/<app>.<nonce> (issued by keisi-receive-hub as shiphub)
#      into a root-only directory where the name must not exist yet, and
#      checks what it moved: a regular empty file owned by shiphub, issued
#      at most 900 seconds ago. The rename is the consumption: of two
#      identical requests, only one can rename the file; a consumed nonce
#      stays recorded in the root-only directory (tmpfiles ages it out after
#      a day, long after any approval naming it has expired), so neither a
#      replay nor a re-created file can use it again. It is consumed
#      whatever happens next: a deploy that then fails needs a new approval;
#   6. execs keisi-ship-deploy <app> <sha256> <commit> <tag> <expect>, the
#      ship user's deploy, with stdin untouched: it takes the app's lock,
#      refuses (76) unless the app's state is <expect>, reads the binary
#      (allowing up to 900 seconds for the upload) and checks its SHA-256,
#      deploys in a transient unit and writes the live record.
#
#   exit 2    bad arguments, or a malformed approval; nothing read, nothing deployed
#   exit 77   the approval is not valid (wrong statement, key, origin, rpId,
#             flags or signature), not current, or its nonce is unknown,
#             expired or already used; nothing read, nothing deployed
#   exit 78   the approval could not be checked (the server's configuration);
#             nothing read, nothing deployed
#   other     keisi-ship-deploy's own status, unchanged
#
# Approvals and refusals go to the journal (journalctl -t keisi-hub).
#
# The values below are filled in by keisi-hub-deploy.nix.
apps=(@apps@)
ship_deploy=@shipDeploy@
verify=@verify@
verify_user=@verifyUser@
keys_file=@keysFile@
rp_id=@rpId@
origin=@origin@
require_uv=@requireUV@
target=@target@
hub_user=@hubUser@
nonce_dir=@nonceDir@
used_dir=@usedDir@
nonce_ttl=900

# keisi-ship-state.sh, for its field patterns (app_re, sha_re, commit_re,
# tag_re): the ones keisi-receive, keisi-receive-hub and keisi-ship-deploy
# check with.
@shipState@

LC_ALL=C
umask 077

refuse() {
  printf 'keisi-hub-deploy: refused: %s\n' "$1" >&2
  exit 2
}

# Ten digits, no leading zero (package approve); the nonce is 32 lowercase
# hex. The base64url fields are checked as [A-Za-z0-9_-]+ and a length:
# bounded repeats like {1,2048} make glibc's regcomp slow.
notafter_re='[1-9][0-9]{9}'
nonce_re='[0-9a-f]{32}'
b64_ok() {
  [ "${#1}" -le "$2" ] && [[ $1 =~ ^[A-Za-z0-9_-]+$ ]]
}

[ "$#" -eq 11 ] || refuse "usage: keisi-hub-deploy <app> <sha256> <commit> <tag> <expect> <notafter> <nonce> <credid> <authdata> <clientdata> <sig>"
app=$1 sha=$2 commit=$3 tag=$4 expect=$5 notafter=$6 nonce=$7
[[ $app =~ ^$app_re$ ]] || refuse "bad app name"
[[ $sha =~ ^$sha_re$ ]] || refuse "bad sha256"
[[ $commit =~ ^$commit_re$ ]] || refuse "bad commit"
[[ $tag =~ ^$tag_re$ ]] || refuse "bad tag"
[[ $expect =~ ^$commit_re$ ]] || refuse "bad expect (a hub deploy expects a commit; none and unknown are terminal only)"
[[ $notafter =~ ^$notafter_re$ ]] || refuse "bad notafter"
[[ $nonce =~ ^$nonce_re$ ]] || refuse "bad nonce"
b64_ok "$8" 1024 || refuse "bad credential id"
b64_ok "$9" 1024 || refuse "bad authenticator data"
b64_ok "${10}" 2048 || refuse "bad client data"
b64_ok "${11}" 256 || refuse "bad signature"
known=''
for a in "${apps[@]}"; do
  if [ "$a" = "$app" ]; then known=1; fi
done
[ -n "$known" ] || refuse "$app is not an app on this box"

# note <message>: to the journal, best effort (stdin is the binary: not for
# logger).
note() {
  logger -t keisi-hub -- "$app: $1" </dev/null 2>/dev/null || true
}

# Every value from the request is an argument in a fixed position after the
# configuration; keisi-approve-verify has no options to confuse them with.
# It parses bytes from the request, so it runs without root: its own user
# (no other process runs as it, so none can trace or signal it), no
# supplementary groups, no capabilities, no new privileges. It reads only
# the keys file, in the store.
rc=0
out=$(setpriv --reuid="$verify_user" --regid="$verify_user" --clear-groups \
  --no-new-privs --inh-caps=-all --bounding-set=-all -- \
  "$verify" verify-v1 "$keys_file" "$rp_id" "$origin" "$require_uv" "$target" \
  "$@" </dev/null) || rc=$?
case $rc in
  0)
    signer=${out#ok }
    ;;
  2)
    note "refused a malformed approval of $commit $tag"
    exit 2
    ;;
  77)
    note "refused an invalid approval of $commit $tag"
    exit 77
    ;;
  *)
    note "could not check an approval of $commit $tag (keisi-approve-verify status $rc)"
    printf 'keisi-hub-deploy: the approval could not be checked; nothing deployed\n' >&2
    exit 78
    ;;
esac

nonce_refused() {
  note "refused an approval of $commit $tag signed by $signer: nonce $nonce $1"
  printf 'keisi-hub-deploy: nonce unknown, expired or already used; nothing deployed\n' >&2
  exit 77
}

# The nonce. nonce_dir belongs to shiphub (it issues nonces there), so
# nothing in it is trusted: rename(2) moves the directory entry itself,
# whatever it is (a symlink is moved, not followed), into used_dir, which
# only root can enter; everything is checked there, where shiphub can no
# longer change the name. Both directories are on the same file system
# (--no-copy: never a copy instead of a rename). The lock makes "not used
# before" and the rename one step for concurrent requests; the rename alone
# already lets only one of them have the file.
src=$nonce_dir/$app.$nonce
dst=$used_dir/$app.$nonce
exec 8>"$used_dir/.lock" || nonce_refused "(cannot open the nonce lock)"
flock -w 30 8 || nonce_refused "(the nonce lock is busy)"
if [ -e "$dst" ] || [ -L "$dst" ]; then nonce_refused "was already used"; fi
mv --no-copy -fT -- "$src" "$dst" 2>/dev/null || nonce_refused "is not known (never issued, or already used)"
exec 8>&-
if [ -L "$dst" ] || ! [ -f "$dst" ]; then nonce_refused "is not a regular file"; fi
if ! meta=$(stat -c '%U %s %Y' -- "$dst"); then nonce_refused "cannot be read"; fi
read -r owner size issued <<<"$meta"
[ "$owner" = "$hub_user" ] || nonce_refused "is not $hub_user's"
[ "$size" = 0 ] || nonce_refused "is not empty"
now=$(date +%s)
if ! [[ $issued =~ ^[0-9]+$ ]] || [ "$issued" -gt "$now" ] || [ "$((now - issued))" -gt "$nonce_ttl" ]; then
  nonce_refused "expired (issued more than $nonce_ttl seconds ago)"
fi

note "approval of $commit $tag (sha256 $sha, expect $expect, notafter $notafter, nonce $nonce) verified, signed by $signer"
exec "$ship_deploy" "$app" "$sha" "$commit" "$tag" "$expect"
