#!/usr/bin/env bash
# keisi-hub-deploy <app> <sha256> <commit> <tag> <expect> <notafter> <credid> <authdata> <clientdata> <sig>
# — deploy a release binary that an enrolled WebAuthn key approved, as root.
#
# The only command the `shiphub` user may run through sudo (one sudoers
# rule), reached only through keisi-receive-hub. It trusts neither its caller
# nor its arguments. Before reading a byte of stdin or touching anything, it
#
#   1. checks every argument's syntax again, and that <app> is an app here;
#   2-4. runs keisi-approve-verify (stdin /dev/null), which builds the
#      statement
#        keisi-approve-v1 <this box's hostName> <app> <sha256> <commit> <tag> <expect> <notafter>
#      checks now <= notafter <= now + 900, and verifies the assertion
#      against the enrolled keys (keisi.shipHub.approvalKeys), the rpId and
#      the origin, all fixed when this script was built;
#   5. execs keisi-ship-deploy <app> <sha256> <commit> <tag> <expect>, the
#      ship user's deploy, with stdin untouched: it takes the app's lock,
#      refuses (76) unless the app's state is <expect>, reads the binary and
#      checks its SHA-256, deploys in a transient unit and writes the live
#      record.
#
#   exit 2    bad arguments, or a malformed approval; nothing read, nothing deployed
#   exit 77   the approval is not valid (wrong statement, key, origin, rpId,
#             flags or signature) or not current; nothing read, nothing deployed
#   exit 75   the approval could not be checked (the server's configuration);
#             nothing read, nothing deployed
#   other     keisi-ship-deploy's own status, unchanged
#
# Approvals and refusals go to the journal (journalctl -t keisi-hub).
#
# The values below are filled in by keisi-hub-deploy.nix.
apps=(@apps@)
ship_deploy=@shipDeploy@
verify=@verify@
keys_file=@keysFile@
rp_id=@rpId@
origin=@origin@
require_uv=@requireUV@
target=@target@

# keisi-ship-state.sh, for its field patterns (app_re, sha_re, commit_re,
# tag_re): the ones keisi-receive, keisi-receive-hub and keisi-ship-deploy
# check with.
@shipState@

LC_ALL=C

refuse() {
  printf 'keisi-hub-deploy: refused: %s\n' "$1" >&2
  exit 2
}

# Ten digits, no leading zero (package approve).
notafter_re='[1-9][0-9]{9}'

[ "$#" -eq 10 ] || refuse "usage: keisi-hub-deploy <app> <sha256> <commit> <tag> <expect> <notafter> <credid> <authdata> <clientdata> <sig>"
app=$1 sha=$2 commit=$3 tag=$4 expect=$5 notafter=$6
[[ $app =~ ^$app_re$ ]] || refuse "bad app name"
[[ $sha =~ ^$sha_re$ ]] || refuse "bad sha256"
[[ $commit =~ ^$commit_re$ ]] || refuse "bad commit"
[[ $tag =~ ^$tag_re$ ]] || refuse "bad tag"
[[ $expect =~ ^$commit_re$ ]] || refuse "bad expect (a hub deploy expects a commit; none and unknown are terminal only)"
[[ $notafter =~ ^$notafter_re$ ]] || refuse "bad notafter"
[[ $7 =~ ^[A-Za-z0-9_-]{1,1024}$ ]] || refuse "bad credential id"
[[ $8 =~ ^[A-Za-z0-9_-]{1,1024}$ ]] || refuse "bad authenticator data"
[[ $9 =~ ^[A-Za-z0-9_-]{1,2048}$ ]] || refuse "bad client data"
[[ ${10} =~ ^[A-Za-z0-9_-]{1,256}$ ]] || refuse "bad signature"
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
rc=0
out=$("$verify" verify-v1 "$keys_file" "$rp_id" "$origin" "$require_uv" "$target" \
  "$@" </dev/null) || rc=$?
case $rc in
  0)
    signer=${out#ok }
    note "approval of $commit $tag (sha256 $sha, expect $expect, notafter $notafter) verified, signed by $signer"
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
    exit 75
    ;;
esac

exec "$ship_deploy" "$app" "$sha" "$commit" "$tag" "$expect"
