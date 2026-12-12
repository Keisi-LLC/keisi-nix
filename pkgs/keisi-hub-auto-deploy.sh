#!/usr/bin/env bash
# keisi-hub-auto-deploy <app> <sha256> <commit> <tag> <expect> — deploy a
# release binary that nobody approved, as root, on a staging box.
#
# Exists only where keisi.shipHub.automatic is on (modules/ship.nix), which
# does not evaluate on a box that looks like it runs production apps. There
# the `shiphub` user may run it through sudo (a sudoers rule of its own),
# reached only through keisi-receive-hub's `auto` request. It trusts neither
# its caller nor its arguments. Without reading a byte of stdin, it
#
#   1. checks every argument's syntax again, and that <app> is an app here;
#      <expect> must be a commit (a first release, or an app in an unknown
#      state, is shipped from the terminal);
#   2. refuses (79) while a production copy is, or may be, on the box
#      (keisi-prodcopy.sh);
#   3. execs keisi-ship-deploy <app> <sha256> <commit> <tag> <expect> with
#      stdin untouched, as keisi-hub-deploy does after an approval: the app's
#      lock, <expect> (76), the binary and its SHA-256 (97), keisi-deploy with
#      its backup, health check and rollback, the live record. This build of
#      it also repeats 2 once it holds the app's lock, and again when it has
#      the whole upload (which may take 15 minutes), just before it deploys.
#
#   exit 2    bad arguments; nothing read, nothing deployed
#   exit 79   a production copy is loaded or loading, or that could not be
#             determined; nothing deployed (and nothing read, unless the copy
#             appeared during the upload)
#   other     keisi-ship-deploy's own status, unchanged
#
# Deploys and refusals go to the journal (journalctl -t keisi-hub).
#
# The values below are filled in by keisi-hub-auto-deploy.nix.
apps=(@apps@)
ship_deploy=@shipDeploy@

# keisi-ship-state.sh, for its field patterns, as in keisi-hub-deploy.
@shipState@

LC_ALL=C
umask 077

refuse() {
  printf 'keisi-hub-auto-deploy: refused: %s\n' "$1" >&2
  exit 2
}

[ "$#" -eq 5 ] || refuse "usage: keisi-hub-auto-deploy <app> <sha256> <commit> <tag> <expect>"
app=$1 sha=$2 commit=$3 tag=$4 expect=$5
[[ $app =~ ^$app_re$ ]] || refuse "bad app name"
[[ $sha =~ ^$sha_re$ ]] || refuse "bad sha256"
[[ $commit =~ ^$commit_re$ ]] || refuse "bad commit"
[[ $tag =~ ^$tag_re$ ]] || refuse "bad tag"
[[ $expect =~ ^$commit_re$ ]] || refuse "bad expect (an automatic deploy expects a commit; none and unknown are terminal only)"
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

@prodcopy@

no_prodcopy
note "automatic deploy of $commit $tag (sha256 $sha, expect $expect), not approved by a key"
exec "$ship_deploy" "$app" "$sha" "$commit" "$tag" "$expect"
