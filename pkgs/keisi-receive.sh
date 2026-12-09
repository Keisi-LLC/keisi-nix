#!/usr/bin/env bash
# keisi-receive — the forced command of the `ship` user's ssh keys.
#
# keisi-ship (on the operator's Mac) connects as `ship`; sshd runs this
# instead of whatever was asked (authorized_keys `restrict,command=...` and a
# `Match User ship` ForceCommand), with the request in SSH_ORIGINAL_COMMAND.
# Exactly one of these, single spaces, at most 200 characters, <app> one of
# this box's apps (services.keisi.apps, fixed at build time):
#
#   live <app>                                 answered here, as ship, without
#                                              sudo and without reading stdin:
#                                              one line on stdout,
#                                              "keisi-live <app> <state>"
#   <app> <sha256>                             legacy deploy (writes no record)
#   <app> <sha256> <commit> <tag> <expect>     deploy and record
#
#   commit  40 lowercase hex       tag  vYYYY.MM.DD or vYYYY.MM.DD.N
#   expect  <commit> | none | unknown: the app's state the deploy expects
#
# A deploy is passed on to keisi-ship-deploy, as root through one sudoers
# rule, with stdin untouched; it checks everything again. Anything else is
# refused (exit 2), with nothing read and nothing run. The state is computed
# by keisi-ship-state.sh, the same code keisi-ship-deploy checks <expect> with.
#
# The values below are filled in by keisi-receive.nix.
apps=(@apps@)
ship_deploy=@shipDeploy@
sudo=@sudo@

@shipState@

refuse() {
  printf 'keisi-receive: refused: %s (expected "live <app>", "<app> <sha256>" or "<app> <sha256> <commit> <tag> <expect>")\n' "$1" >&2
  exit 2
}

is_app() {
  local a
  for a in "${apps[@]}"; do
    if [ "$a" = "$1" ]; then return 0; fi
  done
  return 1
}

# LC_ALL=C: ranges like [a-z] mean ASCII letters only, and lengths are bytes.
LC_ALL=C
req=${SSH_ORIGINAL_COMMAND-}
[ -n "$req" ] || refuse "no command"
[ "${#req}" -le 200 ] || refuse "command too long"

live_req="^live ($app_re)\$"
legacy_req="^($app_re) ($sha_re)\$"
# BASH_REMATCH: 1 app, 2 sha256, 3 commit, 4 tag, 5 (tag's suffix), 6 expect.
record_req="^($app_re) ($sha_re) ($commit_re) ($tag_re) ($commit_re|none|unknown)\$"

if [[ $req =~ $live_req ]]; then
  app=${BASH_REMATCH[1]}
  is_app "$app" || refuse "$app is not an app on this box"
  ship_state "$app"
  printf 'keisi-live %s %s\n' "$app" "$state_line"
  exit 0
elif [[ $req =~ $legacy_req ]]; then
  app=${BASH_REMATCH[1]}
  sha=${BASH_REMATCH[2]}
  is_app "$app" || refuse "$app is not an app on this box"
  exec "$sudo" -n -- "$ship_deploy" "$app" "$sha"
elif [[ $req =~ $record_req ]]; then
  app=${BASH_REMATCH[1]}
  sha=${BASH_REMATCH[2]}
  commit=${BASH_REMATCH[3]}
  tag=${BASH_REMATCH[4]}
  expect=${BASH_REMATCH[6]}
  is_app "$app" || refuse "$app is not an app on this box"
  exec "$sudo" -n -- "$ship_deploy" "$app" "$sha" "$commit" "$tag" "$expect"
fi
refuse "malformed command"
