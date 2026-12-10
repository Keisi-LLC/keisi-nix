#!/usr/bin/env bash
# keisi-receive-hub — the forced command of the `shiphub` user's ssh keys.
#
# keisi-hub (the operator's web service) connects as `shiphub`; sshd runs
# this instead of whatever was asked (authorized_keys
# `restrict,command=...` and a `Match User shiphub` ForceCommand), with the
# request in SSH_ORIGINAL_COMMAND. Exactly one of these, ASCII, single
# spaces, at most 4096 bytes, <app> one of this box's apps
# (services.keisi.apps, fixed at build time):
#
#   live <app>     answered here, as shiphub, without sudo and without
#                  reading stdin: one line on stdout, "keisi-live <app> <state>"
#   approved <app> <sha256> <commit> <tag> <expect> <notafter> <credid> <authdata> <clientdata> <sig>
#                  a deploy approved with an enrolled WebAuthn key
#
#   commit, expect  40 lowercase hex (expect: the live commit it replaces;
#                   none and unknown are refused here, they are terminal only)
#   tag             vYYYY.MM.DD or vYYYY.MM.DD.N
#   notafter        unix seconds, 10 digits, no leading zero
#   credid ... sig  base64url without padding, at most 1024, 1024, 2048
#                   and 256 characters
#
# A deploy is passed on to keisi-hub-deploy, as root through one sudoers
# rule, with stdin untouched; it checks everything again, verifies the
# approval, and only then lets keisi-ship-deploy read the binary. Anything
# else is refused (exit 2), with nothing read and nothing run. `live` is
# computed by keisi-ship-state.sh, the code keisi-receive (the `ship` user)
# and keisi-ship-deploy use.
#
# The values below are filled in by keisi-receive-hub.nix.
apps=(@apps@)
hub_deploy=@hubDeploy@
sudo=@sudo@

@shipState@

refuse() {
  printf 'keisi-receive-hub: refused: %s (expected "live <app>" or "approved <app> <sha256> <commit> <tag> <expect> <notafter> <credid> <authdata> <clientdata> <sig>")\n' "$1" >&2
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
[ "${#req}" -le 4096 ] || refuse "command too long"

notafter_re='[1-9][0-9]{9}'
live_req="^live ($app_re)\$"
# BASH_REMATCH: 1 app, 2 sha256, 3 commit, 4 tag, 5 (tag's suffix), 6 expect,
# 7 notafter, 8 credid, 9 authdata, 10 clientdata, 11 sig.
approved_req="^approved ($app_re) ($sha_re) ($commit_re) ($tag_re) ($commit_re) ($notafter_re)"
approved_req+=" ([A-Za-z0-9_-]{1,1024}) ([A-Za-z0-9_-]{1,1024}) ([A-Za-z0-9_-]{1,2048}) ([A-Za-z0-9_-]{1,256})\$"
# The same, with expect none or unknown: refused, with a reason.
terminal_req="^approved ($app_re) ($sha_re) ($commit_re) ($tag_re) (none|unknown) "

if [[ $req =~ $live_req ]]; then
  app=${BASH_REMATCH[1]}
  is_app "$app" || refuse "$app is not an app on this box"
  ship_state "$app"
  printf 'keisi-live %s %s\n' "$app" "$state_line"
  exit 0
elif [[ $req =~ $approved_req ]]; then
  app=${BASH_REMATCH[1]}
  is_app "$app" || refuse "$app is not an app on this box"
  exec "$sudo" -n -- "$hub_deploy" "$app" "${BASH_REMATCH[2]}" "${BASH_REMATCH[3]}" \
    "${BASH_REMATCH[4]}" "${BASH_REMATCH[6]}" "${BASH_REMATCH[7]}" "${BASH_REMATCH[8]}" \
    "${BASH_REMATCH[9]}" "${BASH_REMATCH[10]}" "${BASH_REMATCH[11]}"
elif [[ $req =~ $terminal_req ]]; then
  refuse "expect ${BASH_REMATCH[6]}: a first release or an unknown base is shipped from the terminal (keisi-ship), not the hub"
fi
refuse "malformed command"
