#!/usr/bin/env bash
# keisi-receive — the forced command of the `ship` user's ssh keys.
#
# keisi-ship (on the operator's Mac) connects as `ship` with the remote
# command `<app> <sha256>` and the release binary on stdin. sshd runs this
# instead of whatever was asked (authorized_keys `restrict,command=...` and a
# `Match User ship` ForceCommand), with the request in SSH_ORIGINAL_COMMAND.
#
# Exactly `<app> <64 lowercase hex>` with <app> one of this box's apps
# (services.keisi.apps, fixed at build time) is passed on to
# keisi-ship-deploy, as root through one sudoers rule, with stdin untouched.
# Anything else is refused (exit 2), with nothing read and nothing run.
#
# The values below are filled in by keisi-receive.nix.
apps=(@apps@)
ship_deploy=@shipDeploy@
sudo=@sudo@

refuse() {
  printf 'keisi-receive: refused: %s (expected "<app> <sha256>")\n' "$1" >&2
  exit 2
}

req=${SSH_ORIGINAL_COMMAND-}
[ -n "$req" ] || refuse "no command"
[ "${#req}" -le 128 ] || refuse "command too long"
re='^([a-z][a-z0-9-]{0,31}) ([0-9a-f]{64})$'
# LC_ALL=C: ranges like [a-z] mean ASCII letters only.
LC_ALL=C
[[ $req =~ $re ]] || refuse "malformed command"
app=${BASH_REMATCH[1]}
sha=${BASH_REMATCH[2]}

known=''
for a in "${apps[@]}"; do
  if [ "$a" = "$app" ]; then known=1; fi
done
[ -n "$known" ] || refuse "$app is not an app on this box"

exec "$sudo" -n -- "$ship_deploy" "$app" "$sha"
