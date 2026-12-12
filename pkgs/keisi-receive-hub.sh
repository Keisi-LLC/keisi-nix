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
#                  reading stdin: one line, "keisi-live <app> <state>"
#   build <app>    answered the same way: "keisi-build <app> none",
#                  "keisi-build <app> unknown" or
#                  "keisi-build <app> <commit> <tag> <when> <sha256>": the
#                  same state as live, and the SHA-256 of the binary that is
#                  installed
#   backup <app>   answered the same way: is the app's off-site backup proven
#                  (services.keisi.backupCheck)? "keisi-backup <app> off" (not
#                  checked here), "keisi-backup <app> ok <when>" (proven then,
#                  recently enough), "keisi-backup <app> bad <when>" (too long
#                  ago) or "keisi-backup <app> bad never"
#   nonce <app>    answered here, as shiphub, without sudo and without
#                  reading stdin: one line, "keisi-nonce <app> <nonce>"
#   approved <app> <sha256> <commit> <tag> <expect> <notafter> <nonce> <credid> <authdata> <clientdata> <sig>
#                  a deploy approved with an enrolled WebAuthn key
#
#   commit, expect  40 lowercase hex (expect: the live commit it replaces;
#                   none and unknown are refused here, they are terminal only)
#   tag             vYYYY.MM.DD or vYYYY.MM.DD.N
#   notafter        unix seconds, 10 digits, no leading zero
#   nonce           32 lowercase hex, from `nonce <app>`
#   credid ... sig  base64url without padding, at most 1024, 1024, 2048
#                   and 256 characters
#
# `nonce <app>` takes 16 bytes from the kernel's random source and records
# them as the empty file <nonce dir>/<app>.<nonce> (the directory is
# shiphub's own, 0700). keisi-hub-deploy consumes the file, once, at most
# 900 seconds after it was made. Before issuing one, nonce files older than
# 900 seconds (of any app) are removed, and if 64 unexpired ones exist
# already, none is issued (exit 75): a stolen hub key cannot fill the disk.
#
# A deploy is passed on to keisi-hub-deploy, as root through one sudoers
# rule, with stdin untouched; it checks everything again, verifies the
# approval, consumes the nonce, and only then lets keisi-ship-deploy read
# the binary. Anything else is refused (exit 2), with nothing read and
# nothing run. `live` and `build` are computed by keisi-ship-state.sh, the
# code keisi-receive (the `ship` user) and keisi-ship-deploy use; `backup` by
# keisi-backup-state.sh, the code keisi-deploy refuses a deploy with. It only
# reads the time of the last proof: shiphub cannot start a check.
#
#auto# #
#auto# # This box has keisi.shipHub.automatic on, so one more request is accepted:
#auto# #
#auto# #   auto <app> <sha256> <commit> <tag> <expect>
#auto# #                  a deploy nobody approved; the fields as above
#auto# #
#auto# # It is passed on, with stdin untouched, to keisi-hub-auto-deploy, as root
#auto# # through a sudoers rule of its own; that checks everything again and refuses
#auto# # (79) while a production copy is on the box.
#auto# #
# The values below are filled in by keisi-receive-hub.nix.
apps=(@apps@)
hub_deploy=@hubDeploy@
sudo=@sudo@
#auto# auto_deploy=@autoDeploy@
nonce_dir=@nonceDir@
nonce_ttl=900
max_nonces=64

@shipState@

@backupState@

refuse() {
  printf 'keisi-receive-hub: refused: %s (expected "live <app>", "build <app>", "backup <app>", "nonce <app>" or "approved <app> <sha256> <commit> <tag> <expect> <notafter> <nonce> <credid> <authdata> <clientdata> <sig>")\n' "$1" >&2
#auto#   printf 'keisi-receive-hub: this box also takes "auto <app> <sha256> <commit> <tag> <expect>"\n' >&2
  exit 2
}

no_nonce() {
  printf 'keisi-receive-hub: %s; no nonce issued\n' "$1" >&2
  exit 75
}

is_app() {
  local a
  for a in "${apps[@]}"; do
    if [ "$a" = "$1" ]; then return 0; fi
  done
  return 1
}

# issue_nonce <app>: prune, count, make and record a nonce, print it.
issue_nonce() {
  local app=$1 f now issued live=0 n
  umask 077
  exec 8>>"$nonce_dir/.lock" || no_nonce "cannot open the nonce lock"
  flock -w 10 8 || no_nonce "the nonce lock is busy"
  now=$(date +%s)
  for f in "$nonce_dir"/*.*; do
    if ! [ -e "$f" ] && ! [ -L "$f" ]; then continue; fi
    if ! issued=$(stat -c %Y -- "$f" 2>/dev/null) || ! [[ $issued =~ ^[0-9]+$ ]]; then continue; fi
    if [ "$((now - issued))" -gt "$nonce_ttl" ]; then
      rm -f -- "$f" || true
    else
      live=$((live + 1))
    fi
  done
  [ "$live" -lt "$max_nonces" ] ||
    no_nonce "$live unexpired nonces exist already (at most $max_nonces); try again in up to $nonce_ttl seconds"
  n=$(od -An -tx1 -v -N16 /dev/urandom </dev/null) || no_nonce "cannot read the random source"
  n=${n//[$' \n']/}
  [[ $n =~ ^[0-9a-f]{32}$ ]] || no_nonce "cannot read the random source"
  # noclobber: never reuse or follow an existing name.
  (set -C && : >"$nonce_dir/$app.$n") 2>/dev/null || no_nonce "cannot record the nonce"
  exec 8>&-
  printf 'keisi-nonce %s %s\n' "$app" "$n"
}

# LC_ALL=C: ranges like [a-z] mean ASCII letters only, and lengths are bytes.
LC_ALL=C
req=${SSH_ORIGINAL_COMMAND-}
[ -n "$req" ] || refuse "no command"
[ "${#req}" -le 4096 ] || refuse "command too long"

live_req="^live ($app_re)\$"
build_req="^build ($app_re)\$"
backup_req="^backup ($app_re)\$"
nonce_req="^nonce ($app_re)\$"
# BASH_REMATCH: 1 app, 2 sha256, 3 commit, 4 tag, 5 (tag's suffix), 6 expect,
# 7 notafter, 8 nonce, 9 credid, 10 authdata, 11 clientdata, 12 sig. The
# base64url fields' lengths are checked separately: bounded repeats like
# {1,2048} make glibc's regcomp slow.
b64='([A-Za-z0-9_-]+)'
approved_req="^approved ($app_re) ($sha_re) ($commit_re) ($tag_re) ($commit_re) ([1-9][0-9]{9}) ([0-9a-f]{32}) $b64 $b64 $b64 $b64\$"
# The same, with expect none or unknown: refused, with a reason.
terminal_req="^approved ($app_re) ($sha_re) ($commit_re) ($tag_re) (none|unknown) "
#auto# # BASH_REMATCH: 1 app, 2 sha256, 3 commit, 4 tag, 5 (tag's suffix), 6 expect.
#auto# auto_req="^auto ($app_re) ($sha_re) ($commit_re) ($tag_re) ($commit_re)\$"
#auto# auto_terminal_req="^auto ($app_re) ($sha_re) ($commit_re) ($tag_re) (none|unknown)\$"

if [[ $req =~ $live_req ]]; then
  app=${BASH_REMATCH[1]}
  is_app "$app" || refuse "$app is not an app on this box"
  ship_state "$app"
  printf 'keisi-live %s %s\n' "$app" "$state_line"
  exit 0
elif [[ $req =~ $build_req ]]; then
  app=${BASH_REMATCH[1]}
  is_app "$app" || refuse "$app is not an app on this box"
  ship_state "$app"
  case $state in
    none | unknown) printf 'keisi-build %s %s\n' "$app" "$state" ;;
    # rel_sha: what ship_state just hashed the installed binary to, and
    # compared with the record.
    *) printf 'keisi-build %s %s %s\n' "$app" "$state_line" "$rel_sha" ;;
  esac
  exit 0
elif [[ $req =~ $backup_req ]]; then
  app=${BASH_REMATCH[1]}
  is_app "$app" || refuse "$app is not an app on this box"
  backup_state "$app"
  printf 'keisi-backup %s %s\n' "$app" "$backup${backup_when:+ $backup_when}"
  exit 0
elif [[ $req =~ $nonce_req ]]; then
  app=${BASH_REMATCH[1]}
  is_app "$app" || refuse "$app is not an app on this box"
  issue_nonce "$app"
  exit 0
elif [[ $req =~ $approved_req ]]; then
  fields=("${BASH_REMATCH[@]:1}")
  app=${fields[0]}
  [ "${#fields[8]}" -le 1024 ] || refuse "credential id longer than 1024 characters"
  [ "${#fields[9]}" -le 1024 ] || refuse "authenticator data longer than 1024 characters"
  [ "${#fields[10]}" -le 2048 ] || refuse "client data longer than 2048 characters"
  [ "${#fields[11]}" -le 256 ] || refuse "signature longer than 256 characters"
  is_app "$app" || refuse "$app is not an app on this box"
  # fields[4] is the tag's optional suffix group.
  exec "$sudo" -n -- "$hub_deploy" "${fields[0]}" "${fields[1]}" "${fields[2]}" "${fields[3]}" \
    "${fields[5]}" "${fields[6]}" "${fields[7]}" "${fields[8]}" "${fields[9]}" "${fields[10]}" "${fields[11]}"
#auto# elif [[ $req =~ $auto_req ]]; then
#auto#   fields=("${BASH_REMATCH[@]:1}")
#auto#   is_app "${fields[0]}" || refuse "${fields[0]} is not an app on this box"
#auto#   # fields[4] is the tag's optional suffix group.
#auto#   exec "$sudo" -n -- "$auto_deploy" "${fields[0]}" "${fields[1]}" "${fields[2]}" "${fields[3]}" "${fields[5]}"
#auto# elif [[ $req =~ $auto_terminal_req ]]; then
#auto#   refuse "expect ${BASH_REMATCH[6]}: a first release or an unknown base is shipped from the terminal (keisi-ship), not the hub"
elif [[ $req =~ $terminal_req ]]; then
  refuse "expect ${BASH_REMATCH[6]}: a first release or an unknown base is shipped from the terminal (keisi-ship), not the hub"
fi
refuse "malformed command"
