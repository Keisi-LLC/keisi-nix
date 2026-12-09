# keisi-ship-state.sh — not a script of its own. keisi-ship-state.nix fills
# in the values below, and keisi-receive.nix and keisi-ship-deploy.nix splice
# the result into their scripts at @shipState@, so `live <app>` (as ship) and
# the <expect> check (as root) compute an app's STATE with the same code.
# Both run with LC_ALL=C, errexit and nounset, and an empty PATH.
#
# The record: /var/lib/keisi-ship-live/<app>, written by keisi-ship-deploy
# (root) only, one line:
#
#   <commit> <tag> <when> <release>
#
# STATE:
#   none      no record file
#   <commit>  the record parses, and its <release> is what
#             `readlink /opt/apps/<app>/current` prints now
#   unknown   anything else
live_dir=@liveDir@
readlink_bin=@readlink@

app_re='[a-z][a-z0-9-]{0,31}'
sha_re='[0-9a-f]{64}'
commit_re='[0-9a-f]{40}'
tag_re='v[0-9]{4}\.[0-9]{2}\.[0-9]{2}(\.[0-9]{1,3})?' # one ( ) group
when_re='[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z'

# release_pat <app>: sets release_pat to the pattern (unanchored) of a
# release of <app>, as keisi-deploy makes them. <app> must already match
# app_re, so it has nothing a pattern would read specially.
release_pat() {
  release_pat="/opt/apps/$1/releases/[0-9]{8}-[0-9]{6}/$1"
}

# current_release <app>: sets cur to what `readlink /opt/apps/<app>/current`
# prints (exactly: a trailing newline in the target is kept). Fails if it is
# not a symlink or cannot be read.
current_release() {
  local out
  cur=''
  out=$("$readlink_bin" -- "/opt/apps/$1/current" 2>/dev/null && echo x) || return 1
  out=${out%x}
  cur=${out%$'\n'}
}

# ship_state <app>: sets state (none | unknown | <commit>) and state_line
# (what follows "keisi-live <app> ": none, unknown, or "<commit> <tag>
# <when>"). <app> must already be one of the box's apps. Never fails.
# shellcheck disable=SC2034 # keisi-receive uses state_line, keisi-ship-deploy both
ship_state() {
  local app=$1 rec content='' re
  rec=$live_dir/$app
  state=unknown
  state_line=unknown

  # If the directory cannot be looked in, a missing file proves nothing.
  if ! [ -d "$live_dir" ] || ! [ -x "$live_dir" ]; then return 0; fi
  if ! [ -e "$rec" ] && ! [ -L "$rec" ]; then
    state=none
    state_line=none
    return 0
  fi
  # A regular file, not a symlink (or a dangling one, a directory, a fifo).
  if [ -L "$rec" ] || ! [ -f "$rec" ]; then return 0; fi
  # The whole file, at most 511 bytes and no NUL: read stops early and
  # succeeds on a NUL or at 511 bytes, and fails at the end of the file.
  if IFS= read -r -d '' -n 511 content 2>/dev/null <"$rec"; then return 0; fi

  # Exactly one line, exactly four fields: <commit> <tag> <when> <release>.
  release_pat "$app"
  re="^($commit_re) ($tag_re) ($when_re) ($release_pat)"$'\n$'
  if ! [[ $content =~ $re ]]; then return 0; fi
  # BASH_REMATCH: 1 commit, 2 tag, 3 (tag's suffix), 4 when, 5 release.
  if ! current_release "$app" || [ "$cur" != "${BASH_REMATCH[5]}" ]; then return 0; fi
  state=${BASH_REMATCH[1]}
  state_line="${BASH_REMATCH[1]} ${BASH_REMATCH[2]} ${BASH_REMATCH[4]}"
  return 0
}
