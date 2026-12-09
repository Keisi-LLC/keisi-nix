# keisi-ship-state.sh — not a script of its own. keisi-ship-state.nix fills
# in the values below, and keisi-receive.nix and keisi-ship-deploy.nix splice
# the result into their scripts at @shipState@, so `live <app>` (as ship) and
# the <expect> check (as root) compute an app's STATE with the same code.
# Both run with LC_ALL=C, errexit and nounset, and an empty PATH.
#
# The record: /var/lib/keisi-ship-live/<app>, written by keisi-ship-deploy
# (root) only, one line:
#
#   <commit> <tag> <when> <release> <sha256>
#
# <sha256> is the upload's hash, which keisi-ship-deploy checked before the
# deploy. STATE:
#   none      no record and nothing live: no record file, and no
#             /opt/apps/<app>/current at all (not even a dangling symlink)
#   <commit>  the record parses, its <release> is what
#             `readlink /opt/apps/<app>/current` prints now, and the file at
#             <release> (a regular file, not a symlink) hashes to <sha256>
#   unknown   anything else: also no record while something is live (a
#             legacy or manual deploy), and an old four-field record
live_dir=@liveDir@
readlink_bin=@readlink@
sha256sum_bin=@sha256sum@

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

# release_sha <path>: sets rel_sha to the SHA-256 of the regular file at
# <path> (already checked against release_pat; not a symlink, so neither a
# fifo nor a device can make the hash hang). Fails if it cannot be hashed.
release_sha() {
  local out
  rel_sha=''
  if [ -L "$1" ] || ! [ -f "$1" ]; then return 1; fi
  out=$("$sha256sum_bin" 2>/dev/null <"$1") || return 1
  out=${out%% *}
  [[ $out =~ ^$sha_re$ ]] || return 1
  rel_sha=$out
}

# ship_state <app>: sets state (none | unknown | <commit>) and state_line
# (what follows "keisi-live <app> ": none, unknown, or "<commit> <tag>
# <when>"). <app> must already be one of the box's apps. Never fails.
# shellcheck disable=SC2034 # keisi-receive uses state_line, keisi-ship-deploy both
ship_state() {
  local app=$1 rec content='' re r_commit r_tag r_when r_release r_sha base
  rec=$live_dir/$app
  base=/opt/apps/$app
  state=unknown
  state_line=unknown

  # If the directory cannot be looked in, a missing file proves nothing.
  if ! [ -d "$live_dir" ] || ! [ -x "$live_dir" ]; then return 0; fi
  if ! [ -e "$rec" ] && ! [ -L "$rec" ]; then
    # No record: `none` only if nothing is live either. Again, a missing
    # `current` proves nothing where /opt/apps or the app's directory cannot
    # be looked in.
    if ! [ -d /opt/apps ] || ! [ -x /opt/apps ]; then return 0; fi
    if [ -e "$base" ] || [ -L "$base" ]; then
      if ! [ -d "$base" ] || ! [ -x "$base" ]; then return 0; fi
    fi
    if [ -e "$base/current" ] || [ -L "$base/current" ]; then return 0; fi
    state=none
    state_line=none
    return 0
  fi
  # A regular file, not a symlink (or a dangling one, a directory, a fifo).
  if [ -L "$rec" ] || ! [ -f "$rec" ]; then return 0; fi
  # The whole file, at most 511 bytes and no NUL: read stops early and
  # succeeds on a NUL or at 511 bytes, and fails at the end of the file.
  if IFS= read -r -d '' -n 511 content 2>/dev/null <"$rec"; then return 0; fi

  # Exactly one line, exactly five fields:
  # <commit> <tag> <when> <release> <sha256>.
  release_pat "$app"
  re="^($commit_re) ($tag_re) ($when_re) ($release_pat) ($sha_re)"$'\n$'
  if ! [[ $content =~ $re ]]; then return 0; fi
  # BASH_REMATCH: 1 commit, 2 tag, 3 (tag's suffix), 4 when, 5 release, 6 sha256.
  r_commit=${BASH_REMATCH[1]}
  r_tag=${BASH_REMATCH[2]}
  r_when=${BASH_REMATCH[4]}
  r_release=${BASH_REMATCH[5]}
  r_sha=${BASH_REMATCH[6]}
  # `current` still points at the recorded release ...
  if ! current_release "$app" || [ "$cur" != "$r_release" ]; then return 0; fi
  # ... and the binary there is still the one that was uploaded, read through
  # the recorded path (checked above), not through `current`.
  if ! release_sha "$r_release" || [ "$rel_sha" != "$r_sha" ]; then return 0; fi
  state=$r_commit
  state_line="$r_commit $r_tag $r_when"
  return 0
}
