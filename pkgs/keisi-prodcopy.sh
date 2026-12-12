# keisi-prodcopy.sh — not a script of its own. keisi-prodcopy.nix fills in the
# values below, and keisi-hub-auto-deploy and the keisi-ship-deploy it runs
# splice the result in at @prodcopy@: no automatic deploy (keisi.shipHub.
# automatic) while a copy of a production database is, or may be, on the box.
#
# keisi.stagingCopy cannot be on together with automatic deploys (an assertion
# in modules/ship.nix), so this is a backstop for a copy loaded, or still
# loading, when the box was switched from one to the other. keisi-stage-load
# holds <load dir>/<app>.lock from before it reads a copy until it is done,
# and writes the marker <marker dir>/prodcopy-<app> in between; the marker
# goes only once the copy is gone. So, in this order:
#   1. no lock there is held (a load is under way; its marker may be to come)
#   2. no prodcopy-* entry exists, for any app, whatever it is (a dangling
#      symlink counts)
# A load that ended between the two has left its marker for the second. A
# directory that does not exist holds nothing; one that cannot be read, or is
# not a plain directory, counts as a copy.
#
# The script provides note <message>, $commit and $tag, and LC_ALL=C.
prodcopy_marker_dir=@markerDir@
prodcopy_load_dir=@loadDir@

# prodcopy_names <dir>: sets names to what is in <dir>, one name a line (a
# newline in a name can only make more of them). Fails unless that is certain.
prodcopy_names() {
  local parent=${1%/*}
  names=''
  if [ -L "$1" ]; then return 1; fi
  if ! [ -e "$1" ]; then
    # Missing: certain only if the directory above can be looked in.
    if [ -d "$parent" ] && [ -x "$parent" ]; then return 0; fi
    return 1
  fi
  [ -d "$1" ] || return 1
  names=$(ls -A -- "$1" 2>/dev/null) || return 1
}

# prodcopy_clear: true if no production copy is loaded or loading; otherwise
# prodcopy_why says why not.
prodcopy_clear() {
  local names name
  prodcopy_why="cannot tell whether a production copy is being loaded ($prodcopy_load_dir)"
  prodcopy_names "$prodcopy_load_dir" || return 1
  while IFS= read -r name; do
    case $name in *.lock) ;; *) continue ;; esac
    if ! (exec 7<"$prodcopy_load_dir/$name" && flock -n -s 7) 2>/dev/null; then
      prodcopy_why="a production copy is being loaded or reset (${name%.lock})"
      return 1
    fi
  done <<<"$names"
  prodcopy_why="cannot tell whether a production copy is loaded ($prodcopy_marker_dir)"
  prodcopy_names "$prodcopy_marker_dir" || return 1
  while IFS= read -r name; do
    case $name in
      prodcopy-*)
        prodcopy_why="a production copy is loaded on this box (${name@Q})"
        return 1
        ;;
    esac
  done <<<"$names"
  prodcopy_why=''
}

# no_prodcopy: exit 79 unless prodcopy_clear.
no_prodcopy() {
  if prodcopy_clear; then return 0; fi
  note "refused an automatic deploy of $commit $tag: $prodcopy_why"
  printf 'keisi-hub: %s; nothing deployed\n' "$prodcopy_why" >&2 || true
  exit 79
}
