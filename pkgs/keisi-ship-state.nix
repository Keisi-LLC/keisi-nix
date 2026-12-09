{ lib, coreutils }:

# The text of keisi-ship-state.sh with its values filled in: the one copy of
# the STATE computation, spliced into keisi-receive (for `live <app>`) and
# keisi-ship-deploy (for the <expect> check and the record it writes).
# readlink and sha256sum are fixed store paths: neither script has a PATH.
builtins.replaceStrings
  [ "@liveDir@" "@readlink@" "@sha256sum@" ]
  [
    (lib.escapeShellArg "/var/lib/keisi-ship-live") # 0755 root, made by modules/ship.nix
    (lib.escapeShellArg "${coreutils}/bin/readlink")
    (lib.escapeShellArg "${coreutils}/bin/sha256sum")
  ]
  (builtins.readFile ./keisi-ship-state.sh)
