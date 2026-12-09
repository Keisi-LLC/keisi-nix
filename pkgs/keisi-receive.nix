{ lib, writeShellApplication, coreutils
, apps                              # app names this box serves (services.keisi.apps)
, keisi-ship-deploy                 # the package it hands requests to
, sudo ? "/run/wrappers/bin/sudo"   # NixOS's setuid wrapper
}:

# keisi-receive: the forced command of the `ship` user's keys. Checks the
# request, then answers `live <app>` itself (as ship) or execs
# keisi-ship-deploy through sudo. Nothing on PATH is used: the programs it
# runs besides sudo, readlink and sha256sum, are fixed store paths
# (keisi-ship-state.nix).
writeShellApplication {
  name = "keisi-receive";
  inheritPath = false;
  text = builtins.replaceStrings
    [ "@apps@" "@shipDeploy@" "@sudo@" "@shipState@" ]
    [
      (lib.escapeShellArgs apps)
      (lib.escapeShellArg "${keisi-ship-deploy}/bin/keisi-ship-deploy")
      (lib.escapeShellArg sudo)
      (import ./keisi-ship-state.nix { inherit lib coreutils; })
    ]
    (builtins.readFile ./keisi-receive.sh);
}
