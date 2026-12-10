{ lib, writeShellApplication, coreutils
, apps                              # app names this box serves (services.keisi.apps)
, keisi-hub-deploy                  # the package it hands approved deploys to
, sudo ? "/run/wrappers/bin/sudo"   # NixOS's setuid wrapper
}:

# keisi-receive-hub: the forced command of the `shiphub` user's keys. Checks
# the request, then answers `live <app>` itself (as shiphub) or execs
# keisi-hub-deploy through sudo. Nothing on PATH is used: the programs it
# runs besides sudo, readlink and sha256sum, are fixed store paths
# (keisi-ship-state.nix, the same state code keisi-receive uses).
writeShellApplication {
  name = "keisi-receive-hub";
  inheritPath = false;
  text = builtins.replaceStrings
    [ "@apps@" "@hubDeploy@" "@sudo@" "@shipState@" ]
    [
      (lib.escapeShellArgs apps)
      (lib.escapeShellArg "${keisi-hub-deploy}/bin/keisi-hub-deploy")
      (lib.escapeShellArg sudo)
      (import ./keisi-ship-state.nix { inherit lib coreutils; })
    ]
    (builtins.readFile ./keisi-receive-hub.sh);
}
