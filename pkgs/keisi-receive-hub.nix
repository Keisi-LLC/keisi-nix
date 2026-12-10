{ lib, writeShellApplication, coreutils, util-linux
, apps                              # app names this box serves (services.keisi.apps)
, keisi-hub-deploy                  # the package it hands approved deploys to
, sudo ? "/run/wrappers/bin/sudo"   # NixOS's setuid wrapper
, nonceDir ? "/var/lib/keisi-ship-hub/nonces" # 0700 shiphub, made by modules/ship.nix
}:

# keisi-receive-hub: the forced command of the `shiphub` user's keys. Checks
# the request, then answers `live <app>` and `nonce <app>` itself (as
# shiphub) or execs keisi-hub-deploy through sudo. Its PATH is coreutils and
# util-linux (flock) only; readlink and sha256sum for the state are fixed
# store paths (keisi-ship-state.nix, the same state code keisi-receive uses).
writeShellApplication {
  name = "keisi-receive-hub";
  runtimeInputs = [ coreutils util-linux ];
  inheritPath = false;
  text = builtins.replaceStrings
    [ "@apps@" "@hubDeploy@" "@sudo@" "@nonceDir@" "@shipState@" ]
    [
      (lib.escapeShellArgs apps)
      (lib.escapeShellArg "${keisi-hub-deploy}/bin/keisi-hub-deploy")
      (lib.escapeShellArg sudo)
      (lib.escapeShellArg nonceDir)
      (import ./keisi-ship-state.nix { inherit lib coreutils; })
    ]
    (builtins.readFile ./keisi-receive-hub.sh);
}
