{ lib, writeShellApplication, coreutils, systemd, util-linux
, apps            # app names this box serves (services.keisi.apps)
, keisi-deploy    # the keisi-deploy package
, maxBytes ? 536870912 # 512 MiB
}:

# keisi-ship-deploy: run by root through sudo, for the `ship` user only. Reads
# the binary from stdin, checks it, then runs keisi-deploy in its own unit.
# Everything it runs is a fixed store path: its PATH is not inherited. The
# state of an app's live record is computed by keisi-ship-state.sh, shared
# with keisi-receive.
writeShellApplication {
  name = "keisi-ship-deploy";
  # util-linux: flock, logger.
  runtimeInputs = [ coreutils systemd util-linux ];
  inheritPath = false;
  text = builtins.replaceStrings
    [ "@apps@" "@maxBytes@" "@keisiDeploy@" "@deployPath@" "@stateDir@" "@shipState@" ]
    [
      (lib.escapeShellArgs apps)
      (toString maxBytes)
      (lib.escapeShellArg "${keisi-deploy}/bin/keisi-deploy")
      "/run/current-system/sw/bin"
      "/var/lib/keisi-ship" # 0700 root, made by modules/ship.nix
      (import ./keisi-ship-state.nix { inherit lib coreutils; })
    ]
    (builtins.readFile ./keisi-ship-deploy.sh);
}
