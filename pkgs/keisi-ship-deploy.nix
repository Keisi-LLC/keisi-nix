{ lib, writeShellApplication, coreutils, systemd, util-linux
, apps            # app names this box serves (services.keisi.apps)
, keisi-deploy    # the keisi-deploy package
, maxBytes ? 536870912 # 512 MiB
, prodCopy ? null # { markerDir; loadDir; }: the build for automatic deploys (below)
}:

# keisi-ship-deploy: run by root through sudo, for the `ship` user only. Reads
# the binary from stdin, checks it, then runs keisi-deploy in its own unit.
# Everything it runs is a fixed store path: its PATH is not inherited. The
# state of an app's live record is computed by keisi-ship-state.sh, shared
# with keisi-receive.
#
# With prodCopy it is the build keisi-hub-auto-deploy runs, on a box with
# keisi.shipHub.automatic: it also refuses (79) while a production copy is on
# the box (automatic-lines.nix, keisi-prodcopy.nix). The `ship` user and
# approved deploys always run the build without it.
writeShellApplication {
  name = "keisi-ship-deploy";
  # util-linux: flock, logger.
  runtimeInputs = [ coreutils systemd util-linux ];
  inheritPath = false;
  text = builtins.replaceStrings
    [ "@apps@" "@maxBytes@" "@keisiDeploy@" "@deployPath@" "@stateDir@" "@shipState@" "@prodcopy@" ]
    [
      (lib.escapeShellArgs apps)
      (toString maxBytes)
      (lib.escapeShellArg "${keisi-deploy}/bin/keisi-deploy")
      "/run/current-system/sw/bin"
      "/var/lib/keisi-ship" # 0700 root, made by modules/ship.nix
      (import ./keisi-ship-state.nix { inherit lib coreutils; })
      (import ./keisi-prodcopy.nix { inherit lib; inherit (prodCopy) markerDir loadDir; })
    ]
    (import ./automatic-lines.nix { inherit lib; } (prodCopy != null) (builtins.readFile ./keisi-ship-deploy.sh));
}
