{ lib, writeShellApplication, coreutils, util-linux
, apps                      # app names this box serves (services.keisi.apps)
, keisi-ship-deploy         # built with the same prodCopy: it checks again under the app's lock
, prodCopy                  # { markerDir; loadDir; }: keisi.stagingCopy's markers and its locks
}:

# keisi-hub-auto-deploy: run by root through sudo, for the `shiphub` user
# only, and only on a box with keisi.shipHub.automatic. Checks the request,
# refuses while a production copy is on the box, then execs keisi-ship-deploy
# with stdin untouched. Everything it runs is a fixed store path: its PATH is
# not inherited.
writeShellApplication {
  name = "keisi-hub-auto-deploy";
  # util-linux: logger, flock.
  runtimeInputs = [ coreutils util-linux ];
  inheritPath = false;
  text = builtins.replaceStrings
    [ "@apps@" "@shipDeploy@" "@shipState@" "@prodcopy@" ]
    [
      (lib.escapeShellArgs apps)
      (lib.escapeShellArg "${keisi-ship-deploy}/bin/keisi-ship-deploy")
      (import ./keisi-ship-state.nix { inherit lib coreutils; })
      (import ./keisi-prodcopy.nix { inherit lib; inherit (prodCopy) markerDir loadDir; })
    ]
    (builtins.readFile ./keisi-hub-auto-deploy.sh);
}
