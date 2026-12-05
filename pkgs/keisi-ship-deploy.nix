{ lib, writeShellApplication, coreutils, systemd
, apps            # app names this box serves (services.keisi.apps)
, keisi-deploy    # the keisi-deploy package
, maxBytes ? 536870912 # 512 MiB
}:

# keisi-ship-deploy: run by root through sudo, for the `ship` user only. Reads
# the binary from stdin, checks it, then runs keisi-deploy in its own unit.
# Everything it runs is a fixed store path: its PATH is not inherited.
writeShellApplication {
  name = "keisi-ship-deploy";
  runtimeInputs = [ coreutils systemd ];
  inheritPath = false;
  text = builtins.replaceStrings
    [ "@apps@" "@maxBytes@" "@keisiDeploy@" "@deployPath@" ]
    [
      (lib.escapeShellArgs apps)
      (toString maxBytes)
      (lib.escapeShellArg "${keisi-deploy}/bin/keisi-deploy")
      "/run/current-system/sw/bin"
    ]
    (builtins.readFile ./keisi-ship-deploy.sh);
}
