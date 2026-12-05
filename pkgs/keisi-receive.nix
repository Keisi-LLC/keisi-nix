{ lib, writeShellApplication
, apps                              # app names this box serves (services.keisi.apps)
, keisi-ship-deploy                 # the package it hands requests to
, sudo ? "/run/wrappers/bin/sudo"   # NixOS's setuid wrapper
}:

# keisi-receive: the forced command of the `ship` user's keys. Checks the
# request, then execs keisi-ship-deploy through sudo. Nothing on PATH is used.
writeShellApplication {
  name = "keisi-receive";
  inheritPath = false;
  text = builtins.replaceStrings
    [ "@apps@" "@shipDeploy@" "@sudo@" ]
    [
      (lib.escapeShellArgs apps)
      (lib.escapeShellArg "${keisi-ship-deploy}/bin/keisi-ship-deploy")
      (lib.escapeShellArg sudo)
    ]
    (builtins.readFile ./keisi-receive.sh);
}
