{ lib
, writeShellApplication
, symlinkJoin
, coreutils
, util-linux
, systemd
, sqlite
, curl
, findutils
, gnugrep
, diffutils
, apps                        # keisi.stagingCopy.apps
, maxBytes                    # largest upload keisi-stage-load accepts
, appEnv                      # services.keisi.env: APP_ENV on app@ units
, expirySecs                  # how long a production copy stays
, scrubTimeout                # seconds staging-scrub / staging-seed may take
, markerDir                   # services.keisi.restrictedClients.prodCopyDir
, shipLockDir ? ""            # /var/lib/keisi-ship when the ship user is on
, mailpitPurge ? false        # keisi-mailpit-purge exists (Mailpit + restrictedClients)
}:

# keisi-stage-load, keisi-stage-reset and keisi-stage-expire: one script
# (keisi-stage.sh), three commands. Run by root. Everything they run is a
# fixed store path: PATH is not inherited.
let
  command = mode: writeShellApplication {
    name = "keisi-stage-${mode}";
    # util-linux: setpriv, flock, logger. findutils: find. gnugrep: grep. diffutils: cmp.
    runtimeInputs = [ coreutils util-linux systemd sqlite curl findutils gnugrep diffutils ];
    inheritPath = false;
    text = builtins.replaceStrings
      [ "@mode@" "@apps@" "@maxBytes@" "@appEnv@" "@expirySecs@" "@scrubTimeout@" "@stateDir@" "@markerDir@" "@shipLockDir@" "@mailpitPurge@" ]
      [
        mode
        (lib.escapeShellArgs apps)
        (toString maxBytes)
        (lib.escapeShellArg appEnv)
        (toString expirySecs)
        (toString scrubTimeout)
        "/var/lib/keisi-stage" # 0700 root, made by modules/staging-copy.nix
        (lib.escapeShellArg markerDir) # root 0755, made by services.keisi.restrictedClients
        (lib.escapeShellArg shipLockDir)
        (if mailpitPurge then "1" else "''")
      ]
      (builtins.readFile ./keisi-stage.sh);
  };
in
symlinkJoin {
  name = "keisi-stage";
  paths = map command [ "load" "reset" "expire" ];
}
