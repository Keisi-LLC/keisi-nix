{ lib, writeShellApplication, symlinkJoin, coreutils, util-linux, systemd, sqlite, curl, findutils, gnugrep
, apps                        # keisi.stagingCopy.apps
, maxBytes                    # largest upload keisi-stage-load accepts
, expirySecs                  # how long a production copy stays
, scrubTimeout                # seconds staging-scrub / staging-seed may take
, shipLockDir ? ""            # /var/lib/keisi-ship when the ship user is on
}:

# keisi-stage-load, keisi-stage-reset and keisi-stage-expire: one script
# (keisi-stage.sh), three commands. Run by root. Everything they run is a
# fixed store path: PATH is not inherited.
let
  command = mode: writeShellApplication {
    name = "keisi-stage-${mode}";
    # util-linux: setpriv, flock, logger. findutils: find. gnugrep: grep.
    runtimeInputs = [ coreutils util-linux systemd sqlite curl findutils gnugrep ];
    inheritPath = false;
    text = builtins.replaceStrings
      [ "@mode@" "@apps@" "@maxBytes@" "@expirySecs@" "@scrubTimeout@" "@stateDir@" "@markerDir@" "@shipLockDir@" ]
      [
        mode
        (lib.escapeShellArgs apps)
        (toString maxBytes)
        (toString expirySecs)
        (toString scrubTimeout)
        "/var/lib/keisi-stage" # 0700 root, made by modules/staging-copy.nix
        "/var/lib/keisi-staging" # root 0755, made by the staging host's Caddy config
        (lib.escapeShellArg shipLockDir)
      ]
      (builtins.readFile ./keisi-stage.sh);
  };
in
symlinkJoin {
  name = "keisi-stage";
  paths = map command [ "load" "reset" "expire" ];
}
