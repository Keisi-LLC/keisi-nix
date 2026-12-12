{ lib, writeShellApplication, coreutils, util-linux
, apps                              # app names this box serves (services.keisi.apps)
, keisi-hub-deploy                  # the package it hands approved deploys to
, keisi-hub-auto-deploy ? null      # keisi.shipHub.automatic: the one it hands `auto` requests to; null: they are refused
, backupCheck ? { }                 # services.keisi.backupCheck: the apps `backup <app>` knows
, sudo ? "/run/wrappers/bin/sudo"   # NixOS's setuid wrapper
, nonceDir ? "/var/lib/keisi-ship-hub/nonces" # 0700 shiphub, made by modules/ship.nix
}:

# keisi-receive-hub: the forced command of the `shiphub` user's keys. Checks
# the request, then answers `live <app>`, `build <app>`, `backup <app>` and
# `nonce <app>` itself (as shiphub) or execs keisi-hub-deploy through sudo.
# Its PATH is coreutils and util-linux (flock) only; readlink and sha256sum
# for the state are fixed store paths (keisi-ship-state.nix, the same state
# code keisi-receive uses), and `backup` is judged by the code keisi-deploy
# uses (keisi-backup-state.nix).
#
# The `auto` request is in the script only with keisi-hub-auto-deploy
# (automatic-lines.nix); without it, it is one more malformed command.
writeShellApplication {
  name = "keisi-receive-hub";
  runtimeInputs = [ coreutils util-linux ];
  inheritPath = false;
  text = builtins.replaceStrings
    [ "@apps@" "@hubDeploy@" "@autoDeploy@" "@sudo@" "@nonceDir@" "@shipState@" "@backupState@" ]
    [
      (lib.escapeShellArgs apps)
      (lib.escapeShellArg "${keisi-hub-deploy}/bin/keisi-hub-deploy")
      (lib.escapeShellArg "${keisi-hub-auto-deploy}/bin/keisi-hub-auto-deploy")
      (lib.escapeShellArg sudo)
      (lib.escapeShellArg nonceDir)
      (import ./keisi-ship-state.nix { inherit lib coreutils; })
      (import ./keisi-backup-state.nix { inherit lib; } backupCheck)
    ]
    (import ./automatic-lines.nix { inherit lib; } (keisi-hub-auto-deploy != null) (builtins.readFile ./keisi-receive-hub.sh));
}
