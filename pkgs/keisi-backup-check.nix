{ lib, writeShellApplication, coreutils, systemd
, checks # services.keisi.backupCheck
}:

# keisi-backup-check: the command a person runs on the box
# (modules/backup-check.nix). The work is done by each app's unit.
writeShellApplication {
  name = "keisi-backup-check";
  runtimeInputs = [ coreutils systemd ];
  inheritPath = false;
  text = builtins.replaceStrings
    [ "@apps@" "@backupState@" ]
    [
      (lib.escapeShellArgs (builtins.attrNames checks))
      (import ./keisi-backup-state.nix { inherit lib; } checks)
    ]
    (builtins.readFile ./keisi-backup-check.sh);
}
