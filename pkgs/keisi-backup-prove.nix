{ lib, writeShellApplication, coreutils, findutils, sqlite, util-linux
, litestream  # the version that writes the copy
, checks      # services.keisi.backupCheck
, dataUser    # app: the user that owns its data (apps, or app-<app>)
, checkUser   # the user the restore runs as (keisi-backup-check, or restore-<app>)
, config      # Litestream's configuration file
}:

# keisi-backup-prove: the ExecStart of keisi-backup-check-<app>.service
# (modules/backup-check.nix). Its PATH is what is listed here.
writeShellApplication {
  name = "keisi-backup-prove";
  # util-linux: setpriv.
  runtimeInputs = [ coreutils findutils sqlite util-linux litestream ];
  inheritPath = false;
  text = builtins.replaceStrings
    [ "@dataUsers@" "@checkUser@" "@config@" "@backupState@" ]
    [
      (lib.concatMapStringsSep " " (app: "[${lib.escapeShellArg app}]=${lib.escapeShellArg (dataUser app)}") (builtins.attrNames checks))
      (lib.escapeShellArg checkUser)
      (lib.escapeShellArg config)
      (import ./keisi-backup-state.nix { inherit lib; } checks)
    ]
    (builtins.readFile ./keisi-backup-prove.sh);
}
