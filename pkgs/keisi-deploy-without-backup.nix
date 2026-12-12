{ lib, writeShellApplication, coreutils, util-linux
, apps ? [ ] # services.keisi.apps
}:

# keisi-deploy-without-backup: one deploy past keisi-deploy's backup checks.
# In the box's system packages (modules/apps.nix), for root by hand only: no
# sudoers rule names it, so neither `ship` nor `shiphub` can run it.
writeShellApplication {
  name = "keisi-deploy-without-backup";
  # util-linux: logger.
  runtimeInputs = [ coreutils util-linux ];
  inheritPath = false;
  text = builtins.replaceStrings [ "@apps@" ] [ (lib.escapeShellArgs apps) ]
    (builtins.readFile ./keisi-deploy-without-backup.sh);
}
