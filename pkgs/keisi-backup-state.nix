{ lib }:

# The text of keisi-backup-state.sh for a box's services.keisi.backupCheck:
# the one copy of "is this app's off-site copy proven, and recently enough?",
# spliced into every script that asks. It needs coreutils' date on PATH.
checks: # { <app> = { maxAgeHours; ... }; }
builtins.replaceStrings
  [ "@maxAges@" ]
  [ (lib.concatStringsSep " " (lib.mapAttrsToList (app: c: "[${lib.escapeShellArg app}]=${toString c.maxAgeHours}") checks)) ]
  (builtins.readFile ./keisi-backup-state.sh)
