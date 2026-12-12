{ lib, markerDir, loadDir }:

# The text of keisi-prodcopy.sh with its values filled in: the one copy of the
# "no production copy on this box" check that automatic deploys make
# (keisi-hub-auto-deploy before anything else, and keisi-ship-deploy again
# once it holds the app's lock and once it has the upload).
builtins.replaceStrings
  [ "@markerDir@" "@loadDir@" ]
  [ (lib.escapeShellArg markerDir) (lib.escapeShellArg loadDir) ]
  (builtins.readFile ./keisi-prodcopy.sh)
