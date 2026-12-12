{ lib }:

# The "#auto#" lines of keisi-receive-hub.sh and keisi-ship-deploy.sh: what
# keisi.shipHub.automatic adds to them, written where it goes.
#
#   automaticLines <on> <text>
#
# off   every line starting with "#auto#" is left out, so a box without the
#       option (every production box) gets scripts with no trace of automatic
#       deploys, byte for byte what they were before the option existed
# on    the "#auto#" (and one space) is taken off, and the line is code
on: text:
lib.concatStringsSep "\n" (lib.concatMap
  (line:
    if !(lib.hasPrefix "#auto#" line) then [ line ]
    else lib.optional on (lib.removePrefix " " (lib.removePrefix "#auto#" line)))
  (lib.splitString "\n" text))
