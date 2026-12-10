{ lib, writeShellApplication, writeText, runCommand, coreutils, util-linux
, apps                      # app names this box serves (services.keisi.apps)
, keisi-ship-deploy         # the ship user's deploy, which this hands over to
, keisi-approve-verify
, approvalKeys              # [ { name; credentialId; publicKey; } ] (keisi.shipHub.approvalKeys)
, rpId
, origin
, requireUserVerification
, target                    # networking.hostName: the statement's <target>
, hubUser ? "shiphub"       # who issues nonces
, verifyUser ? "shiphub-verify" # the unprivileged user keisi-approve-verify runs as
, nonceDir ? "/var/lib/keisi-ship-hub/nonces" # 0700 shiphub, made by modules/ship.nix
, usedDir ? "/var/lib/keisi-ship-hub/used"    # 0700 root, made by modules/ship.nix
}:

# keisi-hub-deploy: run by root through sudo, for the `shiphub` user only.
# Verifies the approval with keisi-approve-verify (unprivileged), consumes
# the approval's nonce, then execs keisi-ship-deploy with stdin untouched. Its whole configuration (keys,
# rpId, origin, user verification, target) is fixed here, at build time.
# Everything it runs is a fixed store path: its PATH is not inherited.
let
  # The enrolled keys file, "<name> <credid> <pubkey>" per line, in the
  # store (root-owned, read-only). Built only if keisi-approve-verify
  # parses it: a public key that is not a P-256 point fails the build, not
  # every approval at run time.
  keysText = lib.concatMapStrings (k: "${k.name} ${k.credentialId} ${k.publicKey}\n") approvalKeys;
  keysFile = runCommand "keisi-hub-approval-keys" { } ''
    cp ${writeText "keisi-hub-approval-keys-unchecked" keysText} $out
    ${keisi-approve-verify}/bin/keisi-approve-verify check-keys $out
  '';
in
writeShellApplication {
  name = "keisi-hub-deploy";
  # util-linux: logger, flock, setpriv.
  runtimeInputs = [ coreutils util-linux ];
  inheritPath = false;
  text = builtins.replaceStrings
    [ "@apps@" "@shipDeploy@" "@verify@" "@verifyUser@" "@keysFile@" "@rpId@" "@origin@" "@requireUV@" "@target@" "@hubUser@" "@nonceDir@" "@usedDir@" "@shipState@" ]
    [
      (lib.escapeShellArgs apps)
      (lib.escapeShellArg "${keisi-ship-deploy}/bin/keisi-ship-deploy")
      (lib.escapeShellArg "${keisi-approve-verify}/bin/keisi-approve-verify")
      (lib.escapeShellArg verifyUser)
      (lib.escapeShellArg "${keysFile}")
      (lib.escapeShellArg rpId)
      (lib.escapeShellArg origin)
      (if requireUserVerification then "1" else "0")
      (lib.escapeShellArg target)
      (lib.escapeShellArg hubUser)
      (lib.escapeShellArg nonceDir)
      (lib.escapeShellArg usedDir)
      (import ./keisi-ship-state.nix { inherit lib coreutils; })
    ]
    (builtins.readFile ./keisi-hub-deploy.sh);
  passthru = { inherit keysFile; };
}
