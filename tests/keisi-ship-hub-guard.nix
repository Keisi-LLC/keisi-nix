{ pkgs, self, sops-nix, nixpkgs }:

# keisi.shipHub refuses bad configurations (modules/ship.nix). Evaluation
# only, plus one small build; no VM:
#
#   nix build .#checks.x86_64-linux.keisi-ship-hub-guard
#
# Each case changes one thing in an otherwise good configuration and expects
# a failed keisi.shipHub assertion; the good configuration must have none. A
# public key that is well formed but not a point on P-256 passes the
# assertions and fails the build of the enrolled keys file instead: that is
# checked by running the same keisi-approve-verify check-keys on it.

let
  inherit (pkgs) lib;
  keys = import "${pkgs.path}/nixos/tests/ssh-keys.nix" pkgs;

  hubPub = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJNAeqNpHijx/4eoFPx73cyftinMdu/ED47ELO0mpuGS keisi-hub-test";
  keyA = {
    name = "yubikey-a";
    credentialId = "XTymnkmML0_c4FVJGBh4TdygjZgbYaKfZM2v4Yime74";
    publicKey = "BAudFiAtv-Mp7sIVn3bCtOL1sWLAwjs9ajtnxSUE-gp5uRk_RKj2PIuFrNIezRkH1sBqDBQYbBS4kglV5_Ng9oU";
  };
  # The same X with the last character of Y changed: well formed, not on the curve.
  offCurve = keyA // { publicKey = "BAudFiAtv-Mp7sIVn3bCtOL1sWLAwjs9ajtnxSUE-gp5uRk_RKj2PIuFrNIezRkH1sBqDBQYbBS4kglV5_Ng9oA"; };

  config = extra: (nixpkgs.lib.nixosSystem {
    inherit (pkgs.stdenv.hostPlatform) system;
    modules = [
      self.nixosModules.base
      self.nixosModules.apps
      sops-nix.nixosModules.sops
      {
        networking.hostName = "keisi-ovh";
        keisi.caddyEmail = "test@example.invalid";
        keisi.adminKeys = [ keys.snakeOilPublicKey ];
        keisi.shipKeys = [ keys.snakeOilEd25519PublicKey ];
        keisi.shipHub = {
          keys = [ hubPub ];
          approvalKeys = [ keyA ];
          rpId = "keisi-hub.example.ts.net";
          origin = "https://keisi-hub.example.ts.net";
        };
        services.keisi = { enable = true; apps = [ "demo" ]; };
        services.caddy.enable = true;
        boot.loader.grub.enable = false;
        fileSystems."/" = { device = "nodev"; fsType = "tmpfs"; };
      }
      extra
    ];
  }).config;

  failed = extra: map (a: a.message) (lib.filter (a: !a.assertion) (config extra).assertions);
  hubFailed = extra: lib.filter (lib.hasInfix "keisi.shipHub") (failed extra);

  refused = {
    "the hub key is also a ship key" = { lib, ... }: { keisi.shipKeys = lib.mkForce [ "${hubPub}" ]; };
    "the hub key is also a ship key (other comment)" = { lib, ... }: { keisi.shipKeys = lib.mkForce [ "${lib.removeSuffix " keisi-hub-test" hubPub} ship" ]; };
    "the hub key is also an admin key" = { keisi.adminKeys = [ hubPub ]; };
    "the hub key is also an admin key (with options)" = { keisi.adminKeys = [ "from=\"10.0.0.1\" ${hubPub}" ]; };
    "a hub key with options" = { lib, ... }: { keisi.shipHub.keys = lib.mkForce [ "restrict ${hubPub}" ]; };
    "an RSA hub key" = { lib, ... }: { keisi.shipHub.keys = lib.mkForce [ "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ hub" ]; };
    "no approval keys" = { lib, ... }: { keisi.shipHub.approvalKeys = lib.mkForce [ ]; };
    "a bad key name" = { lib, ... }: { keisi.shipHub.approvalKeys = lib.mkForce [ (keyA // { name = "YubiKey A"; }) ]; };
    "a padded credential id" = { lib, ... }: { keisi.shipHub.approvalKeys = lib.mkForce [ (keyA // { credentialId = "${keyA.credentialId}="; }) ]; };
    "a public key that is not 65 bytes" = { lib, ... }: { keisi.shipHub.approvalKeys = lib.mkForce [ (keyA // { publicKey = "BAud"; }) ]; };
    "a compressed public key" = { lib, ... }: { keisi.shipHub.approvalKeys = lib.mkForce [ (keyA // { publicKey = "Ag" + builtins.substring 2 41 keyA.publicKey; }) ]; };
    "a duplicate key" = { lib, ... }: { keisi.shipHub.approvalKeys = lib.mkForce [ keyA (keyA // { name = "yubikey-b"; }) ]; };
    "no rpId" = { lib, ... }: { keisi.shipHub.rpId = lib.mkForce null; };
    "an upper-case rpId" = { lib, ... }: { keisi.shipHub.rpId = lib.mkForce "Keisi-Hub.example.ts.net"; };
    "no origin" = { lib, ... }: { keisi.shipHub.origin = lib.mkForce null; };
    "an origin with a trailing slash" = { lib, ... }: { keisi.shipHub.origin = lib.mkForce "https://keisi-hub.example.ts.net/"; };
    "an http origin" = { lib, ... }: { keisi.shipHub.origin = lib.mkForce "http://keisi-hub.example.ts.net"; };
    "an origin on another host than rpId" = { lib, ... }: { keisi.shipHub.origin = lib.mkForce "https://evil.example"; };
    "an origin that only ends like rpId" = { lib, ... }: { keisi.shipHub.origin = lib.mkForce "https://xkeisi-hub.example.ts.net"; };
    "an upper-case host name" = { lib, ... }: { networking.hostName = lib.mkForce "Keisi-OVH"; };
  };

  good = config { };
  goodFailures = failed { };
  notRefused = lib.filter (name: hubFailed refused.${name} == [ ]) (builtins.attrNames refused);
  verify = pkgs.callPackage ../pkgs/keisi-approve-verify.nix { };
in
assert lib.assertMsg (goodFailures == [ ])
  "keisi-ship-hub-guard: the good configuration fails assertions: ${lib.concatStringsSep "; " goodFailures}";
assert lib.assertMsg (notRefused == [ ])
  "keisi-ship-hub-guard: keisi.shipHub did not refuse: ${lib.concatStringsSep "; " notRefused}";
assert lib.assertMsg (good.keisi.shipHub.requireUserVerification)
  "keisi-ship-hub-guard: requireUserVerification is not on by default";
assert lib.assertMsg (good.users.users ? shiphub && good.users.users ? shiphub-verify)
  "keisi-ship-hub-guard: the good configuration has no shiphub or shiphub-verify user";
pkgs.runCommand "keisi-ship-hub-guard" { } ''
  # The keys file the module would build from offCurve: check-keys refuses it.
  printf '%s %s %s\n' ${offCurve.name} ${offCurve.credentialId} ${offCurve.publicKey} >bad
  if ${verify}/bin/keisi-approve-verify check-keys bad 2>err; then
    echo "check-keys accepted a point not on the curve" >&2; exit 1
  fi
  grep -q 'not a P-256 point' err
  printf '%s %s %s\n' ${keyA.name} ${keyA.credentialId} ${keyA.publicKey} >good
  ${verify}/bin/keisi-approve-verify check-keys good
  echo "keisi.shipHub refuses: ${lib.concatStringsSep "; " (builtins.attrNames refused)}; check-keys refuses a point off the curve" >$out
''
