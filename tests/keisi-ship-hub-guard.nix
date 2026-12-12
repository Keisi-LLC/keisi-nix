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
#
# keisi.shipHub.automatic is checked on a staging box (tailnet-only): each
# production trait must fail its own assertion; a production box that turns it
# on is refused; and without it no script or sudo rule mentions it.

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

  # keisi-home's shape: tailnet-only, a wildcard domain, automatic deploys.
  # Its apps replicated by Litestream, and no perAppUsers: neither is refused.
  staging = extra: {
    imports = [
      ({ lib, ... }: {
        networking.hostName = lib.mkForce "keisi-home";
        keisi.tailnetOnly.enable = true; # 22 and 443 on tailscale0 only
        keisi.shipHub.automatic = true;
        services.keisi = {
          env = "prod";
          wildcardDomain = "staging.example";
          dnsProvider = "cloudflare";
          restrictedClients = { addresses = [ "100.64.0.2/32" "fd7a:115c:a1e0::2/128" ]; apps = [ "demo" ]; };
        };
        services.litestream = { enable = true; settings.dbs = [{ path = "/var/lib/apps/demo/demo.db"; }]; };
      })
      extra
    ];
  };

  # What each is refused for: part of the message of the assertion it must fail.
  noKeys = "keisi.shipHub.automatic is on but keisi.shipHub.keys is empty";
  copies = "keisi.shipHub.automatic: keisi.stagingCopy is enabled";
  notTailnet = "keisi.shipHub.automatic: deploys without an approval are for a";
  ownDomains = "keisi.shipHub.automatic: this box serves apps on their own public";
  publicBox = "keisi.shipHub.automatic: this box has HTTP or HTTPS open beyond";
  autoRefused = {
    "no hub key" = { why = noKeys; box = { lib, ... }: { keisi.shipHub.keys = lib.mkForce [ ]; }; };
    "production copies" = {
      why = copies;
      box = { lib, ... }: {
        keisi.stagingCopy = { enable = true; apps = [ "demo" ]; };
        services.litestream.enable = lib.mkForce false;
      };
    };
    "production copies, with no hub key" = {
      why = copies;
      box = { lib, ... }: { keisi.shipHub.keys = lib.mkForce [ ]; keisi.stagingCopy = { enable = true; apps = [ "demo" ]; }; };
    };
    "not a tailnet-only box" = { why = notTailnet; box = { lib, ... }: { keisi.tailnetOnly.enable = lib.mkForce false; }; };
    "not a tailnet-only box, though nothing public is open" = {
      why = notTailnet;
      box = { lib, ... }: { keisi.tailnetOnly.enable = lib.mkForce false; networking.firewall.allowedTCPPorts = lib.mkForce [ 22 ]; };
    };
    "an app on its own public domain" = { why = ownDomains; box = { services.keisi.domains.demo = "demo.example"; }; };
    "HTTPS open on every interface" = { why = publicBox; box = { lib, ... }: { networking.firewall.allowedTCPPorts = lib.mkForce [ 22 443 ]; }; };
    "HTTP open on every interface" = { why = publicBox; box = { lib, ... }: { networking.firewall.allowedTCPPorts = lib.mkForce [ 80 ]; }; };
    "HTTPS in an open port range" = { why = publicBox; box = { lib, ... }: { networking.firewall.allowedTCPPortRanges = lib.mkForce [{ from = 400; to = 500; }]; }; };
    "HTTP/3 (UDP 443) open" = { why = publicBox; box = { lib, ... }: { networking.firewall.allowedUDPPorts = lib.mkForce [ 443 ]; }; };
    "HTTPS open on a public interface" = { why = publicBox; box = { networking.firewall.interfaces.ens3.allowedTCPPorts = [ 443 ]; }; };
    "a trusted public interface" = { why = publicBox; box = { networking.firewall.trustedInterfaces = [ "ens3" ]; }; };
    "no firewall" = { why = publicBox; box = { lib, ... }: { networking.firewall.enable = lib.mkForce false; }; };
  };
  autoNotRefused = lib.filter
    (name: !(lib.any (lib.hasInfix autoRefused.${name}.why) (failed (staging autoRefused.${name}.box))))
    (builtins.attrNames autoRefused);

  # keisi-ovh's shape with automatic turned on: refused three times over.
  production = {
    keisi.shipHub.automatic = true;
    services.keisi.domains.demo = "demo.example";
  };
  productionMissed = lib.filter (why: !(lib.any (lib.hasInfix why) (failed production))) [ notTailnet ownDomains publicBox ];

  stagingFailures = failed (staging { });
  # The shiphub user's commands, as sudo has them, and its forced command.
  hubCommands = c: map (r: r.command) (lib.concatMap (r: r.commands) (lib.filter (r: r.users == [ "shiphub" ]) c.security.sudo.extraRules));
  forced = c: lib.concatStringsSep "\n" c.users.users.shiphub.openssh.authorizedKeys.keys;
  stagingConfig = config (staging { });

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
assert lib.assertMsg (!good.keisi.shipHub.automatic)
  "keisi-ship-hub-guard: keisi.shipHub.automatic is not off by default";
assert lib.assertMsg (stagingFailures == [ ])
  "keisi-ship-hub-guard: the staging box with keisi.shipHub.automatic fails assertions: ${lib.concatStringsSep "; " stagingFailures}";
assert lib.assertMsg (autoNotRefused == [ ])
  "keisi-ship-hub-guard: keisi.shipHub.automatic did not refuse (with its own message): ${lib.concatStringsSep "; " autoNotRefused}";
assert lib.assertMsg (productionMissed == [ ])
  "keisi-ship-hub-guard: a production box with keisi.shipHub.automatic was not refused for: ${lib.concatStringsSep "; " productionMissed}";
assert lib.assertMsg (lib.length (hubCommands good) == 1 && lib.length (hubCommands stagingConfig) == 2)
  "keisi-ship-hub-guard: shiphub must have one sudo command, and two with keisi.shipHub.automatic";
pkgs.runCommand "keisi-ship-hub-guard" { } ''
  # Without keisi.shipHub.automatic, neither the forced command nor what it
  # may run as root has any trace of automatic deploys; with it, both do.
  forced() { grep -o '/nix/store/[^"]*/bin/keisi-receive-hub' "$1" | head -n 1; }
  if grep -il auto "$(forced ${pkgs.writeText "forced-off" (forced good)})" ${toString (hubCommands good)}; then
    echo "a box without keisi.shipHub.automatic mentions automatic deploys" >&2; exit 1
  fi
  grep -q 'auto_req=' "$(forced ${pkgs.writeText "forced-on" (forced stagingConfig)})"
  grep -lq 'automatic deploy of' ${toString (hubCommands stagingConfig)}

  # The keys file the module would build from offCurve: check-keys refuses it.
  printf '%s %s %s\n' ${offCurve.name} ${offCurve.credentialId} ${offCurve.publicKey} >bad
  if ${verify}/bin/keisi-approve-verify check-keys bad 2>err; then
    echo "check-keys accepted a point not on the curve" >&2; exit 1
  fi
  grep -q 'not a P-256 point' err
  printf '%s %s %s\n' ${keyA.name} ${keyA.credentialId} ${keyA.publicKey} >good
  ${verify}/bin/keisi-approve-verify check-keys good
  echo "keisi.shipHub refuses: ${lib.concatStringsSep "; " (builtins.attrNames refused)}; check-keys refuses a point off the curve; keisi.shipHub.automatic refuses: ${lib.concatStringsSep "; " (builtins.attrNames autoRefused)}" >$out
''
