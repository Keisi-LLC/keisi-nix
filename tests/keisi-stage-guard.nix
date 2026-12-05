{ pkgs, self, sops-nix, nixpkgs }:

# keisi.stagingCopy refuses to evaluate on a box that looks like it runs
# production apps (modules/staging-copy.nix). Evaluation only; no VM:
#
#   nix build .#checks.x86_64-linux.keisi-stage-guard
#
# Each case adds one production trait to an otherwise good staging box and
# expects a failed keisi.stagingCopy assertion; the good box must have none.

let
  inherit (pkgs) lib;

  assertionsOf = extra: (nixpkgs.lib.nixosSystem {
    inherit (pkgs.stdenv.hostPlatform) system;
    modules = [
      self.nixosModules.base
      self.nixosModules.apps
      sops-nix.nixosModules.sops
      ({ lib, ... }: {
        networking.hostName = "staging";
        keisi.caddyEmail = "test@example.invalid";
        services.keisi = { enable = true; apps = [ "demo" "private" ]; };
        keisi.stagingCopy = { enable = true; apps = [ "demo" ]; };
        networking.firewall.allowedTCPPorts = lib.mkForce [ 22 ];
        networking.firewall.interfaces.tailscale0.allowedTCPPorts = [ 22 443 ];
        services.caddy.enable = true; # real boxes have it (domains or wildcardDomain)
        boot.loader.grub.enable = false;
        fileSystems."/" = { device = "nodev"; fsType = "tmpfs"; };
      })
      extra
    ];
  }).config.assertions;

  failed = extra: map (a: a.message) (lib.filter (a: !a.assertion) (assertionsOf extra));
  stagingFailed = extra: lib.filter (lib.hasInfix "keisi.stagingCopy") (failed extra);

  refused = {
    "an app on its own public domain" = { services.keisi.domains.private = "private.example"; };
    "HTTPS open on every interface" = { lib, ... }: { networking.firewall.allowedTCPPorts = lib.mkForce [ 22 443 ]; };
    "HTTP open on every interface" = { lib, ... }: { networking.firewall.allowedTCPPorts = lib.mkForce [ 22 80 ]; };
    "HTTPS in an open port range" = { networking.firewall.allowedTCPPortRanges = [{ from = 400; to = 500; }]; };
    "HTTP/3 (UDP 443) open" = { networking.firewall.allowedUDPPorts = [ 443 ]; };
    "HTTPS open on a public interface" = { networking.firewall.interfaces.ens3.allowedTCPPorts = [ 443 ]; };
    "a trusted public interface" = { networking.firewall.trustedInterfaces = [ "ens3" ]; };
    "Litestream replicating a directory above it" = {
      services.litestream = { enable = true; settings.dbs = [{ dir = "/var/lib/apps/"; }]; };
    };
    "no firewall" = { lib, ... }: { networking.firewall.enable = lib.mkForce false; };
    "Litestream replicating a staging app" = {
      services.litestream = { enable = true; settings.dbs = [{ path = "/var/lib/apps/demo/demo.db"; }]; };
    };
    "a staging app the box does not run" = { lib, ... }: { keisi.stagingCopy.apps = lib.mkForce [ "demo" "nope" ]; };
    "no staging apps" = { lib, ... }: { keisi.stagingCopy.apps = lib.mkForce [ ]; };
  };

  goodFailures = failed { };
  notRefused = lib.filter (name: stagingFailed refused.${name} == [ ]) (builtins.attrNames refused);
in
assert lib.assertMsg (goodFailures == [ ])
  "keisi-stage-guard: the good staging box fails assertions: ${lib.concatStringsSep "; " goodFailures}";
assert lib.assertMsg (notRefused == [ ])
  "keisi-stage-guard: keisi.stagingCopy did not refuse: ${lib.concatStringsSep "; " notRefused}";
# keisi-home as planned: env = "prod", a *.keisi.dev wildcard, Litestream
# for its private apps, 443 on tailscale0 only. Not refused.
assert lib.assertMsg (failed {
  services.keisi = { env = "prod"; wildcardDomain = "keisi.dev"; dnsProvider = "cloudflare"; };
  services.litestream = { enable = true; settings.dbs = [{ path = "/var/lib/apps/private/private.db"; }]; };
  networking.firewall.trustedInterfaces = [ "lo" ];
} == [ ]) "keisi-stage-guard: the planned keisi-home (prod env, keisi.dev wildcard, Litestream for other apps) was refused";
pkgs.runCommand "keisi-stage-guard" { } ''
  echo "keisi.stagingCopy refuses: ${lib.concatStringsSep "; " (builtins.attrNames refused)}" >$out
''
