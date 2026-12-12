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
        keisi.tailnetOnly.enable = true; # 22 and 443 on tailscale0 only
        services.keisi = {
          enable = true;
          wildcardDomain = "staging.example";
          dnsProvider = "cloudflare";
          apps = [ "demo" "private" ];
          restrictedClients = { addresses = [ "100.64.0.2/32" "fd7a:115c:a1e0::2/128" ]; apps = [ "demo" ]; };
        };
        keisi.stagingCopy = { enable = true; apps = [ "demo" ]; };
        boot.loader.grub.enable = false;
        fileSystems."/" = { device = "nodev"; fsType = "tmpfs"; };
      })
      extra
    ];
  }).config.assertions;

  failed = extra: map (a: a.message) (lib.filter (a: !a.assertion) (assertionsOf extra));
  stagingFailed = extra: lib.filter (lib.hasInfix "keisi.stagingCopy") (failed extra);

  refused = {
    "not a tailnet-only box" = { lib, ... }: { keisi.tailnetOnly.enable = lib.mkForce false; };
    "no restricted clients (the marker would keep no one out)" = { lib, ... }: {
      services.keisi.restrictedClients = { addresses = lib.mkForce [ ]; apps = lib.mkForce [ ]; };
    };
    "an app on its own public domain" = { services.keisi.domains.private = "private.example"; };
    "HTTPS open on every interface" = { lib, ... }: { networking.firewall.allowedTCPPorts = lib.mkForce [ 22 443 ]; };
    "HTTP open on every interface" = { lib, ... }: { networking.firewall.allowedTCPPorts = lib.mkForce [ 22 80 ]; };
    # keisi.tailnetOnly forces these lists; a box that forces them too ends up with both.
    "HTTPS in an open port range" = { lib, ... }: { networking.firewall.allowedTCPPortRanges = lib.mkForce [{ from = 400; to = 500; }]; };
    "HTTP/3 (UDP 443) open" = { lib, ... }: { networking.firewall.allowedUDPPorts = lib.mkForce [ 443 ]; };
    "HTTPS open on a public interface" = { networking.firewall.interfaces.ens3.allowedTCPPorts = [ 443 ]; };
    "a trusted public interface" = { networking.firewall.trustedInterfaces = [ "ens3" ]; };
    "Litestream replicating a directory above it" = {
      services.litestream = { enable = true; settings.dbs = [{ dir = "/var/lib/apps/"; }]; };
    };
    "no firewall" = { lib, ... }: { networking.firewall.enable = lib.mkForce false; };
    "Litestream replicating a staging app" = {
      services.litestream = { enable = true; settings.dbs = [{ path = "/var/lib/apps/demo/demo.db"; }]; };
    };
    "a staging app with a Litestream of its own" = {
      services.keisi.litestreamInstances.demo = { package = pkgs.litestream; configFile = "/etc/litestream/demo.yml"; unit = "litestream-demo.service"; };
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
# keisi-home as planned (README "A tailnet-only staging box"): env = "prod",
# a *.staging.keisi.dev wildcard, Mailpit, Litestream for its private apps.
# Not refused.
assert lib.assertMsg
  (failed
    ({ lib, ... }: {
      services.keisi = {
        env = "prod";
        wildcardDomain = lib.mkForce "staging.keisi.dev";
        mailpit = { enable = true; relayEnvironmentFile = "/run/secrets/mailpit-relay"; uiAuth.hashFile = "/run/secrets/mailpit-ui-hash"; };
      };
      services.litestream = { enable = true; settings.dbs = [{ path = "/var/lib/apps/private/private.db"; }]; };
    }) == [ ]) "keisi-stage-guard: the planned keisi-home (prod env, staging.keisi.dev wildcard, Mailpit, Litestream for other apps) was refused";
pkgs.runCommand "keisi-stage-guard" { } ''
  echo "keisi.stagingCopy refuses: ${lib.concatStringsSep "; " (builtins.attrNames refused)}" >$out
''
