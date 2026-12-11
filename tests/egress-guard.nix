{ pkgs, self, sops-nix, nixpkgs }:

# services.keisi.egress refuses bad configurations at evaluation time
# (modules/egress.nix), and a box without it is left as it was. Evaluation
# only; no VM:
#
#   nix build .#checks.x86_64-linux.egress-guard
#
# Each refused case changes one thing in an otherwise good box and expects
# a failed services.keisi.egress assertion; the good box must have none.

let
  inherit (pkgs) lib;

  systemOf = extra: nixpkgs.lib.nixosSystem {
    inherit (pkgs.stdenv.hostPlatform) system;
    modules = [
      self.nixosModules.base
      self.nixosModules.apps
      sops-nix.nixosModules.sops
      {
        keisi.caddyEmail = "test@example.invalid";
        services.keisi = {
          enable = true;
          domains = { citadel = "citadel.example"; bresson = "bresson.example"; };
          apps = [ "citadel" "bresson" "plain" ];
        };
        boot.loader.grub.enable = false;
        fileSystems."/" = { device = "nodev"; fsType = "tmpfs"; };
      }
      extra
    ];
  };
  good = {
    services.keisi.egress.apps = {
      citadel = {
        address = "127.0.10.1";
        mode = "log";
        allow = [ "keisi-citadel.s3.us-west-004.backblazeb2.com" "api.resend.com" "smtp.resend.com:465" "1.2.3.4" "[2001:db8::1]:8443" ];
        forwards."1025" = "127.0.0.1:1025";
        privateNetworks = [ "100.64.0.0/10" "fd7a:115c:a1e0::/48" ];
      };
      bresson = {
        address = "127.0.10.20";
        mode = "enforce";
        allow = [ "api.example.com:443" ];
        runPaths = [ "/run/secrets/bresson-key" "-/run/keys" ];
      };
    };
  };

  failed = extra: map (a: a.message) (lib.filter (a: !a.assertion) (systemOf extra).config.assertions);
  egressFailed = extra: lib.filter (lib.hasInfix "services.keisi.egress") (failed ({ imports = [ good extra ]; }));

  # plain, at a free address unless a case says otherwise
  app = name: settings: { services.keisi.egress.apps.${name} = { address = "127.0.10.3"; } // settings; };
  refused = {
    "an app the box does not run" = app "nope" { mode = "log"; };
    "an uppercase host" = app "plain" { mode = "log"; allow = [ "API.example.com" ]; };
    "a wildcard host" = app "plain" { mode = "log"; allow = [ "*.example.com" ]; };
    "a URL" = app "plain" { mode = "log"; allow = [ "https://api.example.com" ]; };
    "a path" = app "plain" { mode = "log"; allow = [ "api.example.com/x" ]; };
    "port 0" = app "plain" { mode = "log"; allow = [ "api.example.com:0" ]; };
    "port 65536" = app "plain" { mode = "log"; allow = [ "api.example.com:65536" ]; };
    "a numeric last label" = app "plain" { mode = "log"; allow = [ "127.1" ]; };
    "an IPv6 address without brackets" = app "plain" { mode = "log"; allow = [ "2001:db8::1" ]; };
    "a label starting with '-'" = app "plain" { mode = "log"; allow = [ "-x.example.com" ]; };
    "an empty label" = app "plain" { mode = "log"; allow = [ "a..example.com" ]; };
    "a network without a length" = app "plain" { mode = "log"; privateNetworks = [ "10.0.0.0" ]; };
    "a forward below 1024" = app "plain" { mode = "log"; forwards."25" = "127.0.0.1:25"; };
    "a forward on the proxy port" = app "plain" { mode = "log"; forwards."3128" = "127.0.0.1:25"; };
    "a forward to a name" = app "plain" { mode = "log"; forwards."1025" = "localhost:1025"; };
    "an address outside 127.0.10.0/24" = app "plain" { mode = "log"; address = "127.0.0.1"; };
    "address .0" = app "plain" { mode = "log"; address = "127.0.10.0"; };
    "address .255" = app "plain" { mode = "log"; address = "127.0.10.255"; };
    "the same address twice" = app "plain" { mode = "log"; address = "127.0.10.1"; };
    "a run path outside /run" = app "plain" { mode = "enforce"; runPaths = [ "/etc/shadow" ]; };
    "a run path with .." = app "plain" { mode = "enforce"; runPaths = [ "/run/../etc" ]; };
    "a run path with :" = app "plain" { mode = "enforce"; runPaths = [ "/run/a:/run/b" ]; };
    "another app's sockets" = app "plain" { mode = "enforce"; runPaths = [ "/run/apps/citadel" ]; };
    "a proxy port below 1024" = { services.keisi.egress.proxyPort = 80; };
  };

  goodSystem = systemOf good;
  goodFailures = failed good;
  notRefused = lib.filter (name: egressFailed refused.${name} == [ ]) (builtins.attrNames refused);

  svc = goodSystem.config.systemd.services;
  plainSystem = (systemOf { }).config.systemd.services;
  bressonPg = (systemOf { imports = [ good ]; services.keisi.postgres.databases = [ "bresson" ]; }).config;
  citadelPg = (systemOf { imports = [ good ]; services.keisi.postgres.databases = [ "citadel" ]; }).config;
  nftablesHost = (systemOf { imports = [ good ]; networking.nftables.enable = true; }).config;
  # No address: no default, an evaluation error.
  noAddress = builtins.tryEval
    (systemOf { services.keisi.egress.apps.plain.mode = "log"; }).config.systemd.services."app@plain".environment.KEISI_EGRESS_ADDR;
  bresson = svc."app@bresson".serviceConfig;
  citadel = svc."app@citadel".serviceConfig;
in
assert lib.assertMsg (goodFailures == [ ])
  "egress-guard: the good box fails assertions: ${lib.concatStringsSep "; " goodFailures}";
assert lib.assertMsg (notRefused == [ ])
  "egress-guard: services.keisi.egress did not refuse: ${lib.concatStringsSep "; " notRefused}";
assert lib.assertMsg (!noAddress.success) "egress-guard: an app without an address was accepted";
# Addresses: as given.
assert svc."app@bresson".environment.KEISI_EGRESS_ADDR == "127.0.10.20";
assert svc."app@citadel".environment.HTTPS_PROXY == "http://127.0.10.1:3128";
assert bresson.IPAddressAllow == "127.0.10.20/32";
assert goodSystem.config.systemd.sockets.keisi-egress.listenStreams
  == [ "127.0.10.20:3128" "127.0.10.1:3128" "127.0.10.1:1025" ];
# No binding of IP addresses: none in enforce, no TCP in log mode.
assert bresson.SocketBindDeny == "any" && citadel.SocketBindDeny == [ "ipv4:tcp" "ipv6:tcp" ];
# enforce: a PID namespace of its own (no /proc/<pid>/root into the full /run).
assert bresson.PrivatePIDs && !(citadel ? PrivatePIDs);
# The sync's lock: root's only.
assert lib.elem "f /var/lib/keisi-egress-nft/lock 0600 root root -" goodSystem.config.systemd.tmpfiles.rules;
assert goodSystem.config.systemd.services.keisi-egress-nft.serviceConfig.TimeoutStartSec == 60;
# enforce: a /run of its own, with what it needs (and runPaths) bound back in.
assert bresson.TemporaryFileSystem == [ "/run:ro" "/nix/var:ro" ];
assert bresson.BindPaths == [ "/run/apps/%i" ];
assert bresson.BindReadOnlyPaths == [ "-/run/systemd/journal" "/run/secrets/bresson-key" "-/run/keys" ];
assert !(citadel ? IPAddressDeny) && !(citadel ? TemporaryFileSystem); # log mode
# A database: /run/postgresql, kept across PostgreSQL restarts; only for enforce.
assert lib.elem "/run/postgresql" bressonPg.systemd.services."app@bresson".serviceConfig.BindReadOnlyPaths;
assert bressonPg.systemd.services.postgresql.serviceConfig.RuntimeDirectoryPreserve == "yes";
assert !(citadelPg.systemd.services.postgresql.serviceConfig ? RuntimeDirectoryPreserve);
# The guard: part of networking.nftables when it is on, else keisi-egress-nft's.
assert nftablesHost.networking.nftables.tables ? keisi-egress-guard;
assert !(goodSystem.config.networking.nftables.tables ? keisi-egress-guard);
assert !(svc ? "app@plain"); # not configured: the template alone
# A box without services.keisi.egress: nothing of it at all.
assert lib.assertMsg (!(plainSystem ? keisi-egress) && !(plainSystem ? keisi-egress-nft)
  && !(plainSystem ? "app@citadel") && !(plainSystem ? "app@bresson")
  && !((systemOf { }).config.systemd.sockets ? keisi-egress))
  "egress-guard: a box without services.keisi.egress got some of it";
pkgs.runCommand "egress-guard" { } ''
  echo "services.keisi.egress refuses: ${lib.concatStringsSep "; " (builtins.attrNames refused)}; an app without an address" >$out
''
