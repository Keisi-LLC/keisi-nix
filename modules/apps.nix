{ config, lib, pkgs, ... }:

# services.keisi — the managed static-binary app runner.
#
# One templated systemd unit (`app@<name>`) runs any app the deploy tool drops
# in; Caddy routes to each app's unix socket. Adding an app needs NO rebuild of
# this box — it just deploys a binary (keisi-deploy) and, on a shared box, gets a
# subdomain automatically via the wildcard vhost.
#
#   shared dev/staging box:  services.keisi = { env = "staging"; wildcardDomain = "keisi.co"; dnsProvider = "digitalocean"; };
#   dedicated prod box:      services.keisi = { env = "prod"; domains.kirkpatrick = "kirkpatrick.app"; };

let
  inherit (lib) mkOption mkEnableOption types mkIf mkMerge mapAttrs' nameValuePair optionalAttrs optionalString;
  cfg = config.services.keisi;
in
{
  # keisi-ship's `ship` user (off until keisi.shipKeys is set).
  imports = [ ./ship.nix ];

  options.services.keisi = {
    enable = mkEnableOption "the keisi managed app runner";

    package = mkOption {
      type = types.package;
      default = pkgs.callPackage ../pkgs/keisi-deploy.nix { };
      defaultText = lib.literalExpression "pkgs.callPackage ../pkgs/keisi-deploy.nix { }";
      description = "The keisi-deploy package (replaceable in tests).";
    };

    apps = mkOption {
      type = types.listOf (types.strMatching "[a-z][a-z0-9-]{0,31}");
      default = builtins.attrNames cfg.domains;
      defaultText = lib.literalExpression "builtins.attrNames config.services.keisi.domains";
      example = [ "sharedgrove" "events" ];
      description = ''
        The apps this box runs. keisi-ship's `ship` key (keisi.shipKeys) can
        deploy these and no others; the list is fixed when the box is built.
        Must include every app in `domains` (the default is exactly those).
        Apps reached only through the wildcard vhost have to be listed here.
      '';
    };

    env = mkOption {
      type = types.enum [ "staging" "prod" ];
      default = "staging";
      description = "APP_ENV injected into every app on this box.";
    };

    wildcardDomain = mkOption {
      type = types.nullOr types.str;
      default = null;
      example = "keisi.co";
      description = ''
        Shared box: serve `*.<domain>` and route `<app>.<domain>` → that app's
        socket, so a newly-deployed app is instantly reachable with no rebuild.
        Requires a DNS-01 wildcard cert (see dnsProvider).
      '';
    };

    dnsProvider = mkOption {
      type = types.nullOr types.str;
      default = null;
      example = "cloudflare";
      description = "Caddy DNS plugin name for the wildcard cert (DNS-01). Needed when wildcardDomain is set. Also set the Caddy package with that plugin + a CADDY_DNS_TOKEN env (see the host examples).";
    };

    noindex = mkOption {
      type = types.bool;
      default = true;
      description = "Add X-Robots-Tag noindex on the wildcard (dev) vhost so throwaway apps aren't indexed.";
    };

    domains = mkOption {
      type = types.attrsOf types.str;
      default = { };
      example = { kirkpatrick = "kirkpatrick.app"; };
      description = "Dedicated/prod box: map <app> → its real FQDN. Each gets an auto-TLS vhost to that app's socket.";
    };

    domainsDnsChallenge = mkOption {
      type = types.bool;
      default = false;
      description = ''
        Issue the `domains` certificates over DNS-01 instead of Caddy's
        default challenges.

        Needed when a domain sits behind a proxy (Cloudflare "orange cloud").
        A proxy terminates TLS, so TLS-ALPN-01 never reaches the origin;
        HTTP-01 may work, but depends on proxy settings outside this repo and
        fails at RENEWAL months later rather than at issuance. DNS-01 proves
        control by writing a TXT record, so it is indifferent to how traffic
        reaches the origin — or whether it reaches it at all.

        Requires dnsProvider and a CADDY_DNS_TOKEN whose scope covers EVERY
        zone in `domains`. A token missing one zone breaks that domain's
        renewal silently, ~60 days later.
      '';
    };
  };

  config = mkIf cfg.enable (mkMerge [
    {
      # ── One shared, sandboxed runtime user for all app instances ─────────
      # (On a shared dev box this trades per-app isolation for simplicity; a
      # prod box runs a single app, so `apps` effectively IS that app's user.)
      users.users.apps = { isSystemUser = true; group = "apps"; };
      users.groups.apps = { };
      users.users.caddy.extraGroups = [ "apps" ]; # so Caddy can reach the sockets

      systemd.tmpfiles.rules = [
        "d /opt/apps     0755 root root -"
        "d /var/lib/apps 0750 apps apps -"
        "d /etc/apps     0750 root apps -"
      ];

      assertions = [{
        assertion = lib.all (app: builtins.elem app cfg.apps) (builtins.attrNames cfg.domains);
        message = "services.keisi.apps must include every app in services.keisi.domains.";
      }];

      # `keisi-deploy` on PATH; deploy user runs it via (passwordless) sudo.
      environment.systemPackages = [ cfg.package pkgs.sqlite ];

      # Start every deployed app at boot. Template instances (app@<name>)
      # can't be persistently `systemctl enable`d without an [Install]
      # section, and NixOS regenerates /etc/systemd/system on every switch —
      # so instead, anything with a release under /opt/apps gets started here.
      systemd.services.keisi-apps-boot = {
        description = "start all deployed keisi apps";
        wantedBy = [ "multi-user.target" ];
        after = [ "network-online.target" ];
        wants = [ "network-online.target" ];
        serviceConfig = { Type = "oneshot"; RemainAfterExit = true; };
        script = ''
          for d in /opt/apps/*/; do
            app="$(basename "$d")"
            [ -e "$d/current" ] || continue
            ${pkgs.systemd}/bin/systemctl start "app@$app.service" --no-block
          done
        '';
      };

      # ── The templated per-app unit (enabled per instance by keisi-deploy) ───
      systemd.services."app@" = {
        description = "keisi app %i";

        # Only start once keisi-deploy has actually dropped a release. A
        # failed condition is "skipped", not "failed", so activation stays
        # green for an app that is configured but not yet deployed —
        # env file present, binary absent. Without this, anything that asks
        # systemd to start app@<name> (sops restartUnits on the app's env
        # secret, say) turns a first-time setup into a failed rebuild with
        # ExecStart=203/EXEC.
        unitConfig.ConditionPathExists = "/opt/apps/%i/current";
        after = [ "network-online.target" ];
        wants = [ "network-online.target" ];
        serviceConfig = {
          ExecStart = "/opt/apps/%i/current";
          # Blocks "started" until the socket answers /healthz → a broken
          # binary fails to activate and keisi-deploy rolls back.
          # A wait-LOOP, not curl --retry: before the app finishes booting
          # (e.g. first-boot migrations) the socket file doesn't EXIST yet —
          # that's ENOENT, which --retry-connrefused does NOT retry, so a bare
          # curl fails instantly and systemd kills the app mid-migration.
          ExecStartPost = "${pkgs.writeShellScript "keisi-health-gate" ''
            sock="/run/apps/$1/app.sock"
            for _ in $(seq 1 60); do
              ${pkgs.curl}/bin/curl -sf --unix-socket "$sock" http://localhost/healthz >/dev/null 2>&1 && exit 0
              sleep 1
            done
            echo "keisi-health-gate: $sock never answered /healthz" >&2
            exit 1
          ''} %i";
          User = "apps";
          Group = "apps";
          UMask = "0007"; # socket is group-accessible so Caddy can connect
          # Run from the app's state dir so relative paths (an app's "data"
          # dir, a default sqlite filename) land somewhere writable instead
          # of / (read-only under ProtectSystem=strict).
          WorkingDirectory = "/var/lib/apps/%i";
          EnvironmentFile = "-/etc/apps/%i.env"; # optional secrets
          Environment = [
            "APP_ADDR=/run/apps/%i/app.sock"
            "APP_DB=/var/lib/apps/%i/%i.db"
            "APP_ENV=${cfg.env}"
            "APP_TRUSTED_PROXY=true"
          ];
          RuntimeDirectory = "apps/%i"; # /run/apps/<app>/
          RuntimeDirectoryMode = "0750";
          StateDirectory = "apps/%i"; # /var/lib/apps/<app>/
          StateDirectoryMode = "0750";

          # hardened profile (free for CGO-free static binaries)
          NoNewPrivileges = true;
          PrivateTmp = true;
          PrivateDevices = true;
          ProtectSystem = "strict";
          ProtectHome = true;
          ReadWritePaths = [ "/var/lib/apps" ];
          CapabilityBoundingSet = "";
          RestrictAddressFamilies = [ "AF_INET" "AF_INET6" "AF_UNIX" ];
          SystemCallFilter = [ "@system-service" ];
          MemoryDenyWriteExecute = true;
          LockPersonality = true;
          RestrictNamespaces = true;
          ProtectKernelTunables = true;
          ProtectKernelModules = true;
          ProtectControlGroups = true;
          Restart = "always";
          RestartSec = 2;
        };
      };
    }

    # ── Shared box: one wildcard vhost routes every subdomain by socket ────
    (mkIf (cfg.wildcardDomain != null) {
      assertions = [{
        assertion = cfg.dnsProvider != null;
        message = "services.keisi.wildcardDomain requires dnsProvider (Caddy DNS-01 wildcard cert).";
      }];
      services.caddy = {
        enable = true;
        virtualHosts."*.${cfg.wildcardDomain}".extraConfig = ''
          tls {
            dns ${cfg.dnsProvider} {env.CADDY_DNS_TOKEN}
          }
          ${optionalString cfg.noindex ''header X-Robots-Tag "noindex, nofollow"''}
          reverse_proxy unix//run/apps/{http.request.host.labels.2}/app.sock
        '';
      };
    })

    # ── Dedicated/prod box: a normal auto-TLS vhost per real domain ────────
    (mkIf (cfg.domains != { }) {
      assertions = [{
        assertion = !cfg.domainsDnsChallenge || cfg.dnsProvider != null;
        message = "services.keisi.domainsDnsChallenge requires dnsProvider (and a CADDY_DNS_TOKEN covering every zone in services.keisi.domains).";
      }];
      services.caddy = {
        enable = true;
        virtualHosts = mapAttrs' (app: domain:
          nameValuePair domain {
            extraConfig = ''
              ${optionalString cfg.domainsDnsChallenge ''
                tls {
                  dns ${cfg.dnsProvider} {env.CADDY_DNS_TOKEN}
                }
              ''}
              reverse_proxy unix//run/apps/${app}/app.sock
            '';
          }
        ) cfg.domains;
      };
    })
  ]);
}
