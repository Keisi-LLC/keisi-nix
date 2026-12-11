{ config, lib, pkgs, ... }:

# keisi.stagingCopy — load a copy of a production SQLite database into a
# staging app, to test a big migration against real data, and take it away
# again. For the staging box (keisi-home) only.
#
#   (Studio) keisi-infra tools/keisi-stage-copy <app>
#              ssh deploy@keisi-ovh:  VACUUM INTO, as the app's user → stdout
#              local: PRAGMA integrity_check, SHA-256
#              ssh deploy@keisi-home: sudo keisi-stage-load <app> <sha256> < copy
#
#   keisi-stage-load <app> <sha256>   (root; pkgs/keisi-stage.sh says how)
#     check the upload (size, SHA-256, integrity) in a root-only directory
#     → marker /var/lib/keisi-staging/prodcopy-<app> → mask (runtime) and stop app@<app>
#     → `<live binary> staging-scrub <copy>` as the app's user (`apps`, or
#       app-<app> with services.keisi.perAppUsers), no network, the copy
#       still in the root-only directory (bound into the unit) → VACUUM
#     → into place (previous db kept in stage-previous/) → unmask, start, health-gated
#   keisi-stage-reset <app>           (root)
#     staging-seed into a root-only directory first → mask, stop → delete
#     everything under /var/lib/apps/<app> → seed in place → remove the marker → start
#   keisi-stage-expire.timer
#     keisi-stage-reset for each marker whose expiry has passed
#
# The marker is services.keisi.restrictedClients' production-copy flag
# (modules/apps.nix): while <prodCopyDir>/prodcopy-<app> exists
# (/var/lib/keisi-staging), Caddy refuses the restricted clients (Forge) that
# app, and while any exists, the Mailpit UI, which then stays refused until
# keisi-mailpit-purge has emptied it. restrictedClients creates the directory
# (root, 0755), so it is required here; keisi-stage-load also refuses to run
# without the directory. The marker holds two lines,
# `loaded=<UTC ISO 8601>` and `expires=<UTC ISO 8601>`, is written before the
# copy's app starts, and is removed only once the copy (and everything the
# app wrote from it) is gone.
#
# Each staging app's binary provides, as part of the same contract:
#   <app> staging-scrub <db-path>   refuse unless APP_STAGING=1 is in the
#                                   environment; migrate the database to the
#                                   binary's schema, then delete pending
#                                   sign-in tokens, sessions, queued outgoing
#                                   mail…; idempotent; non-zero exit on
#                                   failure; on success, the last line on
#                                   stdout is exactly `staging-scrub: ok`
#   <app> staging-seed <db-path>    create a fresh seed database; fails if the
#                                   file exists
# A live binary that does not contain the text `staging-scrub` is refused
# before anything is read (an older binary might ignore the argument and
# exit 0); one whose staging-scrub exits non-zero, or exits 0 without
# `staging-scrub: ok` as its last stdout line, fails the load. Both
# subcommands run with app@<app>'s configuration (its env file, read by
# systemd as root, APP_ENV) plus APP_STAGING=1, with no network
# (pkgs/keisi-stage.sh, "The scrub's environment"). A reset with no seed
# to be had changes nothing, unless a production copy is loaded: that is
# deleted all the same and the app left stopped.
#
# Refuses to evaluate on a box that is not a tailnet-only staging box
# (keisi.tailnetOnly, restrictedClients) or that looks like it runs
# production apps (assertions below): an app on its own public domain; HTTP
# or HTTPS open beyond tailscale0 (globally, on another interface, a trusted
# interface, or no firewall); or Litestream replicating a staging app's
# database. A
# production copy must never be loaded where production lives, and must
# never be replicated into backups that outlive the reset. These are checks
# of the NixOS options, not of the network: hand-written firewall rules
# (extraCommands, nftables) and other backup tools are not seen.

let
  inherit (lib) mkOption mkEnableOption mkIf types;
  cfg = config.keisi.stagingCopy;
  keisiCfg = config.services.keisi;
  rc = keisiCfg.restrictedClients;
  fw = config.networking.firewall;

  keisi-stage = pkgs.callPackage ../pkgs/keisi-stage.nix {
    systemd = config.systemd.package;
    apps = cfg.apps;
    maxBytes = cfg.maxBytes;
    appEnv = keisiCfg.env;
    expirySecs = cfg.expiryDays * 86400;
    scrubTimeout = cfg.scrubTimeoutSec;
    markerDir = rc.prodCopyDir;
    # keisi-ship's per-app locks exist when the `ship` or the `shiphub`
    # user does (modules/ship.nix); both deploy under them.
    shipLockDir = lib.optionalString (config.keisi.shipKeys != [ ] || config.keisi.shipHub.keys != [ ]) "/var/lib/keisi-ship";
    mailpitPurge = keisiCfg.mailpit.enable && rc.addresses != [ ];
    perAppUsers = keisiCfg.perAppUsers;
  };

  # The tailnet is the only way in; loopback is harmless.
  privateIfs = [ "tailscale0" "lo" ];
  publicPorts = [ 80 443 ];
  inRanges = port: lib.any (r: r.from <= port && port <= r.to);
  opens = f: port:
    builtins.elem port (f.allowedTCPPorts or [ ]) || inRanges port (f.allowedTCPPortRanges or [ ])
    || builtins.elem port (f.allowedUDPPorts or [ ]) || inRanges port (f.allowedUDPPortRanges or [ ]);
  publicIfs = lib.filter (i: !(builtins.elem i privateIfs)) (builtins.attrNames fw.interfaces);
  servesPublicly =
    !fw.enable
    || lib.any (opens fw) publicPorts
    || lib.any (i: lib.any (opens fw.interfaces.${i}) publicPorts) publicIfs
    || lib.any (i: !(builtins.elem i privateIfs)) fw.trustedInterfaces;

  # Litestream entries name a database (path) or a directory of them (dir).
  litestreamPaths =
    if config.services.litestream.enable
    then
      lib.concatMap (d: lib.filter (p: p != null) [ (d.path or null) (d.dir or null) ])
        (config.services.litestream.settings.dbs or [ ])
    else [ ];
  # p covers app's data if it is inside /var/lib/apps/<app>/ or above it.
  covers = app: p:
    let
      norm = lib.removeSuffix "/" p;
      data = "/var/lib/apps/${app}";
    in
    norm == data || lib.hasPrefix "${data}/" norm || lib.hasPrefix "${norm}/" data || norm == "";
  replicated = app: lib.any (covers app) litestreamPaths;
in
{
  options.keisi.stagingCopy = {
    enable = mkEnableOption ''
      keisi-stage-load / keisi-stage-reset: production copies of a staging
      app's database, on a staging box only
    '';

    apps = mkOption {
      type = types.listOf types.str;
      default = [ ];
      example = [ "sharedgrove" "citadel" ];
      description = ''
        The staging apps a production copy may be loaded into. Each must be in
        services.keisi.apps and must carry APP_STAGING=1 (in
        /etc/apps/<app>.env or on its unit); keisi-stage-load and
        keisi-stage-reset refuse an app without it, because a reset deletes
        everything under /var/lib/apps/<app>.
      '';
    };

    expiryDays = mkOption {
      type = types.ints.between 1 30;
      default = 3;
      description = "How long a production copy stays before keisi-stage-expire.timer resets the app to its seed.";
    };

    maxBytes = mkOption {
      type = types.ints.positive;
      default = 4 * 1024 * 1024 * 1024;
      description = "Largest database keisi-stage-load accepts, in bytes.";
    };

    scrubTimeoutSec = mkOption {
      type = types.ints.positive;
      default = 1800;
      description = "Seconds `<app> staging-scrub` (and staging-seed) may run before the load (or reset) gives up.";
    };
  };

  config = mkIf cfg.enable {
    assertions = [
      {
        assertion = keisiCfg.enable;
        message = "keisi.stagingCopy needs services.keisi.enable.";
      }
      {
        assertion = cfg.apps != [ ];
        message = "keisi.stagingCopy.enable is set but keisi.stagingCopy.apps is empty.";
      }
      {
        assertion = lib.all (app: builtins.match "[a-z][a-z0-9-]{0,31}" app != null) cfg.apps;
        message = "keisi.stagingCopy.apps: each name must be lower-case letters, digits and '-', start with a letter, and be at most 32 characters.";
      }
      {
        assertion = lib.all (app: builtins.elem app keisiCfg.apps) cfg.apps;
        message = "keisi.stagingCopy.apps must all be in services.keisi.apps.";
      }
      # ── Only on a tailnet-only staging box ─────────────────────────────
      {
        assertion = config.keisi.tailnetOnly.enable;
        message = ''
          keisi.stagingCopy: production copies are for a tailnet-only staging
          box (keisi.tailnetOnly.enable); refusing.
        '';
      }
      {
        assertion = rc.addresses != [ ];
        message = ''
          keisi.stagingCopy: services.keisi.restrictedClients is not set, so
          the production-copy marker (${rc.prodCopyDir}/prodcopy-<app>) would
          keep no one out: Forge would reach the copy like any other client.
          Set restrictedClients.addresses to Forge's tailnet addresses.
        '';
      }
      # ── Not on a box that runs production apps ──────────────────────────
      {
        assertion = keisiCfg.domains == { };
        message = ''
          keisi.stagingCopy: this box serves apps on their own public domains
          (services.keisi.domains: ${lib.concatStringsSep ", " (builtins.attrNames keisiCfg.domains)}),
          so it runs production apps. Production copies are for the
          tailnet-only staging box; refusing.
        '';
      }
      {
        assertion = !servesPublicly;
        message = ''
          keisi.stagingCopy: this box has HTTP or HTTPS open beyond the
          tailnet (networking.firewall.allowed*Ports, or on an interface other
          than tailscale0 and lo), trusts such an interface, or has no
          firewall, so it is a public box. Production copies are for the
          tailnet-only staging box, which opens 443 on tailscale0 only;
          refusing.
        '';
      }
      {
        assertion = !(lib.any replicated cfg.apps);
        message = ''
          keisi.stagingCopy: Litestream replicates a database (or a directory)
          covering /var/lib/apps/<app> for a staging app (${lib.concatStringsSep ", " (lib.filter replicated cfg.apps)}).
          Either this is where that app's production lives, or a production
          copy would be uploaded to a bucket that keeps it after
          keisi-stage-reset. Refusing.
        '';
      }
      {
        assertion = config.security.sudo.enable;
        message = "keisi.stagingCopy: the operator runs keisi-stage-load through sudo (the deploy user).";
      }
    ];

    environment.systemPackages = [ keisi-stage ];

    # Uploads land here (root only), not in /tmp, which may be RAM. Leftovers
    # from a crash are cleared after a day (and by the next load or reset).
    systemd.tmpfiles.rules = [ "d /var/lib/keisi-stage 0700 root root 1d" ];

    systemd.services.keisi-stage-expire = {
      description = "Reset staging apps whose production copy has expired";
      after = [ "keisi-apps-boot.service" ];
      serviceConfig = {
        Type = "oneshot";
        ExecStart = "${keisi-stage}/bin/keisi-stage-expire";
      };
    };
    systemd.timers.keisi-stage-expire = {
      description = "Reset staging apps whose production copy has expired";
      wantedBy = [ "timers.target" ];
      timerConfig = {
        # Realtime, so a clock that jumps forward (a VM resumed after days)
        # catches up at once. Persistent: also after the box was off.
        OnCalendar = "*:0/10";
        Persistent = true;
      };
    };
  };
}
