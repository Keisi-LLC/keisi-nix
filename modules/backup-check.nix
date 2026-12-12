{ config, lib, pkgs, ... }:

# services.keisi.backupCheck — prove that an app's off-site backup is good,
# and refuse to deploy over its data when it is not.
#
#   services.keisi.backupCheck.purse = {
#     maxAgeHours = 26;          # the default
#     requireForDeploy = true;   # off by default
#   };
#
# For apps on SQLite that Litestream (services.litestream, 0.5) replicates
# from /var/lib/apps/<app>/<app>.db. Nothing else notices when replication
# stops: Litestream can be down, or up and failing, while the app works.
#
#   keisi-backup-check-<app>.timer ─ every 6 h ─► keisi-backup-check-<app>.service
#        restores the off-site copy, checks it for damage, and compares what
#        it holds with a fresh copy of the live database
#        (pkgs/keisi-backup-prove.sh says how, and as which users)
#     match ────► /var/lib/keisi-backup-check/<app>: the time, root's, 0644
#     anything else ─► the unit fails, and the old time stays
#
# That time is what is judged, by one piece of code (keisi-backup-state.sh):
# proven at most maxAgeHours ago is good, anything else is not. It answers
# keisi-hub's `backup <app>` (keisi-receive-hub), and with requireForDeploy
# keisi-deploy refuses (exit 74) a deploy of the app unless it is good. A
# check that fails therefore does not stop deploys at once, but once the last
# proof is too old: one bad moment (the bucket unreachable) is not a stop.
#
#   sudo keisi-backup-check                    run every check now, a line per app
#   sudo keisi-deploy-without-backup <app>     one deploy without it (apps.nix)
#
# For PostgreSQL apps see services.keisi.postgres.backup, which checks its own.
# A box that sets nothing here gets no unit, no user and no directory.

let
  inherit (lib) mkOption mkIf types mapAttrs' nameValuePair attrNames;
  keisi = config.services.keisi;
  checks = keisi.backupCheck;
  ls = config.services.litestream;

  stateDir = "keisi-backup-check"; # in /var/lib and /run; the scripts name both
  checkUser = "keisi-backup-check";
  dataUser = app: if keisi.perAppUsers then "app-${app}" else "apps";
  unit = app: "keisi-backup-check-${app}";

  prove = pkgs.callPackage ../pkgs/keisi-backup-prove.nix {
    litestream = ls.package;
    config = "/etc/litestream.yml"; # where services.litestream puts it
    inherit checks dataUser checkUser;
  };

  # Litestream's entry for exactly this database. (One that only names a
  # directory is not enough: `litestream restore` looks the path up.)
  replicated = app: lib.any
    (db: (db.path or null) == "/var/lib/apps/${app}/${app}.db" && (db ? replica || (db.replicas or [ ]) != [ ]))
    (ls.settings.dbs or [ ]);
in
{
  options.services.keisi.backupCheck = mkOption {
    type = types.attrsOf (types.submodule {
      options = {
        maxAgeHours = mkOption {
          type = types.ints.positive;
          default = 26;
          description = ''
            How old the last proof may be before the backup counts as bad.
            The check runs every 6 hours, so 26 is a day of failed checks.
          '';
        };
        requireForDeploy = mkOption {
          type = types.bool;
          default = false;
          description = ''
            Make keisi-deploy refuse (exit 74; the running version is not
            touched) to deploy this app while its off-site backup is not
            proven within maxAgeHours. keisi-deploy runs the check once
            itself before it refuses. An app that has no database yet, and
            never had a proof, still deploys.
            `sudo keisi-deploy-without-backup <app>` lets one deploy past.
          '';
        };
      };
    });
    default = { };
    example = { purse = { requireForDeploy = true; }; };
    description = ''
      Apps (in services.keisi.apps, on SQLite) whose off-site Litestream copy
      is restored and compared with the live database every 6 hours. Each
      needs an entry in services.litestream.settings.dbs with `path`
      /var/lib/apps/<app>/<app>.db; the bucket's credentials are the ones in
      services.litestream.environmentFile.

      The check downloads the whole database each time, and needs about
      twice its size in /var/lib while it runs.

      An app that writes without a pause (several times a second, for as long
      as the check takes) may never match, since the copy is always a second
      or so behind.
    '';
  };

  config = mkIf (keisi.enable && checks != { }) {
    assertions = [
      {
        assertion = lib.all (app: builtins.elem app keisi.apps) (attrNames checks);
        message = "services.keisi.backupCheck: each app must be in services.keisi.apps.";
      }
      {
        assertion = lib.all (app: builtins.match "[a-z][a-z0-9-]*" app != null) (attrNames checks);
        message = "services.keisi.backupCheck: each app's name must be lower-case letters, digits and '-', and start with a letter.";
      }
      {
        assertion = ls.enable && lib.all replicated (attrNames checks);
        message = "services.keisi.backupCheck: each app needs services.litestream.enable and an entry in services.litestream.settings.dbs with path = \"/var/lib/apps/<app>/<app>.db\" and a replica: there is no off-site copy to check otherwise.";
      }
    ];

    environment.systemPackages = [ (pkgs.callPackage ../pkgs/keisi-backup-check.nix { inherit checks; }) ];

    # The restore's own user: it gets the bucket's credentials, and has
    # nothing else on the box.
    users.users.${checkUser} = {
      isSystemUser = true;
      group = checkUser;
      description = "restores off-site backups to check them";
    };
    users.groups.${checkUser} = { };

    systemd.services = mapAttrs'
      (app: _: nameValuePair (unit app) {
        description = "prove that ${app}'s off-site backup restores and matches";
        after = [ "network-online.target" "litestream.service" ];
        wants = [ "network-online.target" ];
        # A person or a deploy may ask several times in a row: a start refused
        # for that would read as a failed check.
        unitConfig.StartLimitIntervalSec = 0;
        serviceConfig = {
          Type = "oneshot";
          ExecStart = "${prove}/bin/keisi-backup-prove ${app}";
          # However it ended (a timeout, a kill): no copy of the app's data
          # stays behind.
          ExecStopPost = "${pkgs.coreutils}/bin/rm -rf /var/lib/${stateDir}/.work-${app}";
          EnvironmentFile = mkIf (ls.environmentFile != null) ls.environmentFile;
          TimeoutStartSec = "30min";

          # Root, so that it can become the two users and write the stamp,
          # and little more: change user, hand each its directory, clear up.
          CapabilityBoundingSet = [ "CAP_SETUID" "CAP_SETGID" "CAP_CHOWN" "CAP_DAC_OVERRIDE" ];
          StateDirectory = stateDir;
          StateDirectoryMode = "0755";
          RuntimeDirectory = stateDir;
          RuntimeDirectoryPreserve = true; # keisi-backup-check reads the outcome there
          UMask = "0077";
          ProtectSystem = "strict";
          # To read a database in WAL mode SQLite may have to make its -shm.
          ReadWritePaths = [ "-/var/lib/apps/${app}" ];
          NoNewPrivileges = true;
          PrivateTmp = true;
          PrivateDevices = true;
          ProtectHome = true;
          ProtectKernelTunables = true;
          ProtectKernelModules = true;
          ProtectKernelLogs = true;
          ProtectControlGroups = true;
          ProtectClock = true;
          ProtectHostname = true;
          RestrictAddressFamilies = [ "AF_INET" "AF_INET6" "AF_UNIX" ];
          RestrictNamespaces = true;
          RestrictSUIDSGID = true;
          RestrictRealtime = true;
          LockPersonality = true;
          MemoryDenyWriteExecute = true;
          SystemCallArchitectures = "native";
          SystemCallFilter = [ "@system-service" ];
        };
      })
      checks;

    systemd.timers = mapAttrs'
      (app: _: nameValuePair (unit app) {
        wantedBy = [ "timers.target" ];
        timerConfig = {
          OnCalendar = "00/6:00";
          Persistent = true; # catch up if the box was down at the time
          RandomizedDelaySec = "1h";
        };
      })
      checks;

    # A power cut during a check is the one end ExecStopPost does not see.
    systemd.tmpfiles.rules = [ "R! /var/lib/${stateDir}/.work-*" ];
  };
}
