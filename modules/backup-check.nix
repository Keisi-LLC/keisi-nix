{ config, lib, pkgs, ... }:

# services.keisi.backupCheck — prove that an app's off-site backup is good,
# and refuse to deploy over its data when it is not.
#
#   services.keisi.backupCheck.purse = {
#     maxAgeHours = 26;          # the default
#     requireForDeploy = true;   # off by default
#   };
#
# For apps on SQLite that Litestream (0.5) replicates from
# /var/lib/apps/<app>/<app>.db: nixpkgs' services.litestream, or a Litestream
# of the app's own, declared in services.keisi.litestreamInstances.<app>.
# Nothing else notices when replication stops: Litestream can be down, or up
# and failing, while the app works.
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
  dataUser = app: if keisi.perAppUsers then "app-${app}" else "apps";
  # The restore's user. What it opens was written by the app: with perAppUsers
  # each app has its own, so that a flaw exploited through one app's copy
  # reaches no other app's restored copy or restore. (The credentials it gets are
  # another matter: one key for every app's bucket stays one key.) The name is
  # short because a user name is at most 31 characters.
  checkUser = app: if keisi.perAppUsers then "restore-${app}" else "keisi-backup-check";
  unit = app: "keisi-backup-check-${app}";

  # How to read an app's off-site copy: from the Litestream declared for it,
  # or from services.litestream.
  copyOf = app: keisi.litestreamInstances.${app} or {
    inherit (ls) package environmentFile;
    configFile = "/etc/litestream.yml"; # where services.litestream puts it
    unit = "litestream.service";
  };

  prove = app: pkgs.callPackage ../pkgs/keisi-backup-prove.nix {
    litestream = (copyOf app).package;
    config = "${(copyOf app).configFile}";
    checkUser = checkUser app;
    inherit checks dataUser;
  };

  # services.litestream's entry for exactly this database. (One that only
  # names a directory is not enough: `litestream restore` looks the path up.)
  replicated = app: ls.enable && lib.any
    (db: (db.path or null) == "/var/lib/apps/${app}/${app}.db" && (db ? replica || (db.replicas or [ ]) != [ ]))
    (ls.settings.dbs or [ ]);
  declared = app: keisi.litestreamInstances ? ${app};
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
      /var/lib/apps/<app>/<app>.db (the bucket's credentials are then the
      ones in services.litestream.environmentFile), or, when something else
      runs the app's Litestream, services.keisi.litestreamInstances.<app>.
      Not both.

      The restore runs as a user of its own, `keisi-backup-check`; with
      services.keisi.perAppUsers as one per app, `restore-<app>`, so an
      app's name may then have at most 23 characters.

      The check downloads the whole database each time, and needs about
      twice its size in /var/lib while it runs.

      An app that writes without a pause (several times a second, for as long
      as the check takes) may never match, since the copy is always a second
      or so behind.
    '';
  };

  options.services.keisi.litestreamInstances = mkOption {
    type = types.attrsOf (types.submodule {
      options = {
        package = mkOption {
          type = types.package;
          example = lib.literalExpression "pkgs.litestream";
          description = "The Litestream that writes the app's copy; the same one reads it.";
        };
        configFile = mkOption {
          type = types.path;
          example = "/etc/litestream/purse.yml";
          description = ''
            Its configuration file, with an entry in `dbs` whose `path` is
            exactly /var/lib/apps/<app>/<app>.db. The user the check restores
            as must be able to read it; no credentials in it: those go in
            environmentFile.
            (What is in the file is not looked at when the box is built; with
            no such entry the check fails.)
          '';
        };
        environmentFile = mkOption {
          type = types.nullOr types.externalPath;
          default = null;
          example = "/run/secrets/litestream-env";
          description = ''
            The environment file with the bucket's credentials, a path on the
            box and never in the Nix store. systemd reads it, as root.
          '';
        };
        unit = mkOption {
          type = types.strMatching "[a-zA-Z0-9@:_.-]+\\.service";
          example = "litestream-purse.service";
          description = "The systemd unit that replicates the app's database.";
        };
      };
    });
    default = { };
    example = lib.literalExpression ''
      {
        purse = {
          package = pkgs.litestream;
          configFile = "/etc/litestream/purse.yml";
          environmentFile = "/run/secrets/litestream-env";
          unit = "litestream-purse.service";
        };
      }
    '';
    description = ''
      For a module that runs an app's Litestream itself instead of through
      services.litestream (one unit and user per app, say): how to read that
      app's off-site copy. This runs no Litestream, and turns no check on:
      services.keisi.backupCheck.<app> does that, and reads the copy from
      here. So such a module can declare every app it replicates.

      keisi.stagingCopy refuses an app declared here, as it does one that
      services.litestream replicates.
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
        assertion = lib.all (app: declared app || replicated app) (attrNames checks);
        message = "services.keisi.backupCheck: each app needs services.litestream.enable and an entry in services.litestream.settings.dbs with path = \"/var/lib/apps/<app>/<app>.db\" and a replica, or a services.keisi.litestreamInstances.<app>: there is no off-site copy to check otherwise.";
      }
      {
        # Two Litestreams on one database, and no way to tell which copy counts.
        assertion = !(lib.any (app: declared app && replicated app) (attrNames checks));
        message = "services.keisi.backupCheck: an app is replicated by services.litestream and also has a services.keisi.litestreamInstances.<app>: which copy to check? Keep one.";
      }
      {
        assertion = !keisi.perAppUsers || lib.all (app: builtins.stringLength (checkUser app) <= 31) (attrNames checks);
        message = "services.keisi.backupCheck: with services.keisi.perAppUsers each app's copy is restored as the user restore-<app>, so the app's name must be at most 23 characters (a user name is at most 31).";
      }
      {
        # It opens what an app wrote, so it must not be able to write an app's data.
        assertion = !(lib.any (app: builtins.elem (checkUser app) (lib.concatLists (lib.attrValues keisi.dataWriters))) (attrNames checks));
        message = "services.keisi.backupCheck: the user a copy is restored as (restore-<app>) must not be one of services.keisi.dataWriters.";
      }
    ];

    environment.systemPackages = [ (pkgs.callPackage ../pkgs/keisi-backup-check.nix { inherit checks; }) ];

    # The restore's own user (one per app with perAppUsers): it gets the
    # bucket's credentials, and has nothing else on the box.
    users.users = mapAttrs'
      (app: _: nameValuePair (checkUser app) {
        isSystemUser = true;
        group = checkUser app;
        description = "restores off-site backups to check them";
      })
      checks;
    users.groups = mapAttrs' (app: _: nameValuePair (checkUser app) { }) checks;

    systemd.services = mapAttrs'
      (app: _: nameValuePair (unit app) {
        description = "prove that ${app}'s off-site backup restores and matches";
        after = [ "network-online.target" (copyOf app).unit ];
        wants = [ "network-online.target" ];
        # A person or a deploy may ask several times in a row: a start refused
        # for that would read as a failed check.
        unitConfig.StartLimitIntervalSec = 0;
        serviceConfig = {
          Type = "oneshot";
          ExecStart = "${prove app}/bin/keisi-backup-prove ${app}";
          # However it ended (a timeout, a kill): no copy of the app's data
          # stays behind.
          ExecStopPost = "${pkgs.coreutils}/bin/rm -rf /var/lib/${stateDir}/.work-${app}";
          EnvironmentFile = mkIf ((copyOf app).environmentFile != null) (copyOf app).environmentFile;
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
