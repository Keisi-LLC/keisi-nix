{ lib
, writeShellApplication
, sqlite
, curl
, coreutils
, findutils
, util-linux
, systemd
  # The box's PostgreSQL (client tools included), or null on a box without
  # one. Deliberately NOT named `postgresql`: callPackage would then fill it
  # in from nixpkgs on every box, and with whatever version nixpkgs calls
  # default rather than the one the server runs.
, postgresqlPackage ? null
  # services.keisi.backupCheck: the apps whose off-site copy is checked, and
  # which of them are deployed only while it is proven (requireForDeploy).
, backupCheck ? { }
  # The unit that replicates each of those apps, where it is not
  # litestream.service (services.keisi.litestreamInstances): a refusal names it.
, litestreamUnits ? { }
  # services.keisi.perAppUsers: each app's data work as its own user,
  # app-<app>, and only for the apps in `apps` (services.keisi.apps), the
  # ones that have such a user. Off (the default): no edits to the script.
, perAppUsers ? false
, apps ? [ ]
}:

# Wraps keisi-deploy.sh with its runtime deps on PATH. Installed into the box's
# system packages by modules/apps.nix; the `deploy` user runs it via sudo.
let
  inherit (import ./per-app-users.nix { inherit lib; }) rewrite;

  # The script for services.keisi.perAppUsers (pkgs/per-app-users.nix says
  # how these edits are kept honest).
  perAppUsersText = rewrite "keisi-deploy.nix" [
    {
      # Refuse an app that has no user, before anything is installed.
      from = ''
        base="/opt/apps/$app"
      '';
      to = ''
        # Each app runs as its own user, app-<app>, which the box declares for
        # each app in services.keisi.apps when it is built
        # (services.keisi.perAppUsers). Any other app has no user to run as,
        # and nothing could be done for it as that user: refuse it here,
        # before anything is installed.
        apps=(${lib.escapeShellArgs apps})
        known=""
        for a in "''${apps[@]}"; do
          if [ "$a" = "$app" ]; then known=1; fi
        done
        if [ -z "$known" ]; then
          say "refused: $app is not in services.keisi.apps on this box, so it has no user (app-$app) to run as; add it there and rebuild the box first. Nothing changed."
          exit 2
        fi

        base="/opt/apps/$app"
      '';
    }
    {
      from = ''
        # as_apps <command…>: run it as the `apps` user, which owns everything under
        # /var/lib/apps. The app itself runs as `apps` and can put anything there —
        # a symlink in place of the database, of backups/, of a backup's name — so
        # root must never open, create, chown or delete anything in that tree: as
        # root, any of those would follow the app's symlinks out of its sandbox.
        as_apps() {
          setpriv --reuid=apps --regid=apps --clear-groups --inh-caps=-all -- "$@"
        }
      '';
      to = ''
        # as_app <command…>: run it as the app's own user, app-<app>, which owns
        # everything under /var/lib/apps/<app>. The app itself runs as that user
        # and can put anything there — a symlink in place of the database, of
        # backups/, of a backup's name — so root must never open, create, chown or
        # delete anything in that tree: as root, any of those would follow the
        # app's symlinks out of its sandbox. As app-<app>, they reach no further
        # than the app itself already does.
        as_app() {
          setpriv --reuid="app-$app" --regid="app-$app" --clear-groups --inh-caps=-all -- "$@"
        }

        # Before its first start the app has no /var/lib/apps/<app> (app@<app>
        # makes it at each start), and /var/lib/apps is root's, so app-<app>
        # cannot make it for the pg_dump below. Root makes it, empty, and gives
        # it to the app: no app can write /var/lib/apps, so there is nothing of
        # the app's to follow, and mkdir fails if anything is already there.
        # app@<app> sets its mode at its start.
        if ! as_app test -e "$data" && ! as_app test -L "$data"; then
          if quiet mkdir -m 0750 -- "$data"; then
            quiet chown -- "app-$app:app-$app" "$data" || true
          fi
        fi
      '';
    }
    { from = "as_apps "; to = "as_app "; times = 15; }
    {
      from = ''
        # The dump runs as `apps`, logging in as the database's owning role through
        # the same peer map the app uses — not as the postgres superuser. It sees
        # exactly what the app's role owns and nothing else, and it writes its file
        # directly, as `apps`, like the SQLite snapshot above: root never opens,
      '';
      to = ''
        # The dump runs as the app's own user, app-<app>, logging in as the
        # database's owning role through the same peer map the app uses — not as
        # the postgres superuser. It sees exactly what the app's role owns and
        # nothing else, and it writes its file directly, as app-<app>, like the
        # SQLite snapshot above: root never opens,
      '';
    }
    {
      from = ''
        # not by everything else in the apps group.
      '';
      to = ''
        # not by the rest of the app's group (Caddy, services.keisi.dataWriters).
      '';
    }
  ] script;

  script = builtins.readFile ./keisi-deploy.sh;
  litestreamUnit = if litestreamUnits == { } then "litestream.service" else "\${litestream_unit[$app]:-litestream.service}";
  declareUnits = lib.optionalString (litestreamUnits != { })
    "\ndeclare -A litestream_unit=(${lib.concatStringsSep " " (lib.mapAttrsToList (app: unit: "[${lib.escapeShellArg app}]=${lib.escapeShellArg unit}") litestreamUnits)})";
  required = lib.attrNames (lib.filterAttrs (_: c: c.requireForDeploy) backupCheck);
in
writeShellApplication {
  name = "keisi-deploy";
  # util-linux: logger, setpriv, runuser; findutils: xargs.
  runtimeInputs = [ sqlite curl coreutils findutils util-linux systemd ]
    # psql + pg_dump for the pre-swap snapshot of a PostgreSQL app.
    ++ lib.optional (postgresqlPackage != null) postgresqlPackage;
  text = builtins.replaceStrings [ "@litestreamUnit@" "@backupState@" ] [ litestreamUnit (''
    ${import ./keisi-backup-state.nix { inherit lib; } backupCheck}
    # The apps with services.keisi.backupCheck.<app>.requireForDeploy.
    declare -A backup_required=(${lib.concatMapStringsSep " " (app: "[${lib.escapeShellArg app}]=1") required})'' + declareUnits) ]
    (if perAppUsers then perAppUsersText else script);
}
