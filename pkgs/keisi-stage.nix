{ lib
, writeShellApplication
, symlinkJoin
, coreutils
, util-linux
, systemd
, sqlite
, curl
, findutils
, gnugrep
, diffutils
, apps                        # keisi.stagingCopy.apps
, maxBytes                    # largest upload keisi-stage-load accepts
, appEnv                      # services.keisi.env: APP_ENV on app@ units
, expirySecs                  # how long a production copy stays
, scrubTimeout                # seconds staging-scrub / staging-seed may take
, markerDir                   # services.keisi.restrictedClients.prodCopyDir
, shipLockDir ? ""            # /var/lib/keisi-ship when the ship user is on
, mailpitPurge ? false        # keisi-mailpit-purge exists (Mailpit + restrictedClients)
, perAppUsers ? false         # services.keisi.perAppUsers: as app-<app>, not apps
}:

# keisi-stage-load, keisi-stage-reset and keisi-stage-expire: one script
# (keisi-stage.sh), three commands. Run by root. Everything they run is a
# fixed store path: PATH is not inherited.
let
  inherit (import ./per-app-users.nix { inherit lib; }) rewrite;

  # services.keisi.perAppUsers: everything done as the shared `apps` user is
  # done as the app's own user, app-<app>, instead, and the sandboxed scrub
  # and seed also get ProtectProc=invisible. $app is always set (check_app)
  # before any of it runs. pkgs/per-app-users.nix says how these edits are
  # kept honest.
  perAppUsersEdits = [
    {
      from = "#   6. Runs `<live binary> staging-scrub <copy>` as `apps` in a transient unit";
      to = "#   6. Runs `<live binary> staging-scrub <copy>` as app-<app> in a transient unit";
    }
    {
      from = "#      other app, which all run as `apps` too. The scrub counts only if it";
      to = "#      other app, each of which runs as its own user. The scrub counts only if it";
    }
    {
      from = "#   7. Copies it, as `apps`, into /var/lib/apps/<app>/ and renames it to";
      to = "#   7. Copies it, as app-<app>, into /var/lib/apps/<app>/ and renames it to";
    }
    {
      from = ''
        # /var/lib/apps, /run/apps and /etc/apps are hidden from the unit: the scrub
        # needs none of them, and every app shares the `apps` user.
      '';
      to = ''
        # /var/lib/apps, /run/apps and /etc/apps are hidden from the unit: the scrub
        # needs none of them. It runs as the app's own user, app-<app>, and with
        # ProtectProc=invisible sees no other user's processes.
      '';
    }
    {
      from = ''
        # the apps own that tree and could leave symlinks there. That is all done as
        # `apps` (setpriv), as keisi-deploy does.
      '';
      to = ''
        # the apps own that tree and could leave symlinks there. That is all done as
        # the app's own user, app-<app> (setpriv), as keisi-deploy does.
      '';
    }
    {
      from = "# Run from /, not the caller's directory: commands run as `apps` (as_apps)";
      to = "# Run from /, not the caller's directory: commands run as app-<app> (as_app)";
    }
    {
      from = ''
        as_apps() {
          setpriv --reuid=apps --regid=apps --clear-groups --inh-caps=-all -- "$@"
        }
      '';
      to = ''
        # as_app <command…>: as the app's own user, app-<app>.
        as_app() {
          setpriv --reuid="app-$app" --regid="app-$app" --clear-groups --inh-caps=-all -- "$@"
        }
      '';
    }
    { from = "as_apps "; to = "as_app "; times = 18; }
    # A data directory that is gone (deleted by hand: app@<app> makes it on
    # every start, and a reset empties it without removing it). Off, `apps`
    # owns /var/lib/apps and makes it; on, /var/lib/apps is root's, so root
    # makes it, empty, and gives it to the app. Root creating an entry there
    # is safe because no app can write /var/lib/apps (nothing app-controlled
    # to be steered by); mkdir fails if anything is already there.
    # app@<app> sets the directory's mode at its next start.
    {
      from = "    as_app mkdir -m 0750 -- \"$data\" || return 1\n";
      to = lib.concatMapStrings (l: "    ${l}\n") [
        "# /var/lib/apps is root's (perAppUsers): root makes the directory,"
        "# empty, and gives it to app-<app>; app@<app> sets its mode at start."
        "mkdir -m 0750 -- \"$data\" || return 1"
        "chown -- \"app-$app:app-$app\" \"$data\" || return 1"
      ];
    }
    {
      from = ''
        # workdir <kind>: a fresh root-only directory with an apps-owned w/ inside.
        # Nothing running as apps can reach w/ (its parent is root's, 0700) except
      '';
      to = ''
        # workdir <kind>: a fresh root-only directory with a w/ owned by app-<app>
        # inside. Nothing running as app-<app> (or anyone else) can reach w/ (its
        # parent is root's, 0700) except
      '';
    }
    {
      from = ''install -d -o apps -g apps -m 0700 -- "$d/w" || return 1'';
      to = ''install -d -o "app-$app" -g "app-$app" -m 0700 -- "$d/w" || return 1'';
    }
    {
      from = ''
        # sandboxed <name> <work dir> [-p <property>…] -- <command…>: run it as apps
        # in a transient unit with no network, a read-only system, the work dir's w/
      '';
      to = ''
        # sandboxed <name> <work dir> [-p <property>…] -- <command…>: run it as
        # app-<app> in a transient unit with no network, no sight of other users'
        # processes (ProtectProc=invisible), a read-only system, the work dir's w/
      '';
    }
    {
      from = "    -p User=apps -p Group=apps -p UMask=0077 \\\n";
      to = "    -p User=\"app-$app\" -p Group=\"app-$app\" -p UMask=0077 -p ProtectProc=invisible \\\n";
    }
    {
      from = ''
        # incoming <work dir>: copy w/<app>.db, as apps, to a new
        # /var/lib/apps/<app>/.stage-incoming.* file; prints its path. The sandbox
        # reads the source (a regular file, not a symlink) and root only passes the
        # bytes on; apps creates and writes the destination.
      '';
      to = ''
        # incoming <work dir>: copy w/<app>.db, as app-<app>, to a new
        # /var/lib/apps/<app>/.stage-incoming.* file; prints its path. The sandbox
        # reads the source (a regular file, not a symlink) and root only passes the
        # bytes on; app-<app> creates and writes the destination.
      '';
    }
    {
      from = "# place <incoming file>: as apps, the previous database (and -wal, -shm,";
      to = "# place <incoming file>: as app-<app>, the previous database (and -wal, -shm,";
    }
    {
      from = "# restore_previous: as apps, delete the copy and put stage-previous/ back.";
      to = "# restore_previous: as app-<app>, delete the copy and put stage-previous/ back.";
    }
    {
      from = "  # ---- 6. scrub, as apps, with no network, in the root-only directory";
      to = "  # ---- 6. scrub, as app-<app>, with no network, in the root-only directory";
    }
    {
      from = ''install -o apps -g apps -m 0600 -- "$up" "$d/w/$app.db"'';
      to = ''install -o "app-$app" -g "app-$app" -m 0600 -- "$up" "$d/w/$app.db"'';
    }
    {
      from = ''say "running $bin staging-scrub (as apps, no network'';
      to = ''say "running $bin staging-scrub (as app-$app, no network'';
    }
  ];
  script = let text = builtins.readFile ./keisi-stage.sh; in
    if perAppUsers then rewrite "keisi-stage.nix" perAppUsersEdits text else text;

  command = mode: writeShellApplication {
    name = "keisi-stage-${mode}";
    # util-linux: setpriv, flock, logger. findutils: find. gnugrep: grep. diffutils: cmp.
    runtimeInputs = [ coreutils util-linux systemd sqlite curl findutils gnugrep diffutils ];
    inheritPath = false;
    text = builtins.replaceStrings
      [ "@mode@" "@apps@" "@maxBytes@" "@appEnv@" "@expirySecs@" "@scrubTimeout@" "@stateDir@" "@markerDir@" "@shipLockDir@" "@mailpitPurge@" ]
      [
        mode
        (lib.escapeShellArgs apps)
        (toString maxBytes)
        (lib.escapeShellArg appEnv)
        (toString expirySecs)
        (toString scrubTimeout)
        "/var/lib/keisi-stage" # 0700 root, made by modules/staging-copy.nix
        (lib.escapeShellArg markerDir) # root 0755, made by services.keisi.restrictedClients
        (lib.escapeShellArg shipLockDir)
        (if mailpitPurge then "1" else "''")
      ]
      script;
  };
in
symlinkJoin {
  name = "keisi-stage";
  paths = map command [ "load" "reset" "expire" ];
}
