{ pkgs, self, sops-nix, nixpkgs }:

# services.keisi.perAppUsers and services.keisi.dataWriters refuse bad
# configurations at evaluation time (modules/apps.nix, modules/postgres.nix),
# each with its own message; a box without the option keeps the shared
# `apps` user and the plain template; and keisi-lock-env-files skips an env
# file that vanished but fails on any other error. No VM:
#
#   nix build .#checks.x86_64-linux.per-app-users-guard
#
# Each refused case changes one thing in an otherwise good box and expects
# a failed assertion containing its message; the good box must have none.
# (That a box without the option is byte-identical to one built before the
# option existed cannot be checked in-tree; it is checked by evaluating the
# same configuration against both revisions.)

let
  inherit (pkgs) lib;

  systemOf = extra: nixpkgs.lib.nixosSystem {
    inherit (pkgs.stdenv.hostPlatform) system;
    modules = [
      self.nixosModules.base
      # Named, so that its assertions can be told apart (see `ours`).
      { _file = "keisi-apps"; imports = [ self.nixosModules.apps ]; }
      sops-nix.nixosModules.sops
      {
        networking.hostName = "guard";
        keisi.caddyEmail = "test@example.invalid";
        services.keisi = { enable = true; wildcardDomain = "example.test"; dnsProvider = "cloudflare"; apps = [ "x" "y" ]; };
        users.users.w = { isSystemUser = true; group = "w"; };
        users.users.v = { isSystemUser = true; group = "v"; };
        users.groups.w = { };
        users.groups.v = { };
        boot.loader.grub.enable = false;
        fileSystems."/" = { device = "nodev"; fsType = "tmpfs"; };
      }
      extra
    ];
  };
  good = {
    services.keisi.perAppUsers = true;
    services.keisi.dataWriters.x = [ "w" ];
    services.keisi.postgres.databases = [ "y" ];
  };

  # Only the assertions of apps.nix (keisi-apps) and postgres.nix: for an
  # app name too long for a user, nixpkgs' own users module aborts
  # evaluation as soon as that user is looked at, and other modules'
  # messages may not evaluate on a box this bare; ours do neither.
  ours = sys: lib.concatMap (d: d.value)
    (lib.filter (d: d.file == "keisi-apps" || lib.hasSuffix "/modules/postgres.nix" d.file)
      sys.options.assertions.definitionsWithLocations);
  failed = extra: map (a: a.message) (lib.filter (a: !a.assertion) (ours (systemOf extra)));
  onFailed = extra: failed { imports = [ good extra ]; };

  # name: [ the message's text, the change ]
  refused = {
    "writers without perAppUsers" = [ "dataWriters needs services.keisi.perAppUsers" (failed { services.keisi.dataWriters.x = [ "w" ]; }) ];
    "a writer no one declared" = [ "each user must be declared on the box" (onFailed { services.keisi.dataWriters.y = [ "ghost" ]; }) ];
    "root as a writer" = [ "never root, `apps` or an app's user" (onFailed { services.keisi.dataWriters.y = [ "root" ]; }) ];
    "apps as a writer" = [ "never root, `apps` or an app's user" (onFailed { services.keisi.dataWriters.y = [ "apps" ]; users.users.apps = { isSystemUser = true; group = "apps"; }; users.groups.apps = { }; }) ];
    "an app's user as a writer" = [ "never root, `apps` or an app's user" (onFailed { services.keisi.dataWriters.y = [ "app-x" ]; }) ];
    "writers for an app the box does not run" = [ "dataWriters: each app must be in services.keisi.apps" (onFailed { services.keisi.dataWriters.nope = [ "v" ]; }) ];
    "one writer for two apps" = [ "a writer serves one app only" (onFailed { services.keisi.dataWriters.y = [ "w" ]; }) ];
    "a database that is no app" = [ "with services.keisi.perAppUsers, each database is an app in services.keisi.apps" (onFailed { services.keisi.postgres.databases = [ "y" "z" ]; }) ];
    "an app name too long for its user" = [ "at most 27 characters" (onFailed { services.keisi.apps = lib.mkForce [ "x" "y" "abcdefghijklmnopqrstuvwxyz01" ]; }) ];
    "an app name in upper case" = [ "must be lower-case letters, digits and '-'" (onFailed { services.keisi.apps = lib.mkForce [ "x" "Y" ]; services.keisi.postgres.databases = lib.mkForce [ ]; }) ];
    "an app name starting app-" = [ "may start with `app-`" (onFailed { services.keisi.apps = lib.mkForce [ "x" "y" "app-z" ]; }) ];
  };
  notRefused = lib.attrNames (lib.filterAttrs (_: c: !(lib.any (lib.hasInfix (lib.elemAt c 0)) (lib.elemAt c 1))) refused);

  goodFailures = onFailed { };
  on = (systemOf good).config;
  off = (systemOf { }).config;
  tmpl = c: c.systemd.services."app@".serviceConfig;

  # keisi-lock-env-files, as the template runs it ("+": as root).
  lock = lib.removePrefix "+" (builtins.head (tmpl on).ExecStartPre);
in
assert lib.assertMsg (goodFailures == [ ])
  "per-app-users-guard: the good box fails assertions: ${lib.concatStringsSep "; " goodFailures}";
assert lib.assertMsg (failed { } == [ ])
  "per-app-users-guard: the box without the option fails assertions: ${lib.concatStringsSep "; " (failed { })}";
assert lib.assertMsg (notRefused == [ ])
  "per-app-users-guard: not refused with its message: ${lib.concatStringsSep "; " notRefused}";
# Off: the shared user, the template as it was, Caddy in `apps`.
assert off.users.users ? apps && !(off.users.users ? app-x) && !(off.users.groups ? app-x);
assert (tmpl off).User == "apps" && (tmpl off).Group == "apps";
assert !((tmpl off) ? ProtectProc) && !((tmpl off) ? ExecStartPre);
assert (tmpl off).ReadWritePaths == [ "/var/lib/apps" ];
assert off.systemd.services."app@".unitConfig.ConditionPathExists == "/opt/apps/%i/current";
assert lib.elem "apps" off.users.users.caddy.extraGroups;
assert !(off.systemd.services.caddy.serviceConfig ? SupplementaryGroups);
assert lib.elem "d /etc/apps     0750 root apps -" off.systemd.tmpfiles.rules;
assert !(off.environment.etc ? "keisi/app-users/x");
# On: a user per app, no `apps`, the writer in its app's group only.
assert !(on.users.users ? apps) && on.users.users.app-x.isSystemUser && on.users.users.app-y.group == "app-y";
assert (tmpl on).User == "app-%i" && (tmpl on).ProtectProc == "invisible";
assert (tmpl on).ReadWritePaths == [ "/var/lib/apps/%i" ];
assert on.systemd.services.caddy.serviceConfig.SupplementaryGroups == [ "app-x" "app-y" ];
assert on.users.users.w.extraGroups == [ "app-x" ];
assert on.systemd.services."app@x".serviceConfig.StateDirectoryMode == "2770";
assert !(on.systemd.services ? "app@y") || !(on.systemd.services."app@y".serviceConfig ? StateDirectoryMode);
pkgs.runCommand "per-app-users-guard" { } ''
  # keisi-lock-env-files against a directory of its own, with chown
  # replaced (the build is not root): a file removed between find and
  # chown is skipped (0); a chown that fails on a file still there fails
  # it (1); a missing directory fails it (1); otherwise each file ends 0400.
  D=$PWD/t
  mkdir -p "$D/apps"
  printf '#!${pkgs.runtimeShell}\nrm -f -- "''${@: -1}"; echo vanished >&2; exit 1\n' >"$D/chown-vanish"
  printf '#!${pkgs.runtimeShell}\necho "Operation not permitted" >&2; exit 1\n' >"$D/chown-fail"
  printf '#!${pkgs.runtimeShell}\nexit 0\n' >"$D/chown-ok"
  chmod +x "$D"/chown-*
  run() {
    sed -e "s|/etc/apps|$D/apps|" -e "s|/nix/store/[^ ]*/bin/chown|$D/chown-$1|" ${lock} >"$D/lock.sh"
    rc=0; ${pkgs.runtimeShell} "$D/lock.sh" || rc=$?
    echo "$1: $rc"
  }
  for m in vanish fail ok; do
    rm -f "$D"/apps/*; touch "$D/apps/a.env" "$D/apps/b.env" "$D/apps/keep.txt"; chmod 0644 "$D"/apps/*
    got=$(run $m)
    case $m in
      vanish) [ "$got" = "vanish: 0" ] && [ ! -e "$D/apps/a.env" ] ;;
      fail) [ "$got" = "fail: 1" ] ;;
      ok) [ "$got" = "ok: 0" ] && [ "$(stat -c %a "$D/apps/a.env" "$D/apps/b.env" "$D/apps/keep.txt")" = "$(printf '400\n400\n644')" ] ;;
    esac || { echo "per-app-users-guard: keisi-lock-env-files, $m: $got" >&2; exit 1; }
  done
  rm -rf "$D/apps"
  [ "$(run ok)" = "ok: 1" ] || { echo "per-app-users-guard: keisi-lock-env-files did not fail on a missing directory" >&2; exit 1; }
  echo "perAppUsers and dataWriters refuse: ${lib.concatStringsSep "; " (lib.attrNames refused)}" >$out
''
