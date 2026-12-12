{ config, lib, pkgs, ... }:

# services.keisi — the managed static-binary app runner.
#
# One templated systemd unit (`app@<name>`) runs any app the deploy tool drops
# in; Caddy routes to each app's unix socket. Adding an app needs NO rebuild of
# this box — it just deploys a binary (keisi-deploy) and, on a shared box, gets a
# subdomain automatically via the wildcard vhost. (Except with perAppUsers: an
# app's user is declared when the box is built, so a new app is added to
# `apps` and the box rebuilt before its first deploy.)
#
#   shared dev/staging box:  services.keisi = { env = "staging"; wildcardDomain = "keisi.co"; dnsProvider = "digitalocean"; };
#   dedicated prod box:      services.keisi = { env = "prod"; domains.kirkpatrick = "kirkpatrick.app"; };
#   …whose app uses PostgreSQL: add postgres.databases = [ "kirkpatrick" ];  (postgres.nix)

let
  inherit (lib) mkOption mkEnableOption types mkIf mkMerge mapAttrs' mapAttrsToList nameValuePair optionalAttrs optionalString concatStringsSep;
  cfg = config.services.keisi;
  rc = cfg.restrictedClients;
  mp = cfg.mailpit;

  # The label of `<app>.<wildcardDomain>` that names the app: labels count
  # from the right, starting at 0, so for keisi.co (2 labels) it is
  # labels.2 and for staging.keisi.dev (3 labels) labels.3.
  appLabel =
    "{http.request.host.labels.${toString (builtins.length (lib.splitString "." cfg.wildcardDomain))}}";
  host = name: "${name}.${cfg.wildcardDomain}";

  # services.keisi.perAppUsers: app <name> runs as app-<name>.
  perApp = cfg.perAppUsers;
  appUser = name: "app-${name}";

  # services.keisi.dataWriters: run by app@<app> as app-<app> (see the
  # drop-in below). It only adds write to what the group can already read:
  # a file that is group-readable becomes group-writable, a directory the
  # group can already enter and list becomes group-writable and setgid.
  # Nothing with no group permission at all (a 0600 pg_dump, a 0700
  # directory: private on purpose) is widened. find never follows symlinks;
  # chmod is given what find saw, and if the app swaps that for a symlink
  # in between, the chmod still runs as app-<app> and changes nothing the
  # app could not.
  shareData = pkgs.writeShellScript "keisi-share-data" ''
    dir=/var/lib/apps/$1
    ${pkgs.findutils}/bin/find "$dir" -xdev -user "$(${pkgs.coreutils}/bin/id -u)" \( \
      \( -type d -perm -0050 ! -perm -2070 -exec ${pkgs.coreutils}/bin/chmod g+rwxs {} + \) -o \
      \( -type f -perm -0040 ! -perm -0060 -exec ${pkgs.coreutils}/bin/chmod g+rw {} + \) \)
  '';

  # services.keisi.perAppUsers: at each app start (as root, "+"), the env
  # files in /etc/apps root's and 0400, whatever made them (a hand-made
  # file from `sudo tee` is 0644). A symlink (sops-nix's `path =`) is left
  # alone: its target has the secret's own mode. Only root can write
  # /etc/apps, so what find saw is what chown and chmod get, unless root
  # removed it meanwhile: a file that is gone is nothing to lock, and does
  # not fail the start; any other failure does.
  lockEnvFiles = pkgs.writeShellScript "keisi-lock-env-files" ''
    rc=0
    while IFS= read -r -d "" f; do
      if ! err=$({ ${pkgs.coreutils}/bin/chown root:root -- "$f" && ${pkgs.coreutils}/bin/chmod 0400 -- "$f"; } 2>&1); then
        if [ ! -e "$f" ] && [ ! -L "$f" ]; then continue; fi
        echo "keisi-lock-env-files: $f: $err" >&2
        rc=1
      fi
    done < <(${pkgs.findutils}/bin/find /etc/apps -ignore_readdir_race -mindepth 1 -maxdepth 1 -name '*.env' -type f \
      \( ! -user root -o ! -group root -o -perm /0377 \) -print0)
    # find's own status (a file that vanished under it is no error, by
    # -ignore_readdir_race).
    wait "$!" || { echo "keisi-lock-env-files: find /etc/apps failed" >&2; rc=1; }
    exit "$rc"
  '';
  mailHost = host mp.uiHost;
  restricted = rc.addresses != [ ];
  caddyAdminSocket = "/run/caddy/admin.sock";
  addrs = concatStringsSep " " rc.addresses;
  # Names in the wildcard vhost that go somewhere other than an app's
  # app.sock: an app's second listener (`listeners`) or the box's object
  # storage (modules/rustfs.nix). Empty on a box that uses neither, and then
  # the vhost is exactly what it was before they existed.
  routes = cfg.hostRoutes;
  allowedHosts = map host rc.apps ++ lib.optional mp.enable mailHost
    ++ map host (builtins.attrNames (lib.filterAttrs (_: r: r.restrictedClientsMayReach) routes));
  routeName = name: "route_${lib.replaceStrings [ "-" "." ] [ "_" "_" ] name}";
  hostRouteMatchers = concatStringsSep "" (mapAttrsToList (name: _: "@${routeName name} host ${host name}\n") routes);
  hostRouteRoutes = concatStringsSep "" (mapAttrsToList (name: r: "  reverse_proxy @${routeName name} ${r.upstream}${proxyHeaders}\n") routes);
  # Set when a production copy is loaded; cleared only by
  # keisi-mailpit-purge (below), which empties Mailpit first.
  mailTaint = "${rc.prodCopyDir}/mailpit-tainted";

  # ── Caddy: what restrictedClients may reach (see the option) ────────────
  # Matchers in one block are ANDed. Everything is decided per request:
  # the `file` matcher stats the flag file each time, so writing or
  # removing /var/lib/keisi-staging/prodcopy-<app> takes effect at once,
  # with no rebuild and no reload. If the directory is missing or cannot be
  # read, the file matcher does not match and the app is NOT refused, which
  # is why tmpfiles below keeps it present, root-owned, 0755.
  #
  # The production-copy gate is per app (the host's first label). It does
  # not cover hostRoutes: a name such as s3.<domain> (services.keisi.rustfs)
  # stays reachable while an app's production copy is loaded. What Forge
  # can open there is still decided by S3 credentials, which only the apps
  # hand out, and the gated app hands out none while it is refused. Files a
  # production copy puts in RustFS are therefore reachable only through
  # links or keys issued before the flag was set (presigned links last
  # minutes; STS keys at most their DurationSeconds).
  restrictedMatchers = ''
    # Anything but the apps (and the Mailpit UI) they are allowed.
    @restricted_other {
      remote_ip ${addrs}
      ${optionalString (allowedHosts != [ ]) "not host ${concatStringsSep " " allowedHosts}"}
    }
    # An app while a production copy of it is loaded.
    @restricted_prodcopy {
      remote_ip ${addrs}
      file {
        root ${rc.prodCopyDir}
        try_files /prodcopy-${appLabel}
      }
    }
  '' + optionalString mp.enable ''
    # The Mailpit UI while ANY production copy is loaded, and afterwards
    # until Mailpit has been emptied (keisi-mailpit-purge): its inbox then
    # holds mail addressed to real people. No part of this pattern comes
    # from the request.
    @restricted_mail_prodcopy {
      remote_ip ${addrs}
      host ${mailHost}
      file {
        root ${rc.prodCopyDir}
        try_files /prodcopy-* /${baseNameOf mailTaint}
      }
    }
    # No live event stream: an open websocket would keep delivering new
    # mail after a production-copy flag appears (matchers run once, at the
    # request). The UI still works; it just needs a reload to see new mail.
    @restricted_mail_events {
      remote_ip ${addrs}
      host ${mailHost}
      path /api/events
    }
    # The Mailpit UI is read-only for them: no release (which relays a
    # message to ANY address through the relay credential), no send API
    # (whose messages go through the auto-relay), no deletes.
    @restricted_mail_write {
      remote_ip ${addrs}
      host ${mailHost}
      not method GET HEAD
    }
  '';

  # ── Caddy: the Mailpit UI ──────────────────────────────────────────────
  # Everyone but the restricted clients gives the password, on every path of
  # the UI's host name (they get GET/HEAD only, above, and no password). The
  # hash is read by Caddy from the file when its config loads; if the file
  # is missing or empty the placeholder is empty and Caddy refuses the
  # config. Both matchers use the same `host`, so no request reaches Mailpit
  # without passing one of the two gates.
  mailpitMatchers = ''
    @mailpit host ${mailHost}
    @mailpit_password {
      host ${mailHost}
      ${optionalString restricted "not remote_ip ${addrs}"}
    }
  '';
  mailpitRoutes = ''
    basic_auth @mailpit_password bcrypt "Mailpit ${cfg.wildcardDomain}" {
      ${mp.uiAuth.user} {file.${toString mp.uiAuth.hashFile}}
    }
    reverse_proxy @mailpit unix/${mp.uiSocket}
  '';

  restrictedRoutes = ''
    respond @restricted_other "forbidden" 403
    respond @restricted_prodcopy "forbidden: a production copy is loaded" 403
  '' + optionalString mp.enable ''
    respond @restricted_mail_prodcopy "forbidden: a production copy is loaded, or Mailpit still holds its mail" 403
    respond @restricted_mail_events "forbidden: no live events" 403
    respond @restricted_mail_write "forbidden: read-only" 403
  '';
  # https://www.cloudflare.com/ips-v4 and /ips-v6, fetched 2026-12-08.
  # Behind Cloudflare: the app gets one X-Forwarded-For entry (the visitor,
  # from CF-Connecting-IP via trusted_proxies) and Caddy's own Host/Proto,
  # never ones passed through from the edge. Empty when the option is off.
  proxyHeaders = optionalString cfg.behindCloudflare ''
     {
      header_up X-Forwarded-For {client_ip}
      header_up X-Forwarded-Host {host}
      header_up X-Forwarded-Proto {scheme}
    }'';

  cloudflareRanges = [
    "173.245.48.0/20" "103.21.244.0/22" "103.22.200.0/22" "103.31.4.0/22"
    "141.101.64.0/18" "108.162.192.0/18" "190.93.240.0/20" "188.114.96.0/20"
    "197.234.240.0/22" "198.41.128.0/17" "162.158.0.0/15" "104.16.0.0/13"
    "104.24.0.0/14" "172.64.0.0/13" "131.0.72.0/22"
    "2400:cb00::/32" "2606:4700::/32" "2803:f800::/32" "2405:b500::/32"
    "2405:8100::/32" "2a06:98c0::/29" "2c0f:f248::/32"
  ];
in
{
  # keisi-ship's `ship` user (off until keisi.shipKeys is set), Mailpit,
  # production copies for a staging box (off until keisi.stagingCopy.enable),
  # PostgreSQL with its backups for apps listed in
  # services.keisi.postgres.databases (inert until then), and the proof that
  # a SQLite app's off-site copy is good (services.keisi.backupCheck).
  imports = [ ./ship.nix ./mailpit.nix ./staging-copy.nix ./postgres.nix ./postgres-backup.nix ./rustfs.nix ./egress.nix ./backup-check.nix ];

  options.services.keisi = {
    enable = mkEnableOption "the keisi managed app runner";

    package = mkOption {
      type = types.package;
      default = pkgs.callPackage ../pkgs/keisi-deploy.nix ({
        # pg_dump for the pre-swap snapshot of a PostgreSQL app: the server's
        # own version, and only on a box that runs PostgreSQL at all — a
        # SQLite-only box's keisi-deploy gains no dependency.
        postgresqlPackage =
          if cfg.postgres.databases != [ ] then config.services.postgresql.finalPackage else null;
        # Apps it deploys only over a proven off-site copy (requireForDeploy).
        inherit (cfg) backupCheck;
        litestreamUnits = lib.mapAttrs (_: i: i.unit) (builtins.intersectAttrs cfg.backupCheck cfg.litestreamInstances);
      } // optionalAttrs cfg.perAppUsers {
        # Data work as app-<app>; apps without a user refused.
        perAppUsers = true;
        apps = cfg.apps;
      });
      defaultText = lib.literalExpression "pkgs.callPackage ../pkgs/keisi-deploy.nix { postgresqlPackage = …; backupCheck = …; litestreamUnits = …; perAppUsers = …; apps = …; }";
      description = "The keisi-deploy package (replaceable in tests).";
    };

    apps = mkOption {
      type = types.listOf types.str;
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

    perAppUsers = mkOption {
      type = types.bool;
      default = false;
      description = ''
        Run every app as a user of its own instead of the shared `apps` user.

        Off (the default), every app@ instance runs as `apps`: any app can
        read and change every other app's data under /var/lib/apps, read
        every other app's keys from /proc/<pid>/environ, and reach anything
        else that runs as `apps`.

        On:
        - each app in `apps` gets a system user and group `app-<name>`,
          declared when the box is built (so no name may start with
          `app-`); `apps` itself is no longer declared. An app that is not
          in `apps` has no user: keisi-deploy refuses it, app@ skips it
          (it is not started, and not failed), and adding an app now needs
          a rebuild of the box first;
        - app@<name> runs as app-<name>, may write /var/lib/apps/<name>
          only, and sees no other user's processes (ProtectProc=invisible);
        - /var/lib/apps/<name> and /run/apps/<name> belong to app-<name>
          (0750); /var/lib/apps and /etc/apps are root's, 0711, so an app
          finds its own directory but cannot list the others;
        - the env files, /etc/apps/*.env, are made root's and 0400 at boot,
          at each switch and at each app start, however they were written
          (systemd reads them as root). Until then a file written with a
          looser mode (`sudo tee` makes 0644) is readable by every user on
          the box: /etc/apps is 0711 and the names are known. Write them
          0400 (`install -m 0400`) or through sops-nix. A file an app must
          read itself goes in /etc/apps under any other name,
          root:app-<name>, 0640;
        - keisi-deploy (backups, pg_dump), keisi-stage (load, reset, the
          sandboxed scrub and seed) and the PostgreSQL peer map use the
          app's own user;
        - Caddy's unit gets every app-<name> group, for the sockets in
          /run/apps/<name>, and its unit cannot see /var/lib/apps at all.

        Not separated by this: the binaries under /opt/apps (world-readable),
        the network, and what the box serves on loopback to everyone
        (Mailpit's SMTP, RustFS, the PostgreSQL socket: those are guarded by
        their own credentials and the peer map).

        Switching it on (or off) starts every deployed app, also one that
        was stopped on purpose, and on its first start as its new user
        systemd changes the owner of everything under that app's
        /var/lib/apps/<name>. A deployed app that is not in `apps` stops at
        the switch (compare `ls /opt/apps` with `apps` first). Switching
        back off is the way back: the same happens in reverse, to `apps`.
        Anything the host runs as `apps` itself (a Litestream or backup
        unit, a tmpfiles rule, an admin wrapper) must move to another user
        in the same change; see `dataWriters`.
      '';
    };

    dataWriters = mkOption {
      type = types.attrsOf (types.listOf types.str);
      default = { };
      example = { purse = [ "litestream" ]; };
      description = ''
        Users (not an app's own) that may read and write an app's data
        directory, /var/lib/apps/<app>: a Litestream or a nightly
        `sqlite3 .backup` running as a user of its own. Requires
        `perAppUsers`, and each user must be declared on the box.

        One user per app (litestream-<app>, say): a user listed for two
        apps is refused. A writer follows whatever the app plants in its
        directory (its database replaced by a symlink into another app's
        directory, say), so a user in two apps' groups would join them.
        For the same reason a writer should not follow symlinks where it
        can avoid it, and should write its output (replicas, snapshots)
        outside the app's directory.

        Each user joins the group app-<app>. That app's directory becomes
        2770 (group-writable, and setgid so that what the users create there
        belongs to group app-<app>), and at each start of app@<app>,
        before and after the app itself starts, what the app owns there and
        the group can already read is made group-writable (directories the
        group can already enter: also setgid), as app-<app>, never as root.
        What has no group permission at all (a 0600 pg_dump, a 0700
        directory) is left private. That covers the database the app
        created on its first start (0640), and a Litestream directory
        carried over from when Litestream ran as `apps` (0750, 0640): no
        manual step. It does not cover a database keisi-stage-load or
        keisi-stage-reset put in place: that one is 0600 (made under umask
        077), so it stays private and the writer cannot open it until the
        app's user makes it group-readable (`chmod g+r`; the next start then
        shares it). A writer must therefore fail loudly when it cannot open
        the database, never carry on quietly (keisi-infra's do).

        Joining app-<app> gives the writer all that group has, not only
        the data directory: /run/apps/<app> and the app's sockets in it
        (0770), so it can talk to the app directly, behind Caddy and its
        gates (restrictedClients, Mailpit's password), to an app that
        trusts the forwarding headers it is sent (APP_TRUSTED_PROXY=true);
        and any file in /etc/apps made root:app-<app>, 0640.

        A user's unit must be restarted to pick up a group it was just given
        (a switch that also changes the unit does so). Run such units with
        UMask=0007, so what they create (Litestream's `.<app>.db-litestream`
        directory) is the app's to change as well. SQLite gives `-wal` and
        `-shm` the database's own mode, so they stay writable by both.

        Caddy is in the same group (for the socket) but cannot see
        /var/lib/apps (perAppUsers). Apps not listed keep 0750.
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

    wildcardTls = mkOption {
      type = types.nullOr types.str;
      default = null;
      internal = true;
      description = ''
        The body of the wildcard vhost's `tls` block. Null (the default):
        `dns <dnsProvider> {env.CADDY_DNS_TOKEN}`. Tests set `issuer internal`.
      '';
    };

    restrictedClients = {
      addresses = mkOption {
        type = types.listOf types.str;
        default = [ ];
        example = [ "100.119.30.95/32" "fd7a:115c:a1e0::6b01:1eba/128" ];
        description = ''
          Source addresses (IPs or CIDRs; Caddy `remote_ip`, the address of
          the connection itself, never a header) that get only part of the
          wildcard vhost:

          - `<app>.<wildcardDomain>` for the apps in `restrictedClients.apps`,
            except while `<prodCopyDir>/prodcopy-<app>` exists;
          - the Mailpit UI (`services.keisi.mailpit`), GET and HEAD only and
            without its live event stream, except while any
            `<prodCopyDir>/prodcopy-*` exists and afterwards until
            `systemctl start keisi-mailpit-purge` has emptied Mailpit;
          - nothing else: every other name is refused (403).

          List EVERY address of each client: a tailnet node has an IPv4
          (100.x) and an IPv6 (fd7a:...) address, and an unlisted one is
          an unrestricted client. With any address set, both families are
          required.

          Every other source reaching Caddy may reach everything. On
          keisi-home these are Forge's tailnet addresses: agents can test the
          staging apps but not the real-data apps or a loaded production copy.

          Only the wildcard vhost is gated, so this cannot be combined with
          `domains`; a hand-written services.caddy.virtualHosts entry is not
          gated either.
        '';
      };

      apps = mkOption {
        type = types.listOf types.str;
        default = [ ];
        example = [ "sharedgrove" "citadel" ];
        description = "Apps (from services.keisi.apps) that restrictedClients.addresses may reach.";
      };

      prodCopyDir = mkOption {
        type = types.str;
        default = "/var/lib/keisi-staging";
        readOnly = true;
        description = ''
          While `<prodCopyDir>/prodcopy-<app>` exists, restrictedClients are
          refused `<app>.<wildcardDomain>`, and while any `prodcopy-*` file
          exists, the Mailpit UI. Checked on every request. Whatever loads a
          production copy writes the file first and removes it after the
          seed is back. The directory is kept root-owned, 0755.

          Checked per request, so a connection opened before the flag
          appears is not cut by it. For an app that is fine: loading a copy
          means restarting the app, which ends its connections. Mailpit's
          event stream is refused to restrictedClients for this reason.

          With Mailpit on, the first prodcopy-* flag also sets
          `<prodCopyDir>/mailpit-tainted` (a path unit), and restricted
          clients stay refused the Mailpit UI until
          `systemctl start keisi-mailpit-purge` deletes every message and
          clears it. The purge refuses while any prodcopy-* flag exists.
        '';
      };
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

    behindCloudflare = mkOption {
      type = types.bool;
      default = false;
      description = ''
        The box's public names (`domains` and the wildcard vhost) sit behind
        Cloudflare's proxy ("orange cloud"). This applies to every vhost
        on the box, because the `servers` setting is global:
        - Caddy trusts Cloudflare's published ranges (cloudflareRanges above)
          and takes the visitor's address from `CF-Connecting-IP`, also in
          the access logs.
        - Each app vhost sends the app exactly one `X-Forwarded-For` entry,
          the visitor, and Caddy's own `X-Forwarded-Host`/`-Proto`, never
          ones passed through from the edge.
        Without this, every visitor arriving through the same Cloudflare
        edge looks like one client to the apps' rate limits.

        Requests from any other address (someone reaching the origin
        directly) keep their real peer address; their `CF-Connecting-IP`
        is ignored. Update the ranges from https://www.cloudflare.com/ips/
        when Cloudflare changes them.
      '';
    };

    listeners = mkOption {
      type = types.attrsOf (types.submodule {
        options = {
          app = mkOption {
            type = types.str;
            example = "bresson";
            description = "The app (in services.keisi.apps) that serves this listener.";
          };
          envVar = mkOption {
            type = types.str;
            example = "APP_ADMIN_ADDR";
            description = "The variable through which app@<app> is told the socket's path.";
          };
        };
      });
      default = { };
      example = { bresson-admin = { app = "bresson"; envVar = "APP_ADMIN_ADDR"; }; };
      description = ''
        A second listener for an app, on a name of its own (shared box only):
        `<name>.<wildcardDomain>` goes to the unix socket
        `/run/apps/<app>/<name>.sock`, and app@<app> gets that path in
        `envVar`, so the app listens there besides its own app.sock. Bresson
        uses it for its admin (APP_ADMIN_ADDR).

        restrictedClients are refused these names: a second listener is
        usually an app's admin. Apps without one are not changed in any way.
      '';
    };

    hostRoutes = mkOption {
      type = types.attrsOf (types.submodule {
        options = {
          upstream = mkOption {
            type = types.str;
            description = "Caddy reverse_proxy upstream, e.g. 127.0.0.1:9000 or unix//run/x.sock.";
          };
          restrictedClientsMayReach = mkOption {
            type = types.bool;
            default = false;
            description = "Whether restrictedClients may reach this name.";
          };
        };
      });
      default = { };
      internal = true;
      description = ''
        `<name>.<wildcardDomain>` routed to something other than an app's
        app.sock, ahead of the app route. Set by `listeners` and by
        services.keisi.rustfs; not meant to be set directly.
      '';
    };
  };

  config = mkIf cfg.enable (mkMerge [
    (mkIf (!perApp) {
      # ── One shared, sandboxed runtime user for all app instances ─────────
      # (On a shared dev box this trades per-app isolation for simplicity; a
      # prod box runs a single app, so `apps` effectively IS that app's user.
      # services.keisi.perAppUsers gives each app its own, below.)
      users.users.apps = { isSystemUser = true; group = "apps"; };
      users.groups.apps = { };
      users.users.caddy.extraGroups = [ "apps" ]; # so Caddy can reach the sockets

      systemd.tmpfiles.rules = [
        "d /opt/apps     0755 root root -"
        "d /var/lib/apps 0750 apps apps -"
        "d /etc/apps     0750 root apps -"
      ];
    })

    # ── services.keisi.perAppUsers: a user and group per app ───────────────
    (mkIf perApp {
      users.users = lib.listToAttrs (map (app: nameValuePair (appUser app) {
        isSystemUser = true;
        group = appUser app;
        description = "keisi app ${app}";
      }) cfg.apps)
      # services.keisi.dataWriters: each writer joins its apps' groups.
      // lib.zipAttrsWith (_: groups: { extraGroups = lib.concatLists groups; })
        (lib.concatLists (mapAttrsToList (app: users: map (u: { ${u} = [ (appUser app) ]; }) users) cfg.dataWriters));
      users.groups = lib.listToAttrs (map (app: nameValuePair (appUser app) { }) cfg.apps);

      # Root's, and 0711: each app user may pass through to its own
      # directory (/var/lib/apps/<app>, 0750, made by its unit), but none may
      # list the others or create anything here. The same for /etc/apps:
      # 0711, not 0700, because a file there that one app must read itself
      # (an allowlist it reads live) is made root:app-<app>, 0640, and named
      # anything but *.env. The env files (*.env) are root's and 0400,
      # enforced at boot, at each switch and at each app start
      # (lockEnvFiles): systemd reads them as root before it drops to the
      # app's user, and an app that guessed another's name reads nothing.
      # Between those times a file written by hand with a looser mode is
      # readable by anyone who guesses its name (the option says so).
      systemd.tmpfiles.rules = [
        "d /opt/apps     0755 root root -"
        "d /var/lib/apps 0711 root root -"
        "d /etc/apps     0711 root root -"
        # At boot and at each switch (systemd-tmpfiles-resetup). `z` leaves
        # a symlink's target alone.
        "z /etc/apps/*.env 0400 root root -"
      ];

      # Which apps have a user (app-<name>): app@ starts only these (see its
      # ConditionPathExists). A deployed app that is not in services.keisi.apps
      # is skipped, not failed: no 217/USER, no failed switch or boot.
      environment.etc = lib.listToAttrs (map (app: nameValuePair "keisi/app-users/${app}" {
        text = "app-${app}\n";
      }) cfg.apps);

      # Caddy reaches each app's sockets (/run/apps/<app>, 0750, and the
      # sockets in it, 0770: app@'s UMask) through that app's group. The
      # groups are given to its unit rather than its user, so that a new app
      # (a changed list) changes the unit and restarts Caddy with the new
      # group; a running process does not pick up a group it was just added
      # to. The same groups would open the app's data directory (0750, or
      # 2770 with dataWriters) to Caddy, which never needs it: its unit
      # cannot see /var/lib/apps at all. What Caddy can still read through
      # them is anything else a host gives an app's group (a file in
      # /etc/apps made root:app-<app>, say).
      systemd.services.caddy = mkIf config.services.caddy.enable {
        serviceConfig = {
          SupplementaryGroups = map appUser cfg.apps;
          InaccessiblePaths = [ "-/var/lib/apps" ];
        };
      };

      assertions = [
        {
          assertion = lib.all (app: builtins.match "[a-z][a-z0-9-]*" app != null && builtins.stringLength (appUser app) <= 31) cfg.apps;
          message = "services.keisi.perAppUsers: each app's user is app-<name>, so each name in services.keisi.apps must be lower-case letters, digits and '-', start with a letter, and be at most 27 characters (a user name is at most 31).";
        }
        {
          # App x's user, app-x, would be the name of app app-x's database
          # role, and a plain same-name peer login would make it that role.
          assertion = !(lib.any (lib.hasPrefix "app-") cfg.apps);
          message = "services.keisi.perAppUsers: no name in services.keisi.apps may start with `app-` (app x runs as app-x, which would then be another app's name).";
        }
        {
          assertion = lib.all (app: builtins.elem app cfg.apps) (builtins.attrNames cfg.dataWriters);
          message = "services.keisi.dataWriters: each app must be in services.keisi.apps.";
        }
        {
          # (This module adds the group to users.users.<name>, so the name
          # alone is always there: look for a user someone declared.)
          assertion = lib.all (u: let d = config.users.users.${u}; in d.isSystemUser || d.isNormalUser)
            (lib.concatLists (builtins.attrValues cfg.dataWriters));
          message = "services.keisi.dataWriters: each user must be declared on the box (users.users.<name>, or by the module that runs it).";
        }
        {
          assertion = lib.all (u: u != "root" && u != "apps" && !(lib.hasPrefix "app-" u)) (lib.concatLists (builtins.attrValues cfg.dataWriters));
          message = "services.keisi.dataWriters: a writer is a user of its own (litestream, say), never root, `apps` or an app's user (app-<name>).";
        }
        {
          # A user in two apps' groups follows what either app plants in its
          # directory (its database replaced by a symlink into the other's)
          # and so joins the two.
          assertion = let all = lib.concatLists (builtins.attrValues cfg.dataWriters);
            in builtins.length all == builtins.length (lib.unique all);
          message = "services.keisi.dataWriters: a writer serves one app only (litestream-<app>, say); a user listed for two apps would join them.";
        }
      ];
    })

    # ── services.keisi.dataWriters: the app's directory group-writable ─────
    # A drop-in for each of these apps' instances only (app@<app>.service.d).
    #
    # StateDirectoryMode: systemd applies it to /var/lib/apps/<app> at every
    # start, and its recursive change of owner (below) keeps each file's
    # mode bits, setgid included (systemd's exec-invoke.c: path_chown_recursive
    # with mask 07777 unless DynamicUser). The setgid bit makes what a
    # writer creates there belong to group app-<app>.
    #
    # shareData, as app-<app> (the unit's own User=, not "+": root never
    # touches the tree), before the app starts and again once it is healthy:
    # what app-<app> owns there and the group can already read becomes
    # group-writable (directories the group can enter: also setgid); what
    # has no group permission stays private. Before: what was carried over
    # (from a Litestream that ran as `apps`, chowned to app-<app> but
    # 0750/0640), and a database put in place by hand that is already
    # group-readable. Not a database keisi-stage-load or -reset put in place:
    # it is 0600 (mktemp, under umask 077), so it stays private from the
    # writers until the app's user makes it group-readable; the writer's
    # own tooling must refuse loudly meanwhile (see the option).
    # After: the database the app made on its first start (SQLite makes it
    # 0644, less the UMask: 0640). A file another user owns is left alone;
    # that user's UMask decides. The `-`: a failure is logged, never fails
    # the app.
    (mkIf (cfg.dataWriters != { }) {
      assertions = [{
        assertion = perApp;
        message = "services.keisi.dataWriters needs services.keisi.perAppUsers: without it every app, and anything given its data, is the one `apps` user.";
      }];
      systemd.services = lib.mapAttrs' (app: _: nameValuePair "app@${app}" {
        overrideStrategy = "asDropin";
        serviceConfig = {
          StateDirectoryMode = "2770";
          ExecStartPre = [ "-${shareData} %i" ];
          ExecStartPost = [ "-${shareData} %i" ];
        };
      }) cfg.dataWriters;
    })

    {
      assertions = [{
        assertion = lib.all (app: builtins.elem app cfg.apps) (builtins.attrNames cfg.domains);
        message = "services.keisi.apps must include every app in services.keisi.domains.";
      }];

      # `keisi-deploy` on PATH; deploy user runs it via (passwordless) sudo.
      # keisi-deploy-without-backup: root by hand, one deploy past its refusal
      # (exit 74) to deploy without a backup.
      environment.systemPackages = [
        cfg.package
        (pkgs.callPackage ../pkgs/keisi-deploy-without-backup.nix { inherit (cfg) apps; })
        pkgs.sqlite
      ];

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
        script = if !perApp then ''
          for d in /opt/apps/*/; do
            app="$(basename "$d")"
            [ -e "$d/current" ] || continue
            ${pkgs.systemd}/bin/systemctl start "app@$app.service" --no-block
          done
        '' else ''
          for d in /opt/apps/*/; do
            app="$(basename "$d")"
            [ -e "$d/current" ] || continue
            # Deployed, but with no user: an app that is not (or no longer)
            # in services.keisi.apps. app@ would skip it anyway (its
            # ConditionPathExists); say why here.
            if ! ${pkgs.getent}/bin/getent passwd "app-$app" >/dev/null; then
              echo "keisi-apps-boot: not starting $app: it is deployed under /opt/apps/$app but has no user app-$app (it is not in services.keisi.apps)" >&2
              continue
            fi
            ${pkgs.systemd}/bin/systemctl start "app@$app.service" --no-block
          done
        '';
        # perAppUsers: this unit differs with the option on (and with each
        # set of dataWriters), so a switch that turns the option on or off,
        # or changes dataWriters, runs it again and starts every deployed
        # app. That matters for the apps whose dataWriters drop-in
        # (app@<app>.service.d) goes away in the switch: switch-to-
        # configuration takes an instance whose drop-ins are all removed for
        # a removed unit and only stops it. Starting the others is a no-op.
        restartTriggers = lib.optional perApp
          (builtins.toJSON { perAppUsers = true; inherit (cfg) dataWriters; });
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
        unitConfig.ConditionPathExists =
          if perApp
          # perAppUsers: and only an app that has a user (app-%i); see
          # /etc/keisi/app-users above. A restart by switch-to-configuration
          # or a start by anything else leaves it skipped, not failed.
          then [ "/opt/apps/%i/current" "/etc/keisi/app-users/%i" ]
          else "/opt/apps/%i/current";
        after = [ "network-online.target" ];
        wants = [ "network-online.target" ];
        serviceConfig = {
          ExecStart = "/opt/apps/%i/current";
          # perAppUsers: every env file in /etc/apps root's and 0400 before
          # this one is read (lockEnvFiles; "+": as root).
          ExecStartPre = mkIf perApp [ "+${lockEnvFiles}" ];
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
          # perAppUsers: app-<name>. systemd resolves specifiers in User= and
          # Group= (load-fragment.c, config_parse_user_group_compat:
          # unit_full_printf), so the template names each instance's user;
          # the user must exist when the instance starts.
          User = if perApp then "app-%i" else "apps";
          Group = if perApp then "app-%i" else "apps";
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
          # Owned by User=/Group=. When it already exists with another owner
          # (switching perAppUsers on or off), systemd changes the owner of
          # everything in it first. systemd.exec(5), on RuntimeDirectory=,
          # StateDirectory= and the rest: "If the specified directories
          # already exist and their owning user or group do not match the
          # configured ones, all files and directories below the specified
          # directories as well as the directories themselves will have
          # their file ownership recursively changed to match what is
          # configured."
          StateDirectory = "apps/%i"; # /var/lib/apps/<app>/
          StateDirectoryMode = "0750";

          # hardened profile (free for CGO-free static binaries)
          NoNewPrivileges = true;
          PrivateTmp = true;
          PrivateDevices = true;
          ProtectSystem = "strict";
          ProtectHome = true;
          ReadWritePaths = [ (if perApp then "/var/lib/apps/%i" else "/var/lib/apps") ];
          CapabilityBoundingSet = "";
          RestrictAddressFamilies = [ "AF_INET" "AF_INET6" "AF_UNIX" ];
          SystemCallFilter = [ "@system-service" ];
          MemoryDenyWriteExecute = true;
          LockPersonality = true;
          RestrictNamespaces = true;
          ProtectKernelTunables = true;
          ProtectKernelModules = true;
          ProtectControlGroups = true;
          # perAppUsers: other users' processes are not even listed in /proc
          # (their environment, with their keys, is closed to another uid
          # anyway).
          ProtectProc = mkIf perApp "invisible";
          Restart = "always";
          RestartSec = 2;
        };
      };
    }

    # ── Shared box: one wildcard vhost routes every subdomain by socket ────
    (mkIf (cfg.wildcardDomain != null) {
      assertions = [{
        assertion = cfg.dnsProvider != null || cfg.wildcardTls != null;
        message = "services.keisi.wildcardDomain requires dnsProvider (Caddy DNS-01 wildcard cert).";
      }];
      services.caddy = {
        enable = true;
        virtualHosts."*.${cfg.wildcardDomain}".extraConfig = ''
          tls {
            ${if cfg.wildcardTls != null then cfg.wildcardTls else "dns ${cfg.dnsProvider} {env.CADDY_DNS_TOKEN}"}
          }
          ${optionalString cfg.noindex ''header X-Robots-Tag "noindex, nofollow"''}
        '' + (if !(restricted || mp.enable || routes != { }) then ''
          reverse_proxy unix//run/apps/${appLabel}/app.sock${proxyHeaders}
        '' else ''
          ${optionalString restricted restrictedMatchers}
          ${optionalString mp.enable mailpitMatchers}
        '' + hostRouteMatchers + ''
          route {
            ${optionalString restricted restrictedRoutes}
            ${optionalString mp.enable mailpitRoutes}
        '' + hostRouteRoutes + ''
            reverse_proxy unix//run/apps/${appLabel}/app.sock${proxyHeaders}
          }
        '');
      };
    })

    # ── Second listeners: <name>.<wildcardDomain> → /run/apps/<app>/<name>.sock
    (mkIf (cfg.listeners != { }) {
      assertions = [
        {
          assertion = cfg.wildcardDomain != null;
          message = "services.keisi.listeners are names under services.keisi.wildcardDomain; set it.";
        }
        {
          assertion = lib.all (l: builtins.elem l.app cfg.apps) (builtins.attrValues cfg.listeners);
          message = "services.keisi.listeners: each listener's app must be in services.keisi.apps.";
        }
        {
          assertion = lib.all (name: !(builtins.elem name cfg.apps) && !(mp.enable && name == mp.uiHost)) (builtins.attrNames cfg.listeners);
          message = "services.keisi.listeners: a listener's name must not be an app's or Mailpit's (it would hide it).";
        }
        {
          assertion = lib.all (name: builtins.match "[a-z0-9]([a-z0-9-]*[a-z0-9])?" name != null) (builtins.attrNames cfg.listeners);
          message = "services.keisi.listeners: a listener's name is one DNS label (lowercase letters, digits and '-').";
        }
      ];
      services.keisi.hostRoutes = lib.mapAttrs (name: l: {
        upstream = "unix//run/apps/${l.app}/${name}.sock";
      }) cfg.listeners;
      # A drop-in for that app's instance only (app@<app>.service.d): every
      # other app@ instance is left exactly as the template makes it.
      systemd.services = mkMerge (mapAttrsToList (name: l: {
        "app@${l.app}" = {
          overrideStrategy = "asDropin";
          environment.${l.envVar} = "/run/apps/${l.app}/${name}.sock";
        };
      }) cfg.listeners);
    })

    # ── Caddy's admin API off TCP where Caddy is the gate ──────────────────
    # By default Caddy's admin API listens on localhost:2019, and anything on
    # the box (every app, whatever its user) could POST a new config there:
    # drop the restricted-client routes or the Mailpit password. On a box
    # that gates clients (restrictedClients), serves Mailpit, or keeps the apps
    # apart (perAppUsers: one app could otherwise read the DNS token there and
    # route another app's domain to itself), it is a unix socket in Caddy's
    # own 0700 runtime directory instead, mode 0200 (Caddy's default for a
    # socket): only Caddy (its ExecReload) and root reach it. Other boxes are
    # left as they were.
    (mkIf (cfg.wildcardDomain != null && (restricted || mp.enable || cfg.perAppUsers)) {
      services.caddy.globalConfig = "admin unix/${caddyAdminSocket}";
      systemd.services.caddy.serviceConfig = {
        RuntimeDirectory = "caddy";
        RuntimeDirectoryMode = "0700";
      };
    })

    (mkIf (rc.addresses != [ ] || rc.apps != [ ]) {
      assertions = [
        {
          assertion = cfg.wildcardDomain != null;
          message = "services.keisi.restrictedClients gates the wildcard vhost; set services.keisi.wildcardDomain.";
        }
        {
          assertion = cfg.domains == { };
          message = "services.keisi.restrictedClients gates only the wildcard vhost, so it cannot be combined with services.keisi.domains (those vhosts would let restricted clients through).";
        }
        {
          assertion = lib.all (app: builtins.elem app cfg.apps) rc.apps;
          message = "services.keisi.restrictedClients.apps must be apps in services.keisi.apps.";
        }
        {
          assertion = rc.addresses != [ ];
          message = "services.keisi.restrictedClients.apps is set but restrictedClients.addresses is empty, so it restricts no one.";
        }
        {
          assertion = lib.any (lib.hasInfix ":") rc.addresses && lib.any (a: !lib.hasInfix ":" a) rc.addresses;
          message = "services.keisi.restrictedClients.addresses must list both IPv4 and IPv6 addresses: a client reaching the box over the family you left out would be unrestricted.";
        }
      ];
      # The production-copy flag files live here (written by the operator's
      # production-copy script, not by Nix). Root-owned and world-readable
      # so Caddy can stat what is in it and nothing but root can write it.
      systemd.tmpfiles.rules = [ "d ${rc.prodCopyDir} 0755 root root -" ];
    })

    (mkIf mp.enable {
      assertions = [{
        assertion = cfg.wildcardDomain != null;
        message = "services.keisi.mailpit serves its UI under services.keisi.wildcardDomain; set it.";
      }];
    })

    # ── Mail from a production copy stays away from restricted clients ────
    # Mailpit keeps its messages, so mail a production copy sent would be
    # readable again the moment the flag goes. The first prodcopy-* flag
    # marks Mailpit tainted; only a purge (every message deleted) clears it.
    (mkIf (mp.enable && restricted) {
      systemd.paths.keisi-mailpit-taint = {
        description = "mark Mailpit tainted when a production copy is loaded";
        wantedBy = [ "paths.target" ];
        pathConfig.PathExistsGlob = "${rc.prodCopyDir}/prodcopy-*";
      };
      systemd.services.keisi-mailpit-taint = {
        description = "mark Mailpit as holding production-copy mail";
        serviceConfig = {
          Type = "oneshot";
          # Stays active, so the path unit does not re-trigger it in a loop;
          # keisi-mailpit-purge stops it.
          RemainAfterExit = true;
          ExecStart = "${pkgs.coreutils}/bin/touch ${mailTaint}";
        };
      };
      systemd.services.keisi-mailpit-purge = {
        description = "delete every Mailpit message and clear the production-copy taint";
        conflicts = [ "keisi-mailpit-taint.service" ];
        after = [ "mailpit-keisi.service" ];
        requires = [ "mailpit-keisi.service" ];
        serviceConfig.Type = "oneshot";
        script = ''
          set -eu
          for f in ${rc.prodCopyDir}/prodcopy-*; do
            if [ -e "$f" ]; then
              echo "keisi-mailpit-purge: $f exists; remove every prodcopy flag first" >&2
              exit 1
            fi
          done
          ${pkgs.curl}/bin/curl -fsS --unix-socket ${mp.uiSocket} -X DELETE http://localhost/api/v1/messages
          echo
          rm -f ${mailTaint}
          echo "keisi-mailpit-purge: Mailpit emptied; restricted clients may read it again"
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
              reverse_proxy unix//run/apps/${app}/app.sock${proxyHeaders}
            '';
          }
        ) cfg.domains;
      };
    })

    # ── Cloudflare in front of the box: the visitor's real address ───────
    (mkIf cfg.behindCloudflare {
      services.caddy.globalConfig = ''
        servers {
          trusted_proxies static ${concatStringsSep " " cloudflareRanges}
          client_ip_headers CF-Connecting-IP
        }
      '';
    })
  ]);
}
