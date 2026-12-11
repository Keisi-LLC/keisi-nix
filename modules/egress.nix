{ config, lib, pkgs, ... }:

# services.keisi.egress — what an app may reach on the network, enforced by
# the kernel rather than by the app.
#
# Agents write most of the apps' code, and a malicious change is hard to
# spot in review. With this on, even a malicious build of an app can talk
# only to the hosts that app legitimately needs, so it cannot carry the
# box's data anywhere else.
#
#   services.keisi.egress.apps.citadel = {
#     address = "127.0.10.1";
#     mode = "log";                       # then "enforce"
#     allow = [ "keisi-citadel.s3.us-west-004.backblazeb2.com" "api.resend.com" ];
#     forwards."1025" = "127.0.0.1:1025"; # Mailpit's SMTP (mailpit.nix)
#   };
#
# How (for each app listed in `apps`; every other app is left exactly as
# the template in apps.nix makes it):
#
#   app@citadel ──► 127.0.10.1:3128 ──► keisi-egress ──► allowed host:443
#    (its cgroup may reach      (CONNECT only, allowlist, public addresses
#     127.0.10.1 and nothing     only, SNI must match; logs every connection)
#     else: IPAddressDeny=any,
#     IPAddressAllow=…/32)      127.0.10.1:1025 ──► 127.0.0.1:1025 (a forward)
#
# - Each app has a loopback address of its own, `address`, in
#   127.0.10.1–254 (the whole of 127.0.0.0/8 is local on Linux, so nothing
#   has to be configured on lo). Not 127.0.0.1: allowing that would open
#   every loopback service on the box to the app. Set by hand, never
#   derived, so that adding an app never moves another one's.
# - keisi-egress.socket holds every app's proxy port and forwards for good
#   (socket activation): they stay bound while keisi-egress restarts or is
#   down, and a connection starts it again. Every app listed here also gets
#   SocketBindDeny: enforce `any` (no IP bind at all; it listens on unix
#   sockets), log TCP only (UDP binds, HTTP/3 say, keep working), so it
#   cannot take another app's address and port. An app NOT listed here is
#   not changed, so it could bind an address in 127.0.10.0/24 that no app
#   uses yet (README).
# - enforce: app@<app> gets IPAddressDeny=any and IPAddressAllow=<its
#   address>/32. systemd attaches these to the unit's cgroup as BPF
#   programs, so they hold for every process of the app whatever it does
#   (no capability can lift them: the app has none). DNS is blocked with
#   everything else, so lookups cannot carry data out either; the proxy
#   resolves names, and only names on the allowlist. A direct connection
#   is dropped, not refused: the app sees its connect time out.
# - enforce: the app gets a /run of its own, empty and read-only
#   (TemporaryFileSystem), with only these bound back in: /run/apps/<app>
#   (its sockets, at the same path, so Caddy and the health gate find
#   them), /run/systemd/journal (logging), /run/postgresql for an app in
#   services.keisi.postgres.databases, and the app's `runPaths`. Every
#   other local daemon that would make a request for the app over a unix
#   socket, which is the network by another road (nscd and resolved look
#   names up, D-Bus, tailscaled, …), is not there at all, also after it
#   restarts. /nix/var is hidden the same way: nix-daemon's socket would
#   fetch any URL for it. And a PID namespace of its own (PrivatePIDs), with
#   its own /proc: /proc/<pid>/root of another process with the same uid
#   would lead back to the full /run otherwise.
# - The app gets HTTPS_PROXY (and https_proxy) = http://<address>:3128,
#   KEISI_EGRESS_ADDR = <address> and an empty NO_PROXY; Go's net/http and
#   the AWS SDK honour these. Plain HTTP is never proxied. Unix sockets
#   (its own app.sock, PostgreSQL's) are not IP and are not affected.
# - log: the same proxy and variables, TCP bind denial, but no IP filter,
#   the usual /run and PIDs; the proxy allows everything and logs what enforce would
#   refuse ("would-refuse"). What goes around the proxy is logged by the
#   kernel (nftables, below).
#
# Two nftables tables (neither is part of networking.firewall, so they
# work the same on the default iptables firewall, which these hosts use,
# and on an nftables one; they only reject connections to 127.0.10.0/24
# and only log the rest, so they cannot open or close anything else):
#
# - `inet keisi-egress-guard`, static: a new connection to 127.0.10.0/24
#   is refused unless it is TCP to an app's proxy port or one of its
#   forwards. Without it, an app in enforce mode could reach every service
#   on the box that listens on 0.0.0.0 or [::] (sshd, Caddy, …) at its own
#   address. With networking.nftables on, it is one of
#   networking.nftables.tables, so it is loaded in the same transaction as
#   the rest of the ruleset (and its flush): never absent. Otherwise
#   keisi-egress-nft loads it, replacing it atomically on each change.
# - `inet keisi-egress-log`, rebuilt as apps start: a rule per log-mode app
#   matching its cgroup
#   (socket cgroupv2 … "system.slice/system-app.slice/app@<app>.service")
#   logs, rate-limited, each new connection it opens other than to its own
#   address: `journalctl -k --grep 'keisi-egress direct'`. nft resolves a
#   cgroup path to the cgroup's id when the rule is loaded, and a restarted
#   app gets a new cgroup, so the table is rebuilt (atomically, under a
#   lock) at every start of an egress app, as root, before its main process
#   (ExecStartPre=+), and by keisi-egress-nft at boot and on each switch.
#
# enforce fails closed: before an app in enforce mode starts, the tables
# are (re)loaded and the start fails unless the guard is in place; then
# `keisi-egress probe`, run as the app inside its sandbox, requires a
# datagram to 127.0.0.1 and a bind of its own proxy port to fail with
# EPERM (the IP and bind filters are in force) and a connection to its
# own proxy port to succeed. If the kernel did not apply a filter (no
# cgroup BPF), the app does not start.
#
# Works the same with the shared `apps` user and with a user per app: the
# identity is the cgroup and the address, never the user.

let
  inherit (lib) mkOption mkIf types mapAttrsToList concatStringsSep concatMapStringsSep
    filterAttrs optionalAttrs attrNames elemAt;
  keisi = config.services.keisi;
  cfg = keisi.egress;
  apps = cfg.apps;
  names = attrNames apps; # sorted
  logApps = attrNames (filterAttrs (_: a: a.mode == "log") apps);
  enforceApps = attrNames (filterAttrs (_: a: a.mode == "enforce") apps);
  nftablesHost = config.networking.nftables.enable;

  addressOf = name: apps.${name}.address;
  proxyUrl = name: "http://${addressOf name}:${toString cfg.proxyPort}";

  # Apps with a PostgreSQL database (postgres.nix): their enforce sandbox
  # keeps /run/postgresql.
  usesPostgres = name: keisi.enable && builtins.elem name keisi.postgres.databases;

  # ── Eval-time syntax checks (keisi-egress checks everything again) ───
  octet = "(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])";
  ipv4Re = "${octet}(\\.${octet}){3}";
  labelRe = "[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?";
  nameRe = "${labelRe}(\\.${labelRe})*";
  portRe = "[1-9][0-9]{0,4}";
  validPort = s: builtins.match portRe s != null && lib.toInt s <= 65535;

  # "host", "host:port", "1.2.3.4[:port]", "[v6][:port]"
  validEntry = s:
    let
      v6 = builtins.match "[[]([0-9a-f:.]+)[]](:(.*))?" s;
      plain = builtins.match "([^:]+)(:(.*))?" s;
      m = if v6 != null then v6 else plain;
      host = elemAt m 0;
      port = elemAt m 2;
      lastLabel = lib.last (lib.splitString "." host);
    in
    m != null
    && (port == null || validPort port)
    && (v6 != null
      || builtins.match ipv4Re host != null
      || (builtins.match nameRe host != null
        && builtins.stringLength host <= 253
        && builtins.match "[0-9]+" lastLabel == null));

  validCidr = s:
    builtins.match "${ipv4Re}/([0-9]|[12][0-9]|3[0-2])" s != null
    || builtins.match "[0-9a-f:.]*:[0-9a-f:.]*/([0-9]|[1-9][0-9]|1[01][0-9]|12[0-8])" s != null;
  validTarget = s:
    builtins.match "${ipv4Re}:(${portRe})" s != null && validPort (lib.last (lib.splitString ":" s))
    || builtins.match "[[][0-9a-f:.]+[]]:(${portRe})" s != null && validPort (lib.last (lib.splitString ":" s));
  appAddrRe = "127\\.0\\.10\\.(25[0-4]|2[0-4][0-9]|1[0-9][0-9]|[1-9][0-9]|[1-9])";
  # A path under /run, optionally "-" (may be missing); no "..", no ":"
  # (BindReadOnlyPaths= would read it as source:destination).
  validRunPath = p:
    builtins.match "-?/run/[^:]+" p != null
    && !(builtins.elem ".." (lib.splitString "/" p))
    && builtins.match "-?/run/apps(/.*)?" p == null;

  bad = pred: list: builtins.filter (x: !pred x) list;
  badEntries = lib.concatLists (mapAttrsToList (n: a: map (e: "${n}: ${e}") (bad validEntry a.allow)) apps);
  badNets = lib.concatLists (mapAttrsToList (n: a: map (e: "${n}: ${e}") (bad validCidr a.privateNetworks)) apps);
  badForwards = lib.concatLists (mapAttrsToList (n: a:
    mapAttrsToList (p: t: "${n}: ${p} = ${t}")
      (filterAttrs (p: t: !(validPort p && lib.toInt p >= 1024 && lib.toInt p != cfg.proxyPort && validTarget t)) a.forwards))
    apps);
  badRunPaths = lib.concatLists (mapAttrsToList (n: a: map (e: "${n}: ${e}") (bad validRunPath a.runPaths)) apps);
  addresses = map addressOf names;

  # ── keisi-egress's configuration ─────────────────────────────────────
  configFile = pkgs.writeText "keisi-egress.json" (builtins.toJSON {
    inherit (cfg) proxyPort maxConnsPerApp idleTimeoutSeconds;
    handshakeTimeoutSeconds = 10;
    dialTimeoutSeconds = 10;
    apps = map (name: let a = apps.${name}; in {
      inherit name;
      address = addressOf name;
      inherit (a) mode allow privateNetworks;
      forwards = mapAttrsToList (port: target: { port = lib.toInt port; inherit target; }) a.forwards;
    }) names;
  });

  # Every address and port keisi-egress serves (keisi-egress.socket).
  served = lib.concatLists (map (name:
    map (port: { addr = addressOf name; inherit port; })
      ([ (toString cfg.proxyPort) ] ++ attrNames apps.${name}.forwards)) names);

  # ── nftables (see the top) ───────────────────────────────────────────
  nft = "${pkgs.nftables}/bin/nft";
  guardTable = "keisi-egress-guard";
  logTable = "keisi-egress-log";

  # The guard's body; networking.nftables.tables or keisi-egress-nft wraps
  # it in `table inet keisi-egress-guard { … }`.
  guardContent = ''
    chain output {
      type filter hook output priority filter; policy accept;
      ip daddr 127.0.10.0/24 ct state new ip daddr . tcp dport { ${concatMapStringsSep ", " (s: "${s.addr} . ${s.port}") served} } accept
      ip daddr 127.0.10.0/24 ct state new meta l4proto tcp counter reject with tcp reset
      ip daddr 127.0.10.0/24 ct state new counter reject
    }
  '';

  # Rebuilds the log table, and on an iptables host the guard with it in
  # the same transaction. Exits 0 only if the guard is in place at the end:
  # the log rules are best effort, the guard is not.
  #
  # It runs as ExecStartPre=+ of the apps, and systemd runs that inside the
  # app's mount namespace (root, but with the app's /run: no systemctl, no
  # writable /run, a read-only /var/lib). So it needs neither: a running app
  # is found by its cgroup directory, and the lock is a file only root can
  # open (an app could hold a lock on anything it can open, flock(2) needs
  # no write access, and stall every sync), made beforehand by tmpfiles or
  # by keisi-egress-nft. The lock only orders scan and load (each load is
  # one atomic transaction), so after 10 s, or without the file, the sync
  # goes on without it.
  nftLock = "/var/lib/keisi-egress-nft/lock";
  nftSync = pkgs.writeShellScript "keisi-egress-nft" ''
    set -u
    PATH=${lib.makeBinPath [ pkgs.coreutils pkgs.util-linux pkgs.nftables ]}
    lock=${nftLock}
    if [ ! -e "$lock" ]; then
      (umask 077 && mkdir -p "''${lock%/*}" && : >>"$lock") 2>/dev/null
    fi
    if [ -r "$lock" ] && exec 9<"$lock"; then
      flock -w 10 9 || echo "keisi-egress-nft: $lock is held for more than 10 s; going on without it" >&2
    else
      echo "keisi-egress-nft: cannot open $lock; going on without it" >&2
    fi

    guard() {
      cat <<'EOF'
    table inet ${guardTable}
    delete table inet ${guardTable}
    table inet ${guardTable} {
    ${guardContent}
    }
    EOF
    }

    # One chain per log-mode app that is running now (its cgroup exists).
    log_chains="" log_jumps=""
    scan() {
      log_chains="" log_jumps=""
      local app addr cg
      while read -r app addr; do
        [ -n "$app" ] || continue
        # app@'s cgroup: the template sets no Slice=.
        cg="/system.slice/system-app.slice/app@$app.service"
        [ -d "/sys/fs/cgroup$cg" ] || continue
        log_chains+="
      chain log-$app {
        ip daddr $addr return
        ct state new limit rate 10/second burst 50 packets log prefix \"keisi-egress direct app=$app \" level info
      }"
        log_jumps+="
        socket cgroupv2 level $(tr -cd / <<<"$cg" | wc -c) \"''${cg#/}\" jump log-$app"
      done <<'EOF'
    ${concatMapStringsSep "\n" (n: "${n} ${addressOf n}") logApps}
    EOF
    }

    log() {
      cat <<EOF
    table inet ${logTable}
    delete table inet ${logTable}
    table inet ${logTable} {
      $log_chains
      chain output {
        type filter hook output priority filter; policy accept;
        $log_jumps
      }
    }
    EOF
    }

    load() {
      ${if nftablesHost then ''
        # networking.nftables loads the guard (nftables.service). Should it
        # be missing all the same, put it back until nftables does.
        if ! nft list table inet ${guardTable} >/dev/null 2>&1; then
          echo "keisi-egress-nft: the guard was missing (is nftables.service up?); loading it" >&2
          guard | nft -f -
        fi
        log | nft -f -
      '' else ''
        { guard; log; } | nft -f -
      ''}
    }

    # A log-mode app stopping between the scan and the load makes nft
    # refuse its (now missing) cgroup: scan again. As a last resort, no
    # log rules.
    loaded=""
    for _ in 1 2 3; do
      scan
      if load; then loaded=1; break; fi
      sleep 0.2
    done
    if [ -z "$loaded" ]; then
      echo "keisi-egress-nft: loading the log-mode rules failed; loading without them" >&2
      log_chains="" log_jumps=""
      ${if nftablesHost then "load" else ''
        if ! load; then
          echo "keisi-egress-nft: loading the guard failed" >&2
          exit 1
        fi
      ''}
    fi

    if ! nft list table inet ${guardTable} >/dev/null 2>&1; then
      echo "keisi-egress-nft: the guard (table inet ${guardTable}) is not loaded" >&2
      exit 1
    fi
  '';

  # keisi-egress probe (go/cmd/keisi-egress/probe.go), run as the app.
  probe = name: "${cfg.package}/bin/keisi-egress probe ${apps.${name}.mode} %i ${addressOf name} ${toString cfg.proxyPort}";
in
{
  options.services.keisi.egress = {
    apps = mkOption {
      default = { };
      description = ''
        Apps (from services.keisi.apps) whose network access goes through
        keisi-egress. An app not listed here is not changed in any way.
        See modules/egress.nix and the README ("Outbound network").
      '';
      example = lib.literalExpression ''
        {
          citadel = {
            address = "127.0.10.1";
            mode = "log";
            allow = [ "keisi-citadel.s3.us-west-004.backblazeb2.com" "api.resend.com" ];
            forwards."1025" = "127.0.0.1:1025";
          };
        }
      '';
      type = types.attrsOf (types.submodule {
        options = {
          mode = mkOption {
            type = types.enum [ "log" "enforce" ];
            description = ''
              `log`: everything is allowed; what `enforce` would refuse is
              logged as `would-refuse`, and connections that go around the
              proxy are logged by the kernel. `enforce`: the app's cgroup
              can reach its own address and nothing else, and the proxy
              refuses what is not allowed. No default: choose.
            '';
          };
          allow = mkOption {
            type = types.listOf types.str;
            default = [ ];
            example = [ "api.resend.com" "smtp.example.com:465" ];
            description = ''
              Where the app may connect through the proxy: `host` (port
              443) or `host:port`, lowercase. A name matches itself only:
              no wildcards, no subdomains. An IP address must be listed as
              such to be reachable by address (`1.2.3.4`, `[2001:db8::1]:443`).
              Every connection must be TLS and its ClientHello must name
              the host (SNI); a protocol where the server speaks first
              (SMTP with STARTTLS) needs a forward instead.
            '';
          };
          privateNetworks = mkOption {
            type = types.listOf types.str;
            default = [ ];
            example = [ "100.64.0.0/10" ];
            description = ''
              Networks (CIDR) that an allowed name may resolve to although
              they are not public: loopback, private, link-local, CGNAT and
              tailnet (100.64.0.0/10), documentation and reserved ranges
              are refused by default, so that a name pointed at the box or
              its LAN does not open them. Default: none (strict). The VM
              test lists its test network here; a box whose app reaches a
              name on the tailnet would list that address.
            '';
          };
          forwards = mkOption {
            type = types.attrsOf types.str;
            default = { };
            example = { "1025" = "127.0.0.1:1025"; };
            description = ''
              Plain TCP forwards: `<address>:<port>` (the app's own address,
              `KEISI_EGRESS_ADDR`) to a fixed `ip:port`. Ports 1024 and up.
              For Mailpit, point the app's SMTP host at its own address
              instead of 127.0.0.1.
            '';
          };
          address = mkOption {
            type = types.str;
            example = "127.0.10.1";
            description = ''
              The app's own address, in 127.0.10.1–254, different for each
              app: its proxy port and forwards are there, and in enforce
              mode it is the only address the app can reach. Required, so
              that an app's address never moves when another app is added.
            '';
          };
          runPaths = mkOption {
            type = types.listOf types.str;
            default = [ ];
            example = [ "/run/secrets/citadel-signing-key" ];
            description = ''
              enforce: what else under /run the app may read. An app in
              enforce mode gets a /run of its own with only /run/apps/<app>,
              /run/systemd/journal and, if it has a database,
              /run/postgresql; list here what else it reads at run time
              (a sops secret it opens by path, say), read-only. A leading
              `-`: may be missing. Not a daemon's socket that would make
              requests for the app (nscd, D-Bus, …). Env files
              (EnvironmentFile) are read by systemd and need nothing here.
            '';
          };
        };
      });
    };

    proxyPort = mkOption {
      type = types.port;
      default = 3128;
      description = "The CONNECT proxy's port on each app's address.";
    };

    maxConnsPerApp = mkOption {
      type = types.ints.between 1 4096;
      default = 128;
      description = "Connections one app may have open through keisi-egress at once (proxy and forwards); more are closed at once and logged.";
    };

    idleTimeoutSeconds = mkOption {
      type = types.ints.positive;
      default = 300;
      description = "A tunnel with nothing sent either way for this long is closed.";
    };

    package = mkOption {
      type = types.package;
      default = pkgs.callPackage ../pkgs/keisi-egress.nix { };
      defaultText = lib.literalExpression "pkgs.callPackage ../pkgs/keisi-egress.nix { }";
      description = "The keisi-egress package.";
    };
  };

  config = mkIf (apps != { }) (lib.mkMerge [
    {
      assertions = [
        {
          assertion = keisi.enable;
          message = "services.keisi.egress.apps is set but services.keisi.enable is not.";
        }
        {
          assertion = lib.all (n: builtins.elem n keisi.apps) names;
          message = "services.keisi.egress.apps: not in services.keisi.apps: ${concatStringsSep ", " (lib.subtractLists keisi.apps names)}.";
        }
        {
          assertion = lib.all (n: builtins.match "[a-z0-9][a-z0-9-]{0,39}" n != null) names;
          message = "services.keisi.egress.apps: an app name is lowercase letters, digits and '-', at most 40 (it goes into nftables rules and log prefixes).";
        }
        {
          assertion = lib.all (a: builtins.match appAddrRe a != null) addresses;
          message = "services.keisi.egress.apps.<app>.address must be in 127.0.10.1–254 (the range the guard covers): ${concatStringsSep ", " (map (n: "${n}=${addressOf n}") names)}.";
        }
        {
          assertion = lib.allUnique addresses;
          message = "services.keisi.egress.apps: two apps have the same address (${concatStringsSep ", " (map (n: "${n}=${addressOf n}") names)}).";
        }
        {
          assertion = badEntries == [ ];
          message = "services.keisi.egress.apps.<app>.allow: not `host`, `host:port`, an IPv4 address or `[IPv6]` (lowercase, port 1–65535): ${concatStringsSep ", " badEntries}.";
        }
        {
          assertion = badNets == [ ];
          message = "services.keisi.egress.apps.<app>.privateNetworks: not a CIDR: ${concatStringsSep ", " badNets}.";
        }
        {
          assertion = badForwards == [ ];
          message = "services.keisi.egress.apps.<app>.forwards: the port must be 1024–65535 and not proxyPort (${toString cfg.proxyPort}), the target `ip:port`: ${concatStringsSep ", " badForwards}.";
        }
        {
          assertion = badRunPaths == [ ];
          message = "services.keisi.egress.apps.<app>.runPaths: a path under /run (optionally `-` first), without `..` or `:`, and not under /run/apps (the app's own is there already): ${concatStringsSep ", " badRunPaths}.";
        }
        {
          assertion = cfg.proxyPort >= 1024;
          message = "services.keisi.egress.proxyPort must be 1024 or more (keisi-egress has no capabilities).";
        }
      ];

      # ── The proxy's addresses, held by systemd ───────────────────────────
      # For good: while keisi-egress restarts or is down they stay bound (a
      # connection starts it again), so no process can take one meanwhile.
      systemd.sockets.keisi-egress = {
        description = "keisi-egress: the keisi apps' proxy ports and forwards";
        wantedBy = [ "sockets.target" ];
        listenStreams = map (s: "${s.addr}:${s.port}") served;
      };

      systemd.tmpfiles.rules = [
        "d ${dirOf nftLock} 0700 root root -"
        "f ${nftLock} 0600 root root -"
      ];

      systemd.services = lib.mkMerge ([
        {
          # ── The proxy ───────────────────────────────────────────────────────
          keisi-egress = {
            description = "keisi-egress: the keisi apps' outbound proxy";
            wantedBy = [ "multi-user.target" ];
            requires = [ "keisi-egress.socket" ];
            wants = [ "network-online.target" ];
            after = [ "keisi-egress.socket" "network-online.target" "nss-lookup.target" ];
            serviceConfig = {
              Type = "notify";
              NotifyAccess = "main";
              ExecStart = "${cfg.package}/bin/keisi-egress ${configFile}";
              Restart = "always";
              RestartSec = 1;
              DynamicUser = true;
              # Two descriptors per connection, plus room.
              LimitNOFILE = 2 * cfg.maxConnsPerApp * lib.length names + 1024;
              MemoryMax = "512M";
              Environment = [ "GOMEMLIMIT=384MiB" ];
              TasksMax = 256;

              NoNewPrivileges = true;
              CapabilityBoundingSet = "";
              AmbientCapabilities = "";
              ProtectSystem = "strict";
              ProtectHome = true;
              PrivateTmp = true;
              PrivateDevices = true;
              PrivateIPC = true;
              ProtectKernelTunables = true;
              ProtectKernelModules = true;
              ProtectKernelLogs = true;
              ProtectControlGroups = true;
              ProtectClock = true;
              ProtectHostname = true;
              ProtectProc = "invisible";
              ProcSubset = "pid";
              # AF_UNIX for sd_notify only.
              RestrictAddressFamilies = [ "AF_INET" "AF_INET6" "AF_UNIX" ];
              RestrictNamespaces = true;
              RestrictRealtime = true;
              RestrictSUIDSGID = true;
              LockPersonality = true;
              MemoryDenyWriteExecute = true;
              RemoveIPC = true;
              SystemCallArchitectures = "native";
              SystemCallFilter = [ "@system-service" "~@privileged" "~@resources" ];
              SystemCallErrorNumber = "EPERM";
              DevicePolicy = "closed";
              UMask = "0077";
            };
          };

          # ── The nftables tables (see the top) ───────────────────────────────
          keisi-egress-nft = {
            description = "keisi-egress: nftables guard of the apps' addresses and log-mode logging";
            wantedBy = [ "multi-user.target" ];
            # Ordering only: after whichever firewall the host has, never needing it.
            after = [ "firewall.service" "nftables.service" ];
            # A switch rebuilds the tables in place (one atomic nft
            # transaction) rather than stopping and starting, which would
            # leave a moment without the guard.
            reloadIfChanged = true;
            serviceConfig = {
              Type = "oneshot";
              RemainAfterExit = true;
              # Never hang a boot or a switch (the lock wait is 10 s).
              TimeoutStartSec = 60;
              ExecStart = nftSync;
              ExecReload = nftSync;
              # Gone from the configuration (or stopped): the tables go too;
              # with networking.nftables, the guard goes with nftables'
              # own next load.
              ExecStop = [ "-${nft} delete table inet ${logTable}" ]
                ++ lib.optional (!nftablesHost) "-${nft} delete table inet ${guardTable}";
            };
          } // optionalAttrs nftablesHost {
            # networking.nftables with flushRuleset (on by default with a
            # hand-written ruleset) deletes every table, the log table
            # included, at each start and reload: load it again after.
            partOf = [ "nftables.service" ];
            unitConfig.ReloadPropagatedFrom = [ "nftables.service" ];
          };
        }
      ]
        # ── Each app: a drop-in for app@<app> only ─────────────────────────
        ++ map (name:
          let
            a = apps.${name};
            url = proxyUrl name;
          in
          {
            "app@${name}" = {
              overrideStrategy = "asDropin";
              wants = [ "keisi-egress.socket" "keisi-egress-nft.service" ];
              after = [ "keisi-egress.socket" "keisi-egress-nft.service" ];
              environment = {
                HTTPS_PROXY = url;
                https_proxy = url;
                NO_PROXY = "";
                no_proxy = "";
                KEISI_EGRESS_ADDR = addressOf name;
              };
              serviceConfig = (if a.mode == "enforce" then {
                # No bind() to any IP address or port (cgroup bind hooks; unix
                # sockets are not affected): the app cannot take another
                # app's proxy address, nor anything else, at any time.
                SocketBindDeny = "any";
                IPAddressDeny = "any";
                IPAddressAllow = "${addressOf name}/32";
                # A PID namespace of its own, with its own /proc: otherwise
                # /proc/<pid>/root of any process with the same uid (another
                # app, with the shared `apps` user) leads back into the full
                # /run and /nix/var below.
                PrivatePIDs = true;
                ProtectProc = "invisible";
                # A /run of its own: only what is bound back in below is
                # there (see the top). /nix/var: nix-daemon's socket.
                TemporaryFileSystem = [ "/run:ro" "/nix/var:ro" ];
                BindPaths = [ "/run/apps/%i" ];
                BindReadOnlyPaths = [ "-/run/systemd/journal" ]
                  ++ lib.optional (usesPostgres name) "/run/postgresql"
                  ++ a.runPaths;
                # As root (+): the guard must be in place, or the app does not
                # start. Then the probe, as the app: the filters must be in
                # force.
                ExecStartPre = [ "+${nftSync}" (probe name) ];
              } else {
                # No TCP bind() (no proxy or forward squatting), but UDP
                # binds stay allowed (HTTP/3, say): log mode should change
                # nothing else.
                SocketBindDeny = [ "ipv4:tcp" "ipv6:tcp" ];
                # Best effort (-): logging must not keep an app in log mode
                # from starting. The probe says so if SocketBindDeny is not
                # in force.
                ExecStartPre = [ "-+${nftSync}" "-${probe name}" ];
              });
            };
          }) names);
    }

    # ── networking.nftables: the guard goes with the rest of the ruleset ──
    (mkIf nftablesHost {
      networking.nftables.tables.${guardTable} = {
        family = "inet";
        content = guardContent;
      };
    })

    # ── PostgreSQL: an enforce app sees /run/postgresql through a bind mount,
    # which would keep showing the old, emptied directory once PostgreSQL
    # restarted and systemd made it anew: keep it instead.
    (mkIf (lib.any usesPostgres enforceApps) {
      systemd.services.postgresql.serviceConfig.RuntimeDirectoryPreserve = "yes";
    })
  ]);
}
