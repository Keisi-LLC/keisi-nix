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
#     mode = "log";                       # then "enforce"
#     allow = [ "keisi-citadel.s3.us-west-004.backblazeb2.com" "api.resend.com" ];
#     forwards."1025" = "127.0.0.1:1025"; # Mailpit's SMTP (mailpit.nix)
#   };
#
# How (for each app listed in `apps`; every other app is left exactly as
# the template in apps.nix makes it):
#
#   app@citadel ──► 127.0.10.<n>:3128 ──► keisi-egress ──► allowed host:443
#    (its cgroup may reach      (CONNECT only, allowlist, public addresses
#     127.0.10.<n> and nothing   only, SNI must match; logs every connection)
#     else: IPAddressDeny=any,
#     IPAddressAllow=<n>/32)    127.0.10.<n>:1025 ──► 127.0.0.1:1025 (a forward)
#
# - Each app gets a loopback address of its own, 127.0.10.<n> (the whole of
#   127.0.0.0/8 is local on Linux, so nothing has to be configured on lo).
#   <n> is the app's position in the sorted names of `apps`, from 1, unless
#   `address` pins it. Not 127.0.0.1: allowing that would open every
#   loopback service on the box to the app.
# - enforce: app@<app> gets IPAddressDeny=any and IPAddressAllow=<its
#   address>/32. systemd attaches these to the unit's cgroup as BPF
#   programs, so they hold for every process of the app whatever it does
#   (no capability can lift them: the app has none). DNS is blocked with
#   everything else, so lookups cannot carry data out either; the proxy
#   resolves names, and only names on the allowlist. The local daemons
#   that would resolve a name for it over a unix socket (nscd, resolved,
#   D-Bus, tailscaled) are hidden from it. A direct connection is dropped,
#   not refused: the app sees its connect time out.
# - The app gets HTTPS_PROXY (and https_proxy) = http://<address>:3128 and
#   an empty NO_PROXY; Go's net/http and the AWS SDK honour these. Plain
#   HTTP is never proxied. Unix sockets (its own app.sock, PostgreSQL's
#   /run/postgresql) are not IP and are not affected.
# - log: the same proxy and variables, but no IPAddressDeny; the proxy
#   allows everything and logs what enforce would refuse ("would-refuse").
#   What goes around the proxy is logged by the kernel (nftables, below).
#
# One nftables table, `inet keisi-egress`, loaded by keisi-egress-nft
# (not part of networking.firewall or networking.nftables, so it works the
# same on the default iptables firewall, which these hosts use, and on an
# nftables one; it only rejects connections to 127.0.10.0/24 and only logs
# the rest, so it cannot open or close anything else):
#
# - The guard: a new connection to 127.0.10.0/24 is refused unless it is to
#   an app's proxy port or one of its forwards. Without it, an app in
#   enforce mode could reach every service on the box that listens on
#   0.0.0.0 or [::] (sshd, Caddy, …) at its own address.
# - Log mode: a rule per app matching its cgroup
#   (socket cgroupv2 … "system.slice/system-app.slice/app@<app>.service")
#   logs, rate-limited, each new connection it opens other than to its own
#   address: `journalctl -k --grep 'keisi-egress direct'`. nft resolves a
#   cgroup path to the cgroup's id when the rule is loaded, and a restarted
#   app gets a new cgroup, so the table is rebuilt (atomically, under a
#   lock) at every start of an egress app, as root, before its main process
#   (ExecStartPre=+), and by keisi-egress-nft at boot and on each switch.
#
# enforce fails closed: before an app in enforce mode starts, the table is
# (re)loaded and the start fails if it cannot be, and a probe run as the
# app, inside its sandbox, must fail to send a UDP datagram to 127.0.0.1;
# if the kernel did not apply the IP filter (no cgroup BPF), the app does
# not start.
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

  # ── Addresses ─────────────────────────────────────────────────────────
  indexOf = name: lib.lists.findFirstIndex (n: n == name) null names + 1;
  addressOf = name:
    if apps.${name}.address != null then apps.${name}.address
    else "127.0.10.${toString (indexOf name)}";
  proxyUrl = name: "http://${addressOf name}:${toString cfg.proxyPort}";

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

  bad = pred: list: builtins.filter (x: !pred x) list;
  badEntries = lib.concatLists (mapAttrsToList (n: a: map (e: "${n}: ${e}") (bad validEntry a.allow)) apps);
  badNets = lib.concatLists (mapAttrsToList (n: a: map (e: "${n}: ${e}") (bad validCidr a.privateNetworks)) apps);
  badForwards = lib.concatLists (mapAttrsToList (n: a:
    mapAttrsToList (p: t: "${n}: ${p} = ${t}")
      (filterAttrs (p: t: !(validPort p && lib.toInt p >= 1024 && lib.toInt p != cfg.proxyPort && validTarget t)) a.forwards))
    apps);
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

  # ── nftables: the guard, and log mode's direct-connection logging ────
  nft = "${pkgs.nftables}/bin/nft";
  # Every (address . port) keisi-egress listens on.
  served = lib.concatLists (map (name:
    [ "${addressOf name} . ${toString cfg.proxyPort}" ]
    ++ map (p: "${addressOf name} . ${p}") (attrNames apps.${name}.forwards)) names);

  nftSync = pkgs.writeShellScript "keisi-egress-nft" ''
    set -u
    PATH=${lib.makeBinPath [ pkgs.coreutils pkgs.util-linux pkgs.systemd pkgs.nftables ]}
    exec 9>/run/keisi-egress-nft.lock
    flock 9

    # One chain per log-mode app that is running now (its cgroup exists).
    log_chains="" log_jumps=""
    scan() {
      log_chains="" log_jumps=""
      local app addr cg
      while read -r app addr; do
        [ -n "$app" ] || continue
        cg="$(systemctl show -p ControlGroup --value "app@$app.service" 2>/dev/null)" || continue
        [ -n "$cg" ] && [ -d "/sys/fs/cgroup$cg" ] || continue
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

    load() {
      nft -f - <<EOF
    table inet keisi-egress
    delete table inet keisi-egress
    table inet keisi-egress {
      $log_chains
      chain output {
        type filter hook output priority filter; policy accept;
        $log_jumps
        ip daddr 127.0.10.0/24 ct state new ip daddr . tcp dport { ${concatStringsSep ", " served} } accept
        ip daddr 127.0.10.0/24 ct state new meta l4proto tcp counter reject with tcp reset
        ip daddr 127.0.10.0/24 ct state new counter reject
      }
    }
    EOF
    }

    # A log-mode app stopping between the scan and the load makes nft
    # refuse its (now missing) cgroup: scan again. The guard matters more
    # than the logging, so as a last resort load it alone.
    for _ in 1 2 3; do
      scan
      load && exit 0
      sleep 0.2
    done
    echo "keisi-egress-nft: loading the log-mode rules failed; loading the guard alone" >&2
    log_chains="" log_jumps=""
    load
  '';

  # Run as the app, in its sandbox, before it starts (enforce): sending to
  # 127.0.0.1 must fail. If it does not, the kernel is not applying
  # IPAddressDeny (no cgroup BPF), and the app must not run unconfined.
  filterProbe = pkgs.writeShellScript "keisi-egress-probe" ''
    if (echo probe >/dev/udp/127.0.0.1/9) 2>/dev/null; then
      echo "keisi-egress: app@$1 can send to 127.0.0.1: the kernel is not enforcing IPAddressDeny; refusing to start" >&2
      exit 1
    fi
  '';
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
            type = types.nullOr types.str;
            default = null;
            example = "127.0.10.20";
            description = ''
              The app's own address, in 127.0.10.1–254. Null: 127.0.10.<n>,
              <n> its position (from 1) in the sorted names of
              services.keisi.egress.apps. Pin it if an app's address must
              not move when another app is added.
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

  config = mkIf (apps != { }) {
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
        assertion = lib.length names <= 254;
        message = "services.keisi.egress.apps: at most 254 apps (127.0.10.1–254).";
      }
      {
        assertion = lib.all (a: builtins.match appAddrRe a != null) addresses;
        message = "services.keisi.egress.apps.<app>.address must be in 127.0.10.1–254 (the range keisi-egress-nft guards).";
      }
      {
        assertion = lib.allUnique addresses;
        message = "services.keisi.egress.apps: two apps have the same address (${concatStringsSep ", " (map (n: "${n}=${addressOf n}") names)}); pin `address` so they differ.";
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
        assertion = cfg.proxyPort >= 1024;
        message = "services.keisi.egress.proxyPort must be 1024 or more (keisi-egress has no capabilities).";
      }
    ];

    systemd.services = lib.mkMerge ([
      {
        # ── The proxy ─────────────────────────────────────────────────────────
        keisi-egress = {
          description = "keisi-egress: the keisi apps' outbound proxy";
          wantedBy = [ "multi-user.target" ];
          wants = [ "network-online.target" ];
          after = [ "network-online.target" "nss-lookup.target" ];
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

        # ── The nftables table (see the top) ─────────────────────────────────
        keisi-egress-nft = {
          description = "keisi-egress: nftables guard of the apps' addresses and log-mode logging";
          wantedBy = [ "multi-user.target" ];
          # Ordering only: after whichever firewall the host has, never needing it.
          after = [ "firewall.service" "nftables.service" ];
          # A switch rebuilds the table in place (one atomic nft transaction)
          # rather than stopping and starting, which would leave a moment
          # without the guard.
          reloadIfChanged = true;
          serviceConfig = {
            Type = "oneshot";
            RemainAfterExit = true;
            ExecStart = nftSync;
            ExecReload = nftSync;
            # Gone from the configuration (or stopped): the table goes too.
            ExecStop = "-${nft} delete table inet keisi-egress";
          };
        } // optionalAttrs config.networking.nftables.enable {
          # networking.nftables with flushRuleset (on by default with a
          # hand-written ruleset) deletes every table, this one included, at
          # each start and reload: load it again after.
          partOf = [ "nftables.service" ];
          unitConfig.ReloadPropagatedFrom = [ "nftables.service" ];
        };
      }
    ]
      # ── Each app: a drop-in for app@<app> only ───────────────────────────
      ++ map (name:
        let
          a = apps.${name};
          enforce = a.mode == "enforce";
          url = proxyUrl name;
        in
        {
          "app@${name}" = {
            overrideStrategy = "asDropin";
            wants = [ "keisi-egress.service" "keisi-egress-nft.service" ];
            after = [ "keisi-egress.service" "keisi-egress-nft.service" ];
            environment = {
              HTTPS_PROXY = url;
              https_proxy = url;
              NO_PROXY = "";
              no_proxy = "";
              KEISI_EGRESS_ADDR = addressOf name;
            };
            serviceConfig = if enforce then {
              IPAddressDeny = "any";
              IPAddressAllow = "${addressOf name}/32";
              # Local daemons that would look a name up for the app, which
              # is DNS by another road: nscd (on by default on NixOS; any
              # name to its socket becomes a DNS query from nscd's own,
              # unfiltered cgroup), systemd-resolved's varlink and D-Bus
              # APIs, and tailscaled's local API. Static Go apps use none of
              # them.
              InaccessiblePaths = [ "-/run/nscd" "-/run/systemd/resolve" "-/run/dbus" "-/run/tailscale" ];
              # As root (+): the table must load, or the app does not start.
              # Then the probe, as the app: the filter must be in force.
              ExecStartPre = [ "+${nftSync}" "${filterProbe} %i" ];
            } else {
              # As root (+), and only best effort (-): logging must not keep
              # an app in log mode from starting.
              ExecStartPre = [ "-+${nftSync}" ];
            };
          };
        }) names);
  };
}
