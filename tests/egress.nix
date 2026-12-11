{ pkgs, self, sops-nix, perAppUsers ? false }:

# NixOS VM test of services.keisi.egress (modules/egress.nix, go/egress):
#
#   box        the default (iptables) firewall; apps alpha and beta in
#              enforce mode, gamma in log mode, plain with no egress config
#     alpha    allowed.test via its proxy works; denied.test, an IP literal,
#              a mismatched or missing SNI and plain HTTP are refused and
#              logged; nothing direct (the upstream over IPv4 and IPv6,
#              127.0.0.1, DNS, UDP to its own address, the box's own
#              listeners at its address); a /run of its own (its sockets,
#              the journal, PostgreSQL's socket, a runPaths file, also after
#              PostgreSQL and nscd restart; no nscd, D-Bus, nix-daemon, also
#              not through /proc/<pid>/root of another app); its
#              Mailpit-style forward works; a restart keeps all of this
#     beta     cannot use alpha's proxy address; a name that resolves to a
#              private address is refused by default (no privateNetworks)
#     gamma    everything goes through, what enforce would refuse is
#              logged as would-refuse, and direct connections are logged by
#              the kernel, also after a restart (a new cgroup)
#     plain    unchanged: no drop-in, no proxy variables, direct access
#     also     the probe; no egress app can bind a TCP address (enforce: no
#              IP address at all), also while keisi-egress is down (its
#              socket stays), and a connection brings keisi-egress back; no
#              app can stall the nftables sync through its lock; no
#              abstract stream socket on the box; an enforce app does not start
#              without the guard; a switch (specialisation `switched`:
#              gamma to enforce, a new app delta) restarts the apps cleanly
#              and the guard is never absent meanwhile
#   nftbox     networking.nftables with flushRuleset: the guard is part of
#              the ruleset (never absent across a reload), the log table
#              comes back after a reload and a restart of nftables.service
#   upstream   the "internet": TLS on 443 for allowed.test, denied.test and
#              other.test (one certificate from a test CA), plain TCP 8080
#              on IPv4 and IPv6, a UDP "DNS server" on 53
#
#   nix build .#checks.x86_64-linux.egress -L
#   nix build .#checks.x86_64-linux.egress-per-app-users -L
#
# The second is the same test with services.keisi.perAppUsers on both
# boxes: every app runs as app-<app> (the probe too), an enforce app's
# /run/apps/<app> in its own /run is still that user's, Caddy reaches every
# app's socket through the apps' groups (delta's too, after the switch that
# adds it), and an app cannot see another's process at all, so not its root
# either.
#
# The upstream is on the VM network (192.168.1.0/24), which keisi-egress
# refuses by default as private: the apps that should reach it list it in
# privateNetworks, and beta shows the default.
#
# Each fake app (/opt/apps/<app>/current) is socat on the app's socket: it
# answers the health gate and, for "RUN <base64 command>", runs the command
# as the app, with its environment, sandbox and cgroup, and prints its
# output and exit status.

let
  inherit (pkgs) lib;

  certs = pkgs.runCommand "egress-test-certs" { nativeBuildInputs = [ pkgs.openssl ]; } ''
    mkdir $out && cd $out
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3650 \
      -subj /CN=egress-test-ca -keyout ca.key -out ca.pem
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
      -subj /CN=allowed.test -keyout server.key -out server.csr
    printf 'subjectAltName=DNS:allowed.test,DNS:denied.test,DNS:other.test\n' > ext
    openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 3650 \
      -extfile ext -out server.pem
  '';

  handler = pkgs.writeShellScript "fake-app-handler" ''
    IFS= read -r line || exit 0
    line=''${line%$'\r'}
    case $line in
      "GET /healthz"*) printf 'HTTP/1.0 200 OK\r\nConnection: close\r\n\r\nok\n' ;;
      "RUN "*)
        cmd="$(printf %s "''${line#RUN }" | base64 -d)"
        bash -c "$cmd" </dev/null 2>&1
        echo "exit=$?"
        ;;
    esac
  '';
  fakeApp = pkgs.writeShellScript "fake-app" ''
    export PATH=${lib.makeBinPath (with pkgs; [ bash coreutils socat curl openssl gnugrep util-linux ])}
    # -t: after the caller's end-of-input, wait for the command's output
    # (socat's default is half a second).
    exec socat -t 120 UNIX-LISTEN:"$APP_ADDR",fork EXEC:${handler}
  '';

  answer = pkgs.writeShellScript "answer" ''
    read -r _ || true
    printf 'HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nupstream ok\n'
  '';

  socatService = args: {
    wantedBy = [ "multi-user.target" ];
    serviceConfig.ExecStart = "${pkgs.socat}/bin/socat ${args}";
  };

  # What box and nftbox share: base + apps, the fake apps, the names.
  appBox = { appNames, egress }: { lib, ... }: {
    imports = [ self.nixosModules.base self.nixosModules.apps sops-nix.nixosModules.sops ];
    keisi.caddyEmail = "test@example.invalid";
    services.keisi = {
      enable = true;
      apps = appNames;
      # Caddy too, as on a real box (one more listener on 0.0.0.0).
      wildcardDomain = "keisi.test";
      wildcardTls = "issuer internal";
      inherit egress perAppUsers;
    };
    networking.hosts."192.168.1.3" = [ "allowed.test" "denied.test" "other.test" ];
    security.pki.certificateFiles = [ "${certs}/ca.pem" ];
    systemd.tmpfiles.rules = map (a: "L+ /opt/apps/${a}/current - - - - ${fakeApp}") appNames;
    environment.systemPackages = [ pkgs.socat pkgs.curl pkgs.nftables ];
  };

  # Watches, every 20 ms until stopped, that the guard is loaded, and notes
  # every moment it is not in /tmp/guard-missing.
  guardWatch = pkgs.writeShellScript "guard-watch" ''
    while :; do
      ${pkgs.nftables}/bin/nft list table inet keisi-egress-guard >/dev/null 2>&1 \
        || echo "missing at $(date +%s.%N)" >>/tmp/guard-missing
      sleep 0.02
    done
  '';
in
pkgs.testers.runNixOSTest {
  name = if perAppUsers then "egress-per-app-users" else "egress";

  nodes = {
    # 192.168.1.1
    box = { lib, ... }: {
      imports = [
        (appBox {
          appNames = [ "alpha" "beta" "gamma" "plain" ];
          egress.apps = {
            alpha = {
              address = "127.0.10.1";
              mode = "enforce";
              allow = [ "allowed.test" ];
              privateNetworks = [ "192.168.1.0/24" ];
              forwards."1025" = "127.0.0.1:1025";
              runPaths = [ "/run/keisi-test-secret" ];
            };
            beta = {
              address = "127.0.10.2";
              mode = "enforce";
              allow = [ "other.test" ]; # resolves to the (private) test network
            };
            gamma = {
              address = "127.0.10.3";
              mode = "log";
              allow = [ "allowed.test" ];
              privateNetworks = [ "192.168.1.0/24" ];
            };
          };
        })
      ];
      # alpha has a database: its sandbox keeps /run/postgresql.
      services.keisi.postgres.databases = [ "alpha" ];
      # and a secret it reads by path (runPaths)
      systemd.tmpfiles.rules = [ "f /run/keisi-test-secret 0644 root root - s3cret" ];
      # Mailpit's SMTP, as far as an app can tell.
      systemd.services.smtp-stub = socatService "TCP-LISTEN:1025,bind=127.0.0.1,reuseaddr,fork SYSTEM:'echo 220 stub-smtp'";

      # A switch: gamma goes to enforce, and a new app, delta, comes in.
      specialisation.switched.configuration = {
        services.keisi.apps = lib.mkForce [ "alpha" "beta" "gamma" "plain" "delta" ];
        systemd.tmpfiles.rules = [ "L+ /opt/apps/delta/current - - - - ${fakeApp}" ];
        services.keisi.egress.apps = {
          gamma.mode = lib.mkForce "enforce";
          delta = {
            address = "127.0.10.4";
            mode = "enforce";
            allow = [ "allowed.test" ];
            privateNetworks = [ "192.168.1.0/24" ];
          };
        };
      };
    };

    # 192.168.1.2
    nftbox = { lib, ... }: {
      imports = [
        (appBox {
          appNames = [ "solo" "loggy" ];
          egress.apps = {
            loggy = { address = "127.0.10.1"; mode = "log"; };
            solo = {
              address = "127.0.10.2";
              mode = "enforce";
              allow = [ "allowed.test" ];
              privateNetworks = [ "192.168.1.0/24" ];
            };
          };
        })
      ];
      networking.nftables.enable = true;
      networking.nftables.flushRuleset = true;
    };

    # 192.168.1.3
    upstream = { pkgs, ... }: {
      networking.firewall.enable = false;
      systemd.services.tls = socatService
        "OPENSSL-LISTEN:443,reuseaddr,fork,cert=${certs}/server.pem,key=${certs}/server.key,verify=0 EXEC:${answer}";
      systemd.services.plain4 = socatService "TCP4-LISTEN:8080,reuseaddr,fork EXEC:${answer}";
      systemd.services.plain6 = socatService "TCP6-LISTEN:8080,ipv6only=1,reuseaddr,fork EXEC:${answer}";
      systemd.services.dns = socatService "UDP4-RECVFROM:53,fork SYSTEM:'echo pong'";
    };
  };

  testScript = ''
    import base64, re, shlex, time

    UP = "192.168.1.3"
    PER_APP = ${if perAppUsers then "True" else "False"}

    def user(app):
        """The user app@<app> runs as."""
        return f"app-{app}" if PER_APP else "apps"

    def via_caddy(app):
        """Caddy answers for app (its socket, through the wildcard vhost)."""
        box.wait_until_succeeds(f"curl -skf --max-time 10 --resolve {app}.keisi.test:443:127.0.0.1 https://{app}.keisi.test/healthz | grep -qx ok", timeout=60)

    def run(node, app, cmd):
        """Run cmd as app (its environment, sandbox and cgroup): (status, output)."""
        b = base64.b64encode(cmd.encode()).decode()
        out = node.succeed(f"echo 'RUN {b}' | socat -t 90 -T 90 - UNIX-CONNECT:/run/apps/{app}/app.sock")
        body, sep, code = out.rstrip().rpartition("exit=")
        if not sep:
            print(node.succeed(f"journalctl -u app@{app} -n 40 --no-pager"))
        assert sep, f"{app}: no exit status in {out!r}"
        return int(code), body

    def ok(app, cmd, node=None):
        code, out = run(node or box, app, cmd)
        assert code == 0, f"{app}: {cmd!r} failed ({code}): {out}"
        return out

    def fails(app, cmd, node=None):
        code, out = run(node or box, app, cmd)
        assert code != 0, f"{app}: {cmd!r} should have failed: {out}"
        return out

    def lines(unit_or_k, *want):
        """A command listing the journal lines of the unit (or the kernel: 'k') with every one of want."""
        src = "-k" if unit_or_k == "k" else f"-u {unit_or_k}"
        return f"journalctl {src} -o cat" + "".join(f" | grep -F -- {shlex.quote(w)}" for w in want)

    def journal(node, unit_or_k, *want):
        node.wait_until_succeeds(lines(unit_or_k, *want) + " | grep -q .", timeout=30)

    def no_journal(node, unit_or_k, *want):
        node.fail(lines(unit_or_k, *want) + " | grep -q .")

    def show(app, p, node=None):
        return (node or box).succeed(f"systemctl show app@{app} -p {p} --value").strip()

    CURL = "curl -sS --max-time 15 --connect-timeout 5"
    # Listens, if it may, for 2 s: what bind() says, as a non-zero exit.
    def bind(addr, port):
        return f"timeout 2 socat -T1 TCP4-LISTEN:{port},bind={addr},reuseaddr /dev/null"

    start_all()
    upstream.wait_for_unit("tls.service")
    upstream.wait_for_open_port(443)
    upstream.wait_for_open_port(8080)
    for n in [box, nftbox]:
        n.wait_for_unit("keisi-egress.socket")
        n.wait_for_unit("keisi-egress-nft.service")
        n.wait_for_unit("keisi-apps-boot.service")
    for a in ["alpha", "beta", "gamma", "plain"]:
        box.wait_for_unit(f"app@{a}.service")
    box.wait_for_unit("smtp-stub.service")
    box.wait_for_open_port(1025, "127.0.0.1")

    with subtest("units: enforce apps have the filters, log apps the bind filter, plain nothing"):
        assert show("alpha", "IPAddressAllow") == "127.0.10.1/32", show("alpha", "IPAddressAllow")
        assert show("beta", "IPAddressAllow") == "127.0.10.2/32", show("beta", "IPAddressAllow")
        assert "0.0.0.0/0" in show("alpha", "IPAddressDeny") and "::/0" in show("alpha", "IPAddressDeny"), show("alpha", "IPAddressDeny")
        assert show("gamma", "IPAddressDeny") == "", show("gamma", "IPAddressDeny")
        for a in ["alpha", "beta"]:
            assert show(a, "SocketBindDeny") == "any", (a, show(a, "SocketBindDeny"))
            assert show(a, "PrivatePIDs") == "yes", (a, show(a, "PrivatePIDs"))
        # (systemctl shows these as "ipv4:tcpany" and "ipv6:tcpany": the port range, any, glued on)
        g = show("gamma", "SocketBindDeny").split()
        assert len(g) == 2 and all(r.startswith(("ipv4:tcp", "ipv6:tcp")) for r in g), g
        assert show("gamma", "PrivatePIDs") == "no", show("gamma", "PrivatePIDs")
        assert "HTTPS_PROXY=http://127.0.10.1:3128" in show("alpha", "Environment")
        assert "https_proxy=http://127.0.10.3:3128" in show("gamma", "Environment")
        # plain: the template alone
        assert show("plain", "IPAddressDeny") == ""
        assert show("plain", "SocketBindDeny") == ""
        env = show("plain", "Environment")
        assert "HTTPS_PROXY" not in env and "https_proxy" not in env and "KEISI_EGRESS" not in env, env
        box.fail("systemctl cat app@plain | grep -q overrides.conf")
        ok("plain", "! printenv HTTPS_PROXY && ! printenv https_proxy")
        assert ok("alpha", "printenv HTTPS_PROXY KEISI_EGRESS_ADDR").split() == ["http://127.0.10.1:3128", "127.0.10.1"]
        # keisi-egress: a dynamic user; systemd holds its addresses, and only those
        assert box.succeed("systemctl show keisi-egress -p DynamicUser --value").strip() == "yes"
        listen = box.succeed("systemctl show keisi-egress.socket -p Listen --value")
        for addr in ["127.0.10.1:3128", "127.0.10.1:1025", "127.0.10.2:3128", "127.0.10.3:3128"]:
            assert f"{addr} (Stream)" in listen, (addr, listen)
        assert len(listen.split("(Stream)")) == 5, listen
        box.wait_for_unit("keisi-egress.service")
        listening = box.succeed("ss -Htlnp | grep keisi-egress")
        assert len(listening.strip().splitlines()) == 4, listening

    with subtest("the probe: EPERM from both filters, and the app's own proxy port reachable"):
        pre = show("alpha", "ExecStartPre")
        m = re.search(r"(/nix/store/[^ ;]*/bin/keisi-egress) probe", pre)
        assert m, pre
        probe = f"{m.group(1)} probe enforce t 127.0.10.1 3128"
        run_as = f"systemd-run --wait --collect -q -p User={user('alpha')}"
        both = "-p IPAddressDeny=any -p IPAddressAllow=127.0.10.1/32 -p SocketBindDeny=any"
        box.succeed(f"{run_as} {both} {probe}")
        box.fail(f"{run_as} {probe}")  # no filter at all
        box.fail(f"{run_as} -p IPAddressDeny=any -p IPAddressAllow=127.0.10.1/32 {probe}")  # no bind filter
        box.fail(f"{run_as} -p SocketBindDeny=any {probe}")  # no IP filter
        box.fail(f"{run_as} -p IPAddressDeny=any -p SocketBindDeny=any {probe}")  # not even its own address
        # and why, in the journal
        box.execute(f"{run_as} -p SyslogIdentifier=probe-test {probe}")
        box.wait_until_succeeds("journalctl -t probe-test -o cat | grep -F 'can send to 127.0.0.1: the kernel is not applying IPAddressDeny; refusing to start'", timeout=30)

    with subtest("each app runs as its user, and Caddy reaches its socket"):
        box.wait_for_unit("caddy.service")
        for a in ["alpha", "beta", "gamma", "plain"]:
            assert ok(a, "id -un").strip() == user(a), (a, ok(a, "id -un"))
            assert box.succeed(f"stat -c '%U %G %a' /run/apps/{a}").strip() == f"{user(a)} {user(a)} 750"
            via_caddy(a)
        # enforce: the same directory in its own (read-only) /run
        assert ok("alpha", "stat -c '%U %G %a' /run/apps/alpha").strip() == f"{user('alpha')} {user('alpha')} 750"
        ok("alpha", "test -S /run/apps/alpha/app.sock && test -w /run/apps/alpha")
        fails("alpha", "touch /run/x")

    with subtest("(a) enforce: an allowed host through the proxy"):
        assert ok("alpha", f"{CURL} https://allowed.test/").strip() == "upstream ok"
        journal(box, "keisi-egress", "app=alpha", "mode=enforce", "kind=connect", "target=allowed.test:443",
                "decision=allowed", f"remote={UP}:443", "bytes_up=", "bytes_down=", "duration_ms=")

    with subtest("(b) enforce: what is not allowed is refused and logged"):
        out = fails("alpha", f"{CURL} https://denied.test/")
        assert "403" in out, out
        journal(box, "keisi-egress", "app=alpha", "target=denied.test:443", "decision=refused", "not in the allowlist")
        # an IP literal
        fails("alpha", f"{CURL} -k https://{UP}/")
        journal(box, "keisi-egress", "app=alpha", f"target={UP}:443", "decision=refused", "an IP address not in the allowlist")
        # a TLS session for another name through an allowed CONNECT
        out = fails("alpha", "openssl s_client -proxy 127.0.10.1:3128 -connect allowed.test:443 -servername denied.test -verify_return_error -brief </dev/null")
        journal(box, "keisi-egress", "app=alpha", "target=allowed.test:443", "decision=refused", 'server name (SNI) \\"denied.test\\" is not \\"allowed.test\\"')
        fails("alpha", "openssl s_client -proxy 127.0.10.1:3128 -connect allowed.test:443 -noservername -brief </dev/null")
        journal(box, "keisi-egress", "app=alpha", "decision=refused", "no server name (SNI)")
        # plain HTTP through the proxy
        assert ok("alpha", f"{CURL} -o /dev/null -w '%{{http_code}}' -x http://127.0.10.1:3128 http://allowed.test:8080/").strip() == "405"
        journal(box, "keisi-egress", "app=alpha", "decision=refused", "not CONNECT")

    with subtest("(c) enforce: nothing direct"):
        t0 = time.monotonic()
        out = fails("alpha", f"{CURL} --noproxy '*' https://allowed.test/")
        print(f"direct connect failed after {time.monotonic() - t0:.1f}s: {out}")
        fails("alpha", f"socat -T3 /dev/null TCP4:{UP}:8080,connect-timeout=3")
        fails("alpha", "socat -T3 /dev/null TCP6:[2001:db8:1::3]:8080,connect-timeout=3")
        fails("alpha", "socat -T3 /dev/null TCP4:127.0.0.1:1025,connect-timeout=3")
        fails("alpha", "socat -T3 /dev/null TCP4:127.0.0.1:22,connect-timeout=3")
        # sshd listens on 0.0.0.0, so it is at 127.0.10.1 too: the guard
        # refuses it, for alpha and for everyone else.
        assert "SSH-" in ok("plain", "socat -T3 - TCP4:127.0.0.1:22,connect-timeout=3 </dev/null | head -c 4")
        out = fails("alpha", "socat -T3 - TCP4:127.0.10.1:22,connect-timeout=3 </dev/null")
        assert "refused" in out.lower(), out
        fails("plain", "socat -T3 - TCP4:127.0.10.1:22,connect-timeout=3 </dev/null")
        fails("alpha", "socat -T3 - TCP4:127.0.10.1:443,connect-timeout=3 </dev/null")  # Caddy
        # UDP to its own address: the guard refuses it
        out = fails("alpha", "echo q > /dev/udp/127.0.10.1/3128")
        assert "not permitted" in out, out
        out = fails("alpha", "echo q > /dev/udp/127.0.10.1/53")
        assert "not permitted" in out, out
        # what plain can do, alpha cannot: the upstream on both families
        assert "upstream ok" in ok("plain", f"{CURL} http://{UP}:8080/")
        assert "upstream ok" in ok("plain", f"{CURL} 'http://[2001:db8:1::3]:8080/'")
        assert "upstream ok" in ok("plain", f"{CURL} https://allowed.test/")

    with subtest("(d) enforce: no DNS of its own, no daemon to ask"):
        out = fails("alpha", f"echo q > /dev/udp/{UP}/53")
        assert "not permitted" in out, out
        fails("alpha", "echo q > /dev/udp/127.0.0.53/53")
        fails("alpha", "echo q > /dev/udp/127.0.0.1/53")
        # the same "DNS server" answers plain
        assert "pong" in ok("plain", f"echo q | socat -T3 - UDP4:{UP}:53")

        # a /run of its own: its sockets, the journal and PostgreSQL only
        ok("plain", "test -S /run/nscd/socket && test -S /run/dbus/system_bus_socket && test -S /nix/var/nix/daemon-socket/socket")
        assert sorted(ok("alpha", "ls -A /run").split()) == ["apps", "keisi-test-secret", "postgresql", "systemd"], ok("alpha", "ls -A /run")
        assert ok("alpha", "ls -A /run/apps").split() == ["alpha"]  # not the other apps' sockets
        run_systemd = ok("alpha", "ls -A /run/systemd").split()
        assert "journal" in run_systemd and "resolve" not in run_systemd, run_systemd
        assert ok("beta", "ls -A /run").split() == ["apps", "systemd"]  # no database
        fails("alpha", "test -e /run/nscd/socket || test -e /run/dbus/system_bus_socket || test -e /run/systemd/resolve")
        fails("alpha", "test -e /nix/var/nix/daemon-socket/socket")
        assert ok("alpha", "ls -A /nix/var").strip() == ""
        ok("alpha", "test -S /run/postgresql/.s.PGSQL.5432")
        ok("alpha", "logger -t alpha-logger hello-from-alpha")  # the journal's socket
        box.wait_until_succeeds("journalctl -t alpha-logger -o cat | grep -q hello-from-alpha", timeout=30)
        ok("gamma", "test -S /run/nscd/socket")  # log mode changes nothing here
        # runPaths: there, read-only, for alpha only
        assert ok("alpha", "cat /run/keisi-test-secret").strip() == "s3cret"
        fails("alpha", "echo x >> /run/keisi-test-secret")
        fails("beta", "test -e /run/keisi-test-secret")

    with subtest("(d) enforce: no way back to the full /run through /proc"):
        # The way it would go: /proc/<pid>/root of another process with the
        # same uid. plain (no egress, the same `apps` user) reaches nscd,
        # D-Bus and nix-daemon through gamma's (log mode) root. With
        # perAppUsers there is no such process: plain does not even see
        # gamma's (ProtectProc=invisible), nor its root.
        gamma_pid = box.succeed("systemctl show app@gamma -p MainPID --value").strip()
        for f in ["run/nscd/socket", "run/dbus/system_bus_socket", "nix/var/nix/daemon-socket/socket"]:
            if PER_APP:
                fails("plain", f"test -e /proc/{gamma_pid}/root/{f}")
            else:
                ok("plain", f"test -S /proc/{gamma_pid}/root/{f}")
        if PER_APP:
            fails("plain", f"test -e /proc/{gamma_pid}")
        # alpha has a PID namespace and /proc of its own: none of the box's
        # other processes are there, so none of their roots.
        out = ok("alpha", "ls -d /proc/[0-9]*")
        print(f"alpha's /proc: {out.split()}")
        assert f"/proc/{gamma_pid}" not in out.split(), out
        assert len(out.split()) < 10, out
        out = ok("alpha", "for p in /proc/[0-9]*/root; do for f in run/nscd/socket run/dbus/system_bus_socket nix/var/nix/daemon-socket/socket; do if test -e $p/$f; then echo REACHABLE $p/$f; fi; done; done")
        assert "REACHABLE" not in out, out
        fails("alpha", f"test -e /proc/{gamma_pid}/root/run/nscd/socket")
    with subtest("(d) daemons restarting do not come back into the sandbox"):
        box.succeed("systemctl restart nscd")
        box.succeed("systemctl restart postgresql")
        box.wait_for_unit("postgresql.service")
        box.succeed("test -S /run/nscd/socket")
        fails("alpha", "test -e /run/nscd/socket")
        fails("alpha", "test -e /nix/var/nix/daemon-socket/socket")
        # PostgreSQL's directory is kept (RuntimeDirectoryPreserve): its new socket is there
        box.wait_until_succeeds("test -S /run/postgresql/.s.PGSQL.5432", timeout=30)
        ok("alpha", "test -S /run/postgresql/.s.PGSQL.5432")
        assert box.succeed("systemctl show postgresql -p RuntimeDirectoryPreserve --value").strip() == "yes"

    with subtest("(e) enforce: the Mailpit-style forward"):
        assert "220 stub-smtp" in ok("alpha", "echo QUIT | socat -T5 - TCP4:127.0.10.1:1025,connect-timeout=3")
        journal(box, "keisi-egress", "app=alpha", "kind=forward", "target=127.0.0.1:1025", "decision=allowed")

    with subtest("(f) beta cannot use alpha's address; private names are refused by default"):
        alpha_lines = lambda: box.succeed(lines("keisi-egress", "app=alpha") + " | wc -l").strip()
        before = alpha_lines()
        fails("beta", f"{CURL} -x http://127.0.10.1:3128 https://allowed.test/")
        fails("beta", "socat -T3 /dev/null TCP4:127.0.10.1:1025,connect-timeout=3")
        fails("beta", "socat -T3 /dev/null TCP4:127.0.10.3:3128,connect-timeout=3")  # nor gamma's
        assert alpha_lines() == before, "beta reached alpha's proxy or forward"
        out = fails("beta", f"{CURL} https://other.test/")
        assert "403" in out, out
        journal(box, "keisi-egress", "app=beta", "target=other.test:443", "decision=refused",
                "resolves only to non-public addresses: 192.168.1.3 (private)")

    with subtest("(g) log mode: everything goes through, and is logged"):
        assert ok("gamma", f"{CURL} https://denied.test/").strip() == "upstream ok"
        journal(box, "keisi-egress", "app=gamma", "mode=log", "target=denied.test:443", "decision=would-refuse", "not in the allowlist")
        assert ok("gamma", f"{CURL} https://allowed.test/").strip() == "upstream ok"
        journal(box, "keisi-egress", "app=gamma", "target=allowed.test:443", "decision=allowed")
        # going around the proxy works, and the kernel logs it
        assert "upstream ok" in ok("gamma", f"{CURL} http://{UP}:8080/")
        journal(box, "k", "keisi-egress direct app=gamma", f"DST={UP}", "PROTO=TCP", "DPT=8080")
        ok("gamma", f"echo q > /dev/udp/{UP}/53")
        journal(box, "k", "keisi-egress direct app=gamma", f"DST={UP}", "PROTO=UDP", "DPT=53")
        # its own proxy is not "direct"; alpha's and plain's connections are not gamma's
        no_journal(box, "k", "keisi-egress direct app=gamma", "DST=127.0.10.3")
        no_journal(box, "k", "keisi-egress direct app=alpha")
        no_journal(box, "k", "keisi-egress direct app=plain")
        # a restart is a new cgroup: still logged
        box.succeed("systemctl restart app@gamma")
        box.wait_for_unit("app@gamma.service")
        assert "upstream ok" in ok("gamma", f"{CURL} --noproxy '*' https://allowed.test/")
        journal(box, "k", "keisi-egress direct app=gamma", f"DST={UP}", "DPT=443")
        assert "log-gamma" in box.succeed("nft list table inet keisi-egress-log")
        assert "log-gamma" not in box.succeed("nft list table inet keisi-egress-guard")

    with subtest("(h) an app without egress config is unaffected"):
        assert "upstream ok" in ok("plain", f"{CURL} http://{UP}:8080/")
        no_journal(box, "keisi-egress", "app=plain")
        ok("plain", f"{bind('127.0.10.9', 4000)}; test $? = 124")  # it may bind (and listens until the timeout)

    with subtest("no egress app can bind an IP address, also while keisi-egress is down"):
        box.succeed("systemctl stop keisi-egress.service")
        box.succeed("systemctl is-active keisi-egress.socket")
        for app in ["alpha", "gamma"]:  # enforce and log: no TCP bind
            for addr, port in [("127.0.10.1", 3128), ("127.0.10.1", 1025), ("127.0.10.200", 4000), ("0.0.0.0", 4001), ("127.0.0.1", 4002)]:
                out = fails(app, bind(addr, port))
                assert "Operation not permitted" in out, (app, addr, port, out)
            out = fails(app, "timeout 2 socat -T1 TCP6-LISTEN:4005,bind=[::1] /dev/null")
            assert "Operation not permitted" in out, (app, out)
        # UDP: enforce cannot bind it either; log mode can (HTTP/3 and the like keep working)
        out = fails("alpha", "timeout 2 socat -u UDP4-RECV:4003,bind=127.0.0.1 /dev/null")
        assert "Operation not permitted" in out, out
        ok("gamma", "timeout 2 socat -u UDP4-RECV:4003,bind=127.0.0.1 /dev/null; test $? = 124")
        # anyone else: the address is taken (by systemd), not free
        out = box.fail(f"{bind('127.0.10.1', 3128)} 2>&1")
        assert "Address already in use" in out, out
        box.fail("systemctl is-active keisi-egress.service")
        # a connection brings keisi-egress back
        assert ok("alpha", f"{CURL} https://allowed.test/").strip() == "upstream ok"
        box.succeed("systemctl is-active keisi-egress.service")
        # unix sockets are not affected: the app listens on its own (the
        # fake app is socat on app.sock) and can make another
        ok("alpha", "timeout 2 socat UNIX-LISTEN:/run/apps/alpha/extra.sock /dev/null; test $? = 124")

    with subtest("no app can stall the nftables sync by holding its lock"):
        lock = "/var/lib/keisi-egress-nft/lock"
        box.succeed(f"test -f {lock} && test $(stat -c %a {lock}) = 600 && test $(stat -c %a {lock.rsplit('/', 1)[0]}) = 700")
        for app in ["alpha", "gamma", "plain"]:
            fails(app, f"exec 9<{lock}")
        # what an app can open and flock (the cgroup root, say) no longer matters
        ok("gamma", "setsid flock /sys/fs/cgroup sleep 60 >/dev/null 2>&1 </dev/null & sleep 0.5; flock -n /sys/fs/cgroup true; test $? = 1")
        t0 = time.monotonic()
        box.succeed("systemctl restart app@alpha")
        assert time.monotonic() - t0 < 8, f"restart took {time.monotonic() - t0:.1f}s"
        # even the real lock held (by root: no app can) only delays a sync by 10 s
        box.succeed(f"systemd-run --unit hold-lock /run/current-system/sw/bin/flock {lock} /run/current-system/sw/bin/sleep 600")
        box.wait_until_succeeds(f"! flock -n {lock} true", timeout=30)
        t0 = time.monotonic()
        box.succeed("systemctl restart app@alpha")
        took = time.monotonic() - t0
        print(f"restart with the lock held: {took:.1f}s")
        assert 9 < took < 30, took
        journal(box, "app@alpha", "is held for more than 10 s; going on without it")
        box.succeed("systemctl reload keisi-egress-nft")
        box.succeed("nft list table inet keisi-egress-log | grep -q log-gamma")
        assert ok("alpha", f"{CURL} https://allowed.test/").strip() == "upstream ok"
        box.succeed("systemctl stop hold-lock")
        box.succeed("systemctl restart app@gamma")  # and its flock with it
        box.wait_for_unit("app@gamma.service")

    with subtest("abstract unix sockets on the box (not hidden by a mount namespace)"):
        # An enforce app shares the host's network namespace, so it can
        # connect to every abstract socket (@name) that listens on the box.
        out = box.succeed("ss -xlpH | grep ' @' || true")
        print(f"abstract listening sockets on box:\n{out}")
        abstract = [l for l in out.splitlines() if l.strip()]
        # No abstract stream or seqpacket listener: nothing that serves
        # requests. (What there is, a datagram socket, is printed above.)
        assert not [l for l in abstract if l.split()[0] in ("u_str", "u_seq")], abstract
        # On this box: systemd-udevd's own (its workers report to it), and nothing else.
        assert all('"systemd-udevd"' in l for l in abstract), abstract

    with subtest("enforce survives restarts of the app, the proxy and the tables"):
        box.succeed("systemctl restart app@alpha")
        box.wait_for_unit("app@alpha.service")
        box.succeed("systemctl restart keisi-egress")
        box.succeed("systemctl reload keisi-egress-nft")
        box.succeed("systemctl restart firewall")  # the iptables firewall leaves the tables alone
        box.succeed("nft list table inet keisi-egress-log | grep -q log-gamma")
        box.succeed("nft list table inet keisi-egress-guard >/dev/null")
        assert ok("alpha", f"{CURL} https://allowed.test/").strip() == "upstream ok"
        fails("alpha", f"socat -T3 /dev/null TCP4:{UP}:8080,connect-timeout=3")
        fails("plain", "socat -T3 - TCP4:127.0.10.1:22,connect-timeout=3 </dev/null")

    with subtest("an enforce app's start puts the tables back"):
        box.succeed("nft delete table inet keisi-egress-guard")
        box.succeed("nft delete table inet keisi-egress-log")
        box.succeed("systemctl restart app@alpha")  # its ExecStartPre loads them again
        box.succeed("nft list table inet keisi-egress-guard >/dev/null")
        box.succeed("nft list table inet keisi-egress-log | grep -q 'log-gamma'")
        fails("plain", "socat -T3 - TCP4:127.0.10.1:22,connect-timeout=3 </dev/null")

    with subtest("an enforce app does not start when the guard cannot be loaded"):
        sync = re.search(r"\+?(/nix/store/[^ ;]*keisi-egress-nft)", show("alpha", "ExecStartPre"))
        assert sync, show("alpha", "ExecStartPre")
        nft_bin = box.succeed(f"grep -o '/nix/store/[^:]*-nftables-[^:/]*/bin' {sync.group(1)} | head -1").strip() + "/nft"
        box.succeed("printf '#!/bin/sh\\nexit 1\\n' > /tmp/no-nft && chmod +x /tmp/no-nft")
        box.succeed(f"mount --bind /tmp/no-nft {nft_bin}")
        box.fail("systemctl restart app@alpha")
        journal(box, "app@alpha", "keisi-egress-nft: loading the guard failed")
        box.fail("systemctl is-active app@alpha")
        box.succeed(f"umount {nft_bin}")
        box.succeed("systemctl reset-failed app@alpha; systemctl restart app@alpha")
        box.wait_for_unit("app@alpha.service")
        assert ok("alpha", f"{CURL} https://allowed.test/").strip() == "upstream ok"

    with subtest("a switch: gamma to enforce, a new app delta; the guard is never absent"):
        before = {a: show(a, "InvocationID") for a in ["alpha", "beta", "gamma", "plain"]}
        box.succeed("rm -f /tmp/guard-missing")
        box.succeed("systemd-run --unit guard-watch ${guardWatch}")
        time.sleep(1)
        box.succeed("systemctl reset-failed")
        box.succeed("/run/current-system/specialisation/switched/bin/switch-to-configuration test >&2")
        time.sleep(1)
        box.succeed("systemctl stop guard-watch")
        box.fail("test -e /tmp/guard-missing")
        box.succeed("systemd-tmpfiles --create --prefix=/opt/apps")
        box.succeed("systemctl start app@delta")
        for a in ["alpha", "beta", "gamma", "delta", "plain"]:
            box.wait_for_unit(f"app@{a}.service")
        after = {a: show(a, "InvocationID") for a in ["alpha", "beta", "gamma", "plain"]}
        assert after["gamma"] != before["gamma"], "gamma was not restarted"
        assert after["plain"] == before["plain"], "plain was restarted"
        print(box.succeed("systemctl list-units --failed --no-legend"))
        box.fail("systemctl list-units --failed --no-legend | grep -q .")
        # gamma is in enforce now
        assert show("gamma", "IPAddressAllow") == "127.0.10.3/32", show("gamma", "IPAddressAllow")
        assert ok("gamma", f"{CURL} https://allowed.test/").strip() == "upstream ok"
        fails("gamma", f"socat -T3 /dev/null TCP4:{UP}:8080,connect-timeout=3")
        assert "log-gamma" not in box.succeed("nft list table inet keisi-egress-log")
        # delta works through its own address, as its own user, behind Caddy
        assert ok("delta", "printenv KEISI_EGRESS_ADDR").strip() == "127.0.10.4"
        assert ok("delta", "id -un").strip() == user("delta")
        via_caddy("delta")
        assert ok("delta", f"{CURL} https://allowed.test/").strip() == "upstream ok"
        journal(box, "keisi-egress", "app=delta", "target=allowed.test:443", "decision=allowed")
        fails("delta", f"{CURL} -x http://127.0.10.1:3128 https://allowed.test/")
        # the others still work as before
        assert ok("alpha", f"{CURL} https://allowed.test/").strip() == "upstream ok"
        fails("plain", "socat -T3 - TCP4:127.0.10.4:22,connect-timeout=3 </dev/null")

    with subtest("nftables host: the guard is in the ruleset; the log table comes back"):
        nftbox.wait_for_unit("app@solo.service")
        nftbox.wait_for_unit("app@loggy.service")
        nftbox.succeed("nft list table inet keisi-egress-guard >/dev/null")
        # keisi-egress-nft does not own the guard there: stopping it leaves it
        nftbox.succeed("systemctl stop keisi-egress-nft")
        nftbox.succeed("nft list table inet keisi-egress-guard >/dev/null")
        nftbox.fail("nft list table inet keisi-egress-log")
        nftbox.succeed("systemctl start keisi-egress-nft")
        # a reload is one transaction (flush and all): the guard never goes
        nftbox.succeed("rm -f /tmp/guard-missing; systemd-run --unit guard-watch ${guardWatch}")
        time.sleep(1)
        for _ in range(3):
            nftbox.succeed("systemctl reload nftables")
        time.sleep(1)
        nftbox.succeed("systemctl stop guard-watch")
        nftbox.fail("test -e /tmp/guard-missing")
        for action in ["reload", "restart"]:
            nftbox.succeed(f"systemctl {action} nftables")
            nftbox.wait_until_succeeds("nft list table inet keisi-egress-log | grep -q log-loggy", timeout=30)
            nftbox.succeed("nft list table inet keisi-egress-guard >/dev/null")
            nftbox.succeed("nft list table inet nixos-fw >/dev/null")  # the firewall itself is there too
            assert ok("solo", f"{CURL} https://allowed.test/", nftbox).strip() == "upstream ok"
            fails("solo", f"socat -T3 /dev/null TCP4:{UP}:8080,connect-timeout=3", nftbox)
            fails("solo", "socat -T3 - TCP4:127.0.10.2:22,connect-timeout=3 </dev/null", nftbox)
            assert "upstream ok" in ok("loggy", f"{CURL} --noproxy '*' http://{UP}:8080/", nftbox)
        journal(nftbox, "k", "keisi-egress direct app=loggy", f"DST={UP}", "DPT=8080")
  '';
}
