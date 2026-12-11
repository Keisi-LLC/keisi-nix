{ pkgs, self, sops-nix }:

# NixOS VM test of services.keisi.egress (modules/egress.nix, go/egress):
#
#   box        the default (iptables) firewall; apps alpha and beta in
#              enforce mode, gamma in log mode, plain with no egress config
#     alpha    allowed.test via its proxy works; denied.test, an IP literal,
#              a mismatched or missing SNI and plain HTTP are refused and
#              logged; nothing direct (the upstream over IPv4 and IPv6,
#              127.0.0.1, DNS, the box's own wildcard listeners at its
#              address); its Mailpit-style forward works; a restart keeps
#              all of this
#     beta     cannot use alpha's proxy address; a name that resolves to a
#              private address is refused by default (no privateNetworks)
#     gamma    everything goes through, what enforce would refuse is
#              logged as would-refuse, and direct connections are logged by
#              the kernel, also after a restart (a new cgroup)
#     plain    unchanged: no drop-in, no proxy variables, direct access
#   nftbox     networking.nftables with flushRuleset: the table survives a
#              reload and a restart of nftables.service
#   upstream   the "internet": TLS on 443 for allowed.test, denied.test and
#              other.test (one certificate from a test CA), plain TCP 8080
#              on IPv4 and IPv6, a UDP "DNS server" on 53
#
#   nix build .#checks.x86_64-linux.egress -L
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
    export PATH=${lib.makeBinPath (with pkgs; [ bash coreutils socat curl openssl gnugrep ])}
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
      inherit egress;
    };
    networking.hosts."192.168.1.3" = [ "allowed.test" "denied.test" "other.test" ];
    security.pki.certificateFiles = [ "${certs}/ca.pem" ];
    systemd.tmpfiles.rules = map (a: "L+ /opt/apps/${a}/current - - - - ${fakeApp}") appNames;
    environment.systemPackages = [ pkgs.socat pkgs.curl pkgs.nftables ];
  };
in
pkgs.testers.runNixOSTest {
  name = "egress";

  nodes = {
    # 192.168.1.1
    box = { lib, ... }: {
      imports = [
        (appBox {
          appNames = [ "alpha" "beta" "gamma" "plain" ];
          egress.apps = {
            alpha = {
              mode = "enforce";
              allow = [ "allowed.test" ];
              privateNetworks = [ "192.168.1.0/24" ];
              forwards."1025" = "127.0.0.1:1025";
            };
            beta = {
              mode = "enforce";
              allow = [ "other.test" ]; # resolves to the (private) test network
            };
            gamma = {
              mode = "log";
              allow = [ "allowed.test" ];
              privateNetworks = [ "192.168.1.0/24" ];
            };
          };
        })
      ];
      # Mailpit's SMTP, as far as an app can tell.
      systemd.services.smtp-stub = socatService "TCP-LISTEN:1025,bind=127.0.0.1,reuseaddr,fork SYSTEM:'echo 220 stub-smtp'";
    };

    # 192.168.1.2
    nftbox = { lib, ... }: {
      imports = [
        (appBox {
          appNames = [ "solo" "loggy" ];
          egress.apps = {
            solo = { mode = "enforce"; allow = [ "allowed.test" ]; privateNetworks = [ "192.168.1.0/24" ]; };
            loggy = { mode = "log"; };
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

    CURL = "curl -sS --max-time 15 --connect-timeout 5"

    start_all()
    upstream.wait_for_unit("tls.service")
    upstream.wait_for_open_port(443)
    upstream.wait_for_open_port(8080)
    for n in [box, nftbox]:
        n.wait_for_unit("keisi-egress.service")
        n.wait_for_unit("keisi-egress-nft.service")
        n.wait_for_unit("keisi-apps-boot.service")
    for a in ["alpha", "beta", "gamma", "plain"]:
        box.wait_for_unit(f"app@{a}.service")
    box.wait_for_unit("smtp-stub.service")
    box.wait_for_open_port(1025, "127.0.0.1")

    with subtest("units: enforce apps have the filter, log and plain apps do not"):
        show = lambda app, p: box.succeed(f"systemctl show app@{app} -p {p} --value").strip()
        assert show("alpha", "IPAddressAllow") == "127.0.10.1/32", show("alpha", "IPAddressAllow")
        assert show("beta", "IPAddressAllow") == "127.0.10.2/32", show("beta", "IPAddressAllow")
        assert "0.0.0.0/0" in show("alpha", "IPAddressDeny") and "::/0" in show("alpha", "IPAddressDeny"), show("alpha", "IPAddressDeny")
        assert show("gamma", "IPAddressDeny") == "", show("gamma", "IPAddressDeny")
        assert "HTTPS_PROXY=http://127.0.10.1:3128" in show("alpha", "Environment")
        assert "https_proxy=http://127.0.10.3:3128" in show("gamma", "Environment")
        # plain: the template alone
        assert show("plain", "IPAddressDeny") == ""
        env = show("plain", "Environment")
        assert "HTTPS_PROXY" not in env and "https_proxy" not in env and "KEISI_EGRESS" not in env, env
        box.fail("systemctl cat app@plain | grep -q overrides.conf")
        ok("plain", "! printenv HTTPS_PROXY && ! printenv https_proxy")
        assert ok("alpha", "printenv HTTPS_PROXY KEISI_EGRESS_ADDR").split() == ["http://127.0.10.1:3128", "127.0.10.1"]
        # keisi-egress: a dynamic user, listening on the apps' addresses only
        assert box.succeed("systemctl show keisi-egress -p DynamicUser --value").strip() == "yes"
        listening = box.succeed("ss -Htlnp | grep keisi-egress")
        for addr in ["127.0.10.1:3128", "127.0.10.1:1025", "127.0.10.2:3128", "127.0.10.3:3128"]:
            assert addr in listening, (addr, listening)
        assert len(listening.strip().splitlines()) == 4, listening

    with subtest("the probe refuses to start an app without the kernel IP filter"):
        pre = box.succeed("systemctl show app@alpha -p ExecStartPre --value")
        m = re.search(r"(/nix/store/[^ ;]*keisi-egress-probe)", pre)
        assert m, pre
        probe = m.group(1)
        box.fail(f"systemd-run --wait -q -p User=apps {probe} test")
        box.succeed(f"systemd-run --wait -q -p User=apps -p IPAddressDeny=any {probe} test")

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
        # what plain can do, alpha cannot: the upstream on both families
        assert "upstream ok" in ok("plain", f"{CURL} http://{UP}:8080/")
        assert "upstream ok" in ok("plain", f"{CURL} 'http://[2001:db8:1::3]:8080/'")
        assert "upstream ok" in ok("plain", f"{CURL} https://allowed.test/")

    with subtest("(d) enforce: no DNS of its own"):
        out = fails("alpha", f"echo q > /dev/udp/{UP}/53")
        assert "not permitted" in out, out
        fails("alpha", "echo q > /dev/udp/127.0.0.53/53")
        fails("alpha", "echo q > /dev/udp/127.0.0.1/53")
        # the same "DNS server" answers plain
        assert "pong" in ok("plain", f"echo q | socat -T3 - UDP4:{UP}:53")

        # nor through a local daemon that would look names up for it
        ok("plain", "test -S /run/nscd/socket && test -S /run/dbus/system_bus_socket")
        fails("alpha", "test -e /run/nscd/socket || test -e /run/dbus/system_bus_socket")
        ok("gamma", "test -S /run/nscd/socket")  # log mode changes nothing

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
        assert "log-gamma" in box.succeed("nft list table inet keisi-egress")

    with subtest("(h) an app without egress config is unaffected"):
        assert "upstream ok" in ok("plain", f"{CURL} http://{UP}:8080/")
        no_journal(box, "keisi-egress", "app=plain")

    with subtest("enforce survives restarts of the app, the proxy and the table"):
        box.succeed("systemctl restart app@alpha")
        box.wait_for_unit("app@alpha.service")
        box.succeed("systemctl restart keisi-egress")
        box.succeed("systemctl reload keisi-egress-nft")
        box.succeed("systemctl restart firewall")  # the iptables firewall leaves the table alone
        box.succeed("nft list table inet keisi-egress | grep -q log-gamma")
        assert ok("alpha", f"{CURL} https://allowed.test/").strip() == "upstream ok"
        fails("alpha", f"socat -T3 /dev/null TCP4:{UP}:8080,connect-timeout=3")
        fails("plain", "socat -T3 - TCP4:127.0.10.1:22,connect-timeout=3 </dev/null")

    with subtest("an enforce app's start puts the table back"):
        box.succeed("nft delete table inet keisi-egress")
        box.succeed("systemctl restart app@alpha")  # its ExecStartPre loads the table again
        box.succeed("nft list table inet keisi-egress | grep -q 'log-gamma'")
        fails("plain", "socat -T3 - TCP4:127.0.10.1:22,connect-timeout=3 </dev/null")

    with subtest("nftables host: the table outlives nftables reloads and restarts"):
        nftbox.wait_for_unit("app@solo.service")
        nftbox.wait_for_unit("app@loggy.service")
        for action in ["reload", "restart"]:
            nftbox.succeed(f"systemctl {action} nftables")
            nftbox.wait_until_succeeds("nft list table inet keisi-egress | grep -q log-loggy", timeout=30)
            nftbox.succeed("nft list table inet nixos-fw >/dev/null")  # the firewall itself is there too
            assert ok("solo", f"{CURL} https://allowed.test/", nftbox).strip() == "upstream ok"
            fails("solo", f"socat -T3 /dev/null TCP4:{UP}:8080,connect-timeout=3", nftbox)
            assert "upstream ok" in ok("loggy", f"{CURL} --noproxy '*' http://{UP}:8080/", nftbox)
        journal(nftbox, "k", "keisi-egress direct app=loggy", f"DST={UP}", "DPT=8080")
  '';
}
