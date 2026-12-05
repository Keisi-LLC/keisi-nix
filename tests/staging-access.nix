{ pkgs, self, sops-nix }:

# NixOS VM test of a tailnet-only staging box (keisi-home's shape):
#
#   keisi.tailnetOnly           22 and 443 on tailscale0 only, nothing on the LAN
#   restrictedClients           "forge" gets two staging apps and a read-only
#                               Mailpit UI, and loses them while a prodcopy-*
#                               flag file exists; "laptop" gets everything
#   services.keisi.mailpit      the UI only with a password, except Forge's
#                               read-only view, and on no TCP port; allowlisted
#                               recipients relayed at once, the rest held; the
#                               relay env file is checked
#
#   nix build .#checks.x86_64-linux.staging-access -L
#
# There is no real tailnet here. The box's second NIC is simply NAMED
# tailscale0 (on vlan 2, with forge and laptop); its first is the "LAN"
# (vlan 1, with lan). tailscaled itself is off. Certificates are Caddy's
# internal CA instead of DNS-01, and each app is a socat stub on its socket.

let
  domain = "staging.keisi.test";

  # The Mailpit UI password, and its hash as `caddy hash-password` prints it.
  uiPassword = "correct horse battery staple";
  uiHash = pkgs.runCommand "mailpit-ui-hash" { } ''
    ${pkgs.caddy}/bin/caddy hash-password --plaintext ${pkgs.lib.escapeShellArg uiPassword} >$out
  '';

  # One HTTP/1.0 answer naming the app, on the app's unix socket.
  appStub = app: {
    description = "stub ${app}";
    wantedBy = [ "multi-user.target" ];
    serviceConfig = {
      User = "apps";
      Group = "apps";
      RuntimeDirectory = "apps/${app}";
      RuntimeDirectoryMode = "0750";
      UMask = "0007";
      ExecStart = "${pkgs.socat}/bin/socat UNIX-LISTEN:/run/apps/${app}/app.sock,fork EXEC:${pkgs.writeShellScript "answer-${app}" ''
        read -r _ || true
        printf 'HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\napp=${app}\n'
      ''}";
    };
  };

  client = { pkgs, ... }: {
    virtualisation.vlans = [ 2 ];
    environment.systemPackages = [ pkgs.curl pkgs.netcat ];
  };
in
pkgs.testers.runNixOSTest {
  name = "staging-access";

  nodes = {
    box = { lib, pkgs, ... }: {
      imports = [
        self.nixosModules.base
        self.nixosModules.apps
        sops-nix.nixosModules.sops
      ];
      virtualisation.vlans = [ 1 ]; # eth1: the LAN
      virtualisation.interfaces.tailscale0 = { vlan = 2; assignIP = true; }; # stands in for the tailnet

      keisi.caddyEmail = "test@example.invalid";
      keisi.tailnetOnly.enable = true;
      services.tailscale.enable = lib.mkForce false; # no tailnet in a VM test

      services.keisi = {
        enable = true;
        env = "prod";
        wildcardDomain = domain;
        wildcardTls = "issuer internal";
        apps = [ "sharedgrove" "citadel" "purse" ];
        restrictedClients = {
          # forge: nodes are numbered by name (box 1, forge 2, lan 3, laptop 4)
          addresses = [ "192.168.2.2/32" "2001:db8:2::2/128" ];
          apps = [ "sharedgrove" "citadel" ];
        };
        mailpit = {
          enable = true;
          relayEnvironmentFile = "/etc/mailpit-relay.env";
          uiAuth.hashFile = "/etc/mailpit-ui-hash";
        };
      };
      # As the sops secret would be: Caddy's alone.
      environment.etc."mailpit-ui-hash" = { source = uiHash; mode = "0400"; user = "caddy"; group = "caddy"; };

      # The relay "upstream": a second Mailpit, so the test can see what the
      # first one relayed.
      environment.etc."mailpit-relay.env".text = ''
        MP_SMTP_RELAY_HOST=127.0.0.1
        MP_SMTP_RELAY_PORT=2525
        MP_SMTP_RELAY_AUTH=none
        MP_SMTP_RELAY_MATCHING='^(allowed@ok\.test|.*@team\.ok\.test)$'
      '';
      services.mailpit.instances.upstream = {
        listen = "127.0.0.1:8026";
        smtp = "127.0.0.1:2525";
      };
      systemd.services.mailpit-upstream.serviceConfig = {
        StateDirectory = lib.mkForce "mailpit-upstream";
        WorkingDirectory = lib.mkForce "%S/mailpit-upstream";
      };

      systemd.services.stub-sharedgrove = appStub "sharedgrove";
      systemd.services.stub-citadel = appStub "citadel";
      systemd.services.stub-purse = appStub "purse";

      environment.systemPackages = [ pkgs.curl pkgs.jq pkgs.python3 ];
      users.users.someone = { isNormalUser = true; };
    };

    forge = client; # 192.168.2.2
    laptop = client; # 192.168.2.4
    lan = { pkgs, ... }: {
      virtualisation.vlans = [ 1 ];
      environment.systemPackages = [ pkgs.curl pkgs.netcat ];
    };
  };

  testScript = ''
    import json

    import shlex

    D = "${domain}"
    PASSWORD = "${uiPassword}"
    OK = ("operator", PASSWORD)
    SOCK = "/run/keisi-mailpit/ui.sock"

    def get(node, name, path="/", method="GET", addr="192.168.2.1", auth=None, host=None):
        """HTTP status and body of https://<name>.D<path> from node, via the box's tailscale0."""
        creds = f"-u {shlex.quote(auth[0] + ':' + auth[1])} " if auth else ""
        hdr = f"-H {shlex.quote('Host: ' + host)} " if host else ""
        out = node.succeed(
            f"curl -sk -o /tmp/body -w '%{{http_code}}' -X {method} --max-time 10 {creds}{hdr}"
            f"--connect-to ::{addr}:443 https://{name}.{D}{path}; echo; cat /tmp/body"
        )
        code, _, body = out.partition("\n")
        return int(code), body

    def expect(node, name, want, path="/", method="GET", body=None, addr="192.168.2.1", auth=None, host=None):
        code, got = get(node, name, path, method, addr, auth, host)
        assert code == want, f"{node.name} {method} {name}{path} auth={auth and auth[0]}: got {code}, want {want}: {got!r}"
        if body is not None:
            assert body in got, f"{node.name} {name}{path}: {body!r} not in {got!r}"

    start_all()
    box.wait_for_unit("caddy.service")
    box.wait_for_unit("mailpit-keisi.service")
    box.wait_for_unit("mailpit-upstream.service")
    for app in ["sharedgrove", "citadel", "purse"]:
        box.wait_for_unit(f"stub-{app}.service")
    box.wait_for_unit("sshd.service")
    box.wait_for_open_port(443)
    box.wait_for_open_port(1025)
    for n in [forge, laptop, lan]:
        n.wait_for_unit("multi-user.target")

    with subtest("the box: firewall and flag directory"):
        rules = box.succeed("iptables -S nixos-fw")
        print(rules)
        assert "-i tailscale0 -p tcp -m tcp --dport 22 -j nixos-fw-accept" in rules
        assert "-i tailscale0 -p tcp -m tcp --dport 443 -j nixos-fw-accept" in rules
        assert "--dport 80 " not in rules, "port 80 must not be open"
        assert box.succeed("stat -c '%U %G %a' /var/lib/keisi-staging").strip() == "root root 755"
        # Mailpit's SMTP listens on loopback only, and its UI on no TCP port
        # at all: a unix socket only Mailpit, Caddy and root can open.
        box.succeed("ss -ltn | grep -q '127.0.0.1:1025 '")
        box.fail("ss -ltn | grep -E ':(1025) ' | grep -v 127.0.0.1")
        box.fail("ss -ltn | grep -E ':8025 '")
        box.fail("curl -s --max-time 5 http://127.0.0.1:8025/api/v1/messages")
        box.wait_for_file(SOCK)
        assert box.succeed(f"stat -c '%G %a' {SOCK}").strip() == "keisi-mailpit-ui 660"
        assert box.succeed("stat -c '%U %G %a' /run/keisi-mailpit").strip() == "root keisi-mailpit-ui 2770"
        assert box.succeed("getent group keisi-mailpit-ui | cut -d: -f4").strip() == "caddy"
        box.succeed(f"curl -sf --unix-socket {SOCK} http://localhost/api/v1/messages")  # root
        box.succeed(f"sudo -u caddy curl -sf --unix-socket {SOCK} http://localhost/api/v1/messages")
        for user in ["apps", "someone"]:
            box.fail(f"sudo -u {user} curl -s --max-time 5 --unix-socket {SOCK} http://localhost/api/v1/messages")
        assert box.succeed("stat -c '%U %a' /etc/mailpit-ui-hash").strip() == "caddy 400"
        # Caddy's admin API: not on TCP, and its socket is Caddy's alone, so
        # no app can load a config without the password gate
        box.fail("ss -ltn | grep -E ':2019 '")
        box.fail("curl -s --max-time 5 http://localhost:2019/config/")
        assert box.succeed("stat -c '%U %a' /run/caddy").strip() == "caddy 700"
        box.succeed("curl -sf --unix-socket /run/caddy/admin.sock http://localhost/config/ >/dev/null")  # root
        for user in ["apps", "someone"]:
            box.fail(f"sudo -u {user} curl -s --max-time 5 --unix-socket /run/caddy/admin.sock http://localhost/config/")
        # as an app runs (app@'s sandbox): no way in either
        box.fail("systemd-run --wait --pipe --quiet -p User=apps -p RestrictAddressFamilies='AF_INET AF_INET6 AF_UNIX' "
                 "${pkgs.curl}/bin/curl -sf --max-time 5 http://localhost:2019/config/")

    with subtest("the LAN reaches nothing"):
        lan.fail("nc -z -w 3 192.168.1.1 22")
        lan.fail("nc -z -w 3 192.168.1.1 443")
        lan.fail("nc -z -w 3 192.168.1.1 80")

    with subtest("the tailnet reaches 22 and 443 only"):
        laptop.succeed("nc -z -w 3 192.168.2.1 22")
        laptop.succeed("nc -z -w 3 192.168.2.1 443")
        laptop.fail("nc -z -w 3 192.168.2.1 80")
        laptop.fail("nc -z -w 3 192.168.2.1 1025")
        laptop.fail("nc -z -w 3 192.168.2.1 8025")
        laptop.fail("nc -z -w 3 192.168.2.1 8026")

    with subtest("labels: <app>.staging.keisi.test routes to <app>"):
        expect(laptop, "sharedgrove", 200, body="app=sharedgrove")
        expect(laptop, "citadel", 200, body="app=citadel")
        expect(laptop, "purse", 200, body="app=purse")

    with subtest("forge: staging apps and a read-only Mailpit, nothing else"):
        expect(forge, "sharedgrove", 200, body="app=sharedgrove")
        expect(forge, "citadel", 200, body="app=citadel")
        expect(forge, "purse", 403)
        expect(forge, "nosuchapp", 403)
        expect(forge, "mail", 200, path="/api/v1/messages")
        expect(forge, "mail", 403, path="/api/v1/send", method="POST")
        expect(forge, "mail", 403, path="/api/v1/messages", method="DELETE")
        expect(forge, "mail", 403, path="/api/v1/message/x/release", method="POST")
        expect(forge, "mail", 403, path="/api/events")  # no live event stream
        # The same over IPv6.
        expect(forge, "sharedgrove", 200, addr="[2001:db8:2::1]")
        expect(forge, "purse", 403, addr="[2001:db8:2::1]")
        expect(laptop, "purse", 200, addr="[2001:db8:2::1]")
        # Forge needs no password; with one it is still read-only.
        expect(forge, "mail", 200, path="/")
        expect(forge, "mail", 200, path="/api/v1/messages", auth=OK)
        expect(forge, "mail", 403, path="/api/v1/message/x/release", method="POST", auth=OK)
        expect(forge, "mail", 403, path="/api/v1/send", method="POST", auth=OK)
        expect(forge, "mail", 200, path="/api/v1/messages", addr="[2001:db8:2::1]")
        expect(forge, "mail", 403, path="/api/v1/message/x/release", method="POST", addr="[2001:db8:2::1]")

    with subtest("Mailpit UI: everyone but Forge needs the password"):
        for path, method in [("/", "GET"), ("/api/v1/messages", "GET"), ("/api/v1/info", "GET"),
                             ("/api/events", "GET"), ("/api/v1/messages", "DELETE"),
                             ("/api/v1/message/x/release", "POST"), ("/api/v1/send", "POST"),
                             ("/view/latest.html", "GET"), ("/proxy?url=x", "GET"), ("/%2e%2e/api/v1/messages", "GET")]:
            expect(laptop, "mail", 401, path=path, method=method)
            expect(laptop, "mail", 401, path=path, method=method, auth=("operator", "wrong"))
            expect(laptop, "mail", 401, path=path, method=method, auth=("admin", PASSWORD))
        # IPv6, and the host name spelt differently, the same
        expect(laptop, "mail", 401, path="/api/v1/messages", addr="[2001:db8:2::1]")
        expect(laptop, "mail", 401, path="/api/v1/messages", host=f"MAIL.{D.upper()}")
        expect(laptop, "mail", 401, path="/api/v1/messages", host=f"mail.{D}:443")
        # A different name in Host than in SNI is still the Mailpit host
        expect(laptop, "citadel", 401, path="/api/v1/messages", host=f"mail.{D}")
        # With it: everything, release and send included (a bad request,
        # not a refusal).
        expect(laptop, "mail", 200, path="/api/v1/messages", auth=OK)
        expect(laptop, "mail", 200, path="/api/v1/messages", auth=OK, addr="[2001:db8:2::1]")
        code, _ = get(laptop, "mail", "/api/v1/send", "POST", auth=OK)
        assert code not in (401, 403), code
        code, _ = get(laptop, "mail", "/api/v1/message/x/release", "POST", auth=OK)
        assert code not in (401, 403), code
        # The apps need no password, and get none of this.
        expect(laptop, "citadel", 200, body="app=citadel")

    with subtest("a Caddy reload (through its admin socket) keeps every gate"):
        box.succeed("systemctl reload caddy.service")
        expect(laptop, "mail", 401, path="/api/v1/messages")
        expect(laptop, "mail", 200, path="/api/v1/messages", auth=OK)
        expect(forge, "mail", 200, path="/api/v1/messages")
        expect(forge, "mail", 403, path="/api/v1/message/x/release", method="POST")
        expect(forge, "purse", 403)

    with subtest("prodcopy flag files: Forge is refused at once, no reload"):
        box.succeed("touch /var/lib/keisi-staging/prodcopy-sharedgrove")
        expect(forge, "sharedgrove", 403, body="production copy")
        expect(forge, "citadel", 200)
        expect(forge, "mail", 403, path="/api/v1/messages", body="production copy")
        expect(laptop, "sharedgrove", 200, body="app=sharedgrove")
        expect(laptop, "mail", 200, path="/api/v1/messages", auth=OK)
        expect(laptop, "mail", 401, path="/api/v1/messages")
        box.wait_for_file("/var/lib/keisi-staging/mailpit-tainted")
        # The purge refuses while a copy is loaded.
        box.fail("systemctl start keisi-mailpit-purge.service")
        box.succeed("rm /var/lib/keisi-staging/prodcopy-sharedgrove")
        expect(forge, "sharedgrove", 200)
        # Mailpit may still hold the copy's mail: refused until purged.
        expect(forge, "mail", 403, path="/api/v1/messages")
        box.succeed("systemctl start keisi-mailpit-purge.service")
        box.fail("test -e /var/lib/keisi-staging/mailpit-tainted")
        expect(forge, "mail", 200, path="/api/v1/messages")
        # A second copy taints it again (the taint unit was stopped by the purge).
        box.succeed("touch /var/lib/keisi-staging/prodcopy-citadel")
        expect(forge, "citadel", 403)
        expect(forge, "sharedgrove", 200)
        expect(forge, "mail", 403, path="/api/v1/messages")
        box.wait_for_file("/var/lib/keisi-staging/mailpit-tainted")
        box.succeed("rm /var/lib/keisi-staging/prodcopy-citadel")
        expect(forge, "mail", 403, path="/api/v1/messages")
        box.succeed("systemctl start keisi-mailpit-purge.service")
        expect(forge, "mail", 200, path="/api/v1/messages")

    with subtest("Mailpit: allowlisted recipients relayed, the rest held"):
        # No To header, so every envelope recipient shows up as Bcc and the
        # upstream copy shows exactly whom the relay sent it to.
        box.succeed(
            "python3 -c 'import smtplib; s = smtplib.SMTP(\"127.0.0.1\", 1025); "
            "s.sendmail(\"app@staging.test\", [\"allowed@ok.test\", \"someone@real.example\", \"x@team.ok.test\", \"allowed@okXtest\"], "
            "\"Subject: mixed\\r\\n\\r\\nbody\\r\\n\"); s.quit()'"
        )
        # Apps that insist on SMTP AUTH (Citadel) are accepted too.
        box.succeed(
            "python3 -c 'import smtplib; s = smtplib.SMTP(\"127.0.0.1\", 1025); s.login(\"any\", \"thing\"); "
            "s.sendmail(\"app@staging.test\", [\"nobody@real.example\"], \"Subject: held\\r\\n\\r\\nbody\\r\\n\"); s.quit()'"
        )
        # Both are kept in the staging inbox.
        box.wait_until_succeeds(f"curl -sf --unix-socket {SOCK} http://localhost/api/v1/messages | jq -e '.total == 2'", timeout=30)
        # Exactly one went upstream, to the two allowlisted recipients only.
        box.wait_until_succeeds("curl -sf http://127.0.0.1:8026/api/v1/messages | jq -e '.total == 1'", timeout=30)
        up = json.loads(box.succeed("curl -sf http://127.0.0.1:8026/api/v1/messages"))["messages"][0]
        print(up)
        assert up["Subject"] == "mixed", up
        sent = sorted(a["Address"] for a in (up.get("To") or []) + (up.get("Cc") or []) + (up.get("Bcc") or []))
        assert sent == ["allowed@ok.test", "x@team.ok.test"], sent

    with subtest("Mailpit: the relay env file may hold only MP_SMTP_RELAY_*"):
        guard = box.succeed(
            "systemctl show -p ExecStartPre --value mailpit-keisi | sed -n 's/.*path=\\([^ ;]*\\).*/\\1/p'"
        ).strip()
        assert guard, "no ExecStartPre guard on mailpit-keisi"
        box.succeed(f"env -i MP_SMTP_RELAY_HOST=x MP_SMTP_RELAY_MATCHING=y {guard}")
        box.fail(f"env -i MP_SMTP_RELAY_ALL=true {guard}")
        box.fail(f"env -i MP_SMTP_FORWARD_HOST=x {guard}")
        box.fail(f"env -i MP_SMTP_BIND_ADDR=0.0.0.0:1025 {guard}")
  '';
}
