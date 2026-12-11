{ pkgs, self, sops-nix }:

# NixOS VM test: a keisi-hub deploy (the `shiphub` user, keisi.shipHub) on a
# box with services.keisi.perAppUsers, through the real keisi-deploy.
#
#   nix build .#checks.x86_64-linux.keisi-ship-hub-per-app-users -L
#
# tests/keisi-ship-hub.nix covers the hub's checks and refusals with a stub
# keisi-deploy. This one covers what the stub cannot: that the hub's path
# (keisi-receive-hub → keisi-hub-deploy → keisi-ship-deploy) ends in the box's
# own keisi-deploy, the per-app-users one. The first release goes in through
# `ship` (the hub refuses `none`); the hub then replaces it, and keisi-deploy's
# pre-swap backup of the app's database is made as app-<app>, never as root;
# the app runs as app-<app> before and after.
#
# The app is a fake (Python): it records each start in its SQLite database
# and answers /healthz and /state on its socket.

let
  inherit (pkgs) lib;
  keys = import "${pkgs.path}/nixos/tests/ssh-keys.nix" pkgs;
  testsign = pkgs.callPackage ../pkgs/keisi-approve-testsign.nix { };

  # The same test-only keys as tests/keisi-ship-hub.nix (published there;
  # never used outside tests).
  hubKey = {
    private = pkgs.writeText "hub_key" ''
      -----BEGIN OPENSSH PRIVATE KEY-----
      b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
      QyNTUxOQAAACCTQHqjaR4o8f+HqBT8e93Mn7YpzHbvxA+OxCztJqbhkgAAAJhk+XWFZPl1
      hQAAAAtzc2gtZWQyNTUxOQAAACCTQHqjaR4o8f+HqBT8e93Mn7YpzHbvxA+OxCztJqbhkg
      AAAEDcEFm7bAx21zu3JFoEkzUHUtQKOCSvk4NoEsUbQXsqI5NAeqNpHijx/4eoFPx73cyf
      tinMdu/ED47ELO0mpuGSAAAADmtlaXNpLWh1Yi10ZXN0AQIDBAUGBw==
      -----END OPENSSH PRIVATE KEY-----
    '';
    public = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJNAeqNpHijx/4eoFPx73cyftinMdu/ED47ELO0mpuGS keisi-hub-test";
  };
  approval = {
    private = pkgs.writeText "approval_a" "keisi-testsign-v1 XTymnkmML0_c4FVJGBh4TdygjZgbYaKfZM2v4Yime74 dyaHLDqVABNTST4nKnwXM6vHJtpmtUXwbiQJgknNOhM\n";
    name = "yubikey-a";
    credentialId = "XTymnkmML0_c4FVJGBh4TdygjZgbYaKfZM2v4Yime74";
    publicKey = "BAudFiAtv-Mp7sIVn3bCtOL1sWLAwjs9ajtnxSUE-gp5uRk_RKj2PIuFrNIezRkH1sBqDBQYbBS4kglV5_Ng9oU";
  };
  rpId = "keisi-hub.test.ts.net";
  origin = "https://keisi-hub.test.ts.net";

  fakeApp = pkgs.writeScript "fake-app" ''
    #!${pkgs.python3}/bin/python3
    import http.server, json, os, pwd, socketserver, sqlite3

    con = sqlite3.connect(os.environ["APP_DB"], isolation_level=None)
    con.execute("CREATE TABLE IF NOT EXISTS boots(n INTEGER)")
    con.execute("INSERT INTO boots VALUES (1)")

    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            if self.path == "/healthz":
                body = b"ok"
            elif self.path == "/state":
                body = json.dumps({"user": pwd.getpwuid(os.getuid()).pw_name,
                                   "boots": con.execute("SELECT count(*) FROM boots").fetchone()[0]}).encode()
            else:
                self.send_response(404)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    class S(socketserver.UnixStreamServer):
        def get_request(self):
            req, _ = self.socket.accept()
            return req, ("local", 0)

    addr = os.environ["APP_ADDR"]
    if os.path.exists(addr):
        os.unlink(addr)
    S(addr, H).serve_forever()
  '';
in
pkgs.testers.runNixOSTest {
  name = "keisi-ship-hub-per-app-users";

  nodes.box = { ... }: {
    imports = [ self.nixosModules.base self.nixosModules.apps sops-nix.nixosModules.sops ];
    keisi.caddyEmail = "test@example.invalid";
    keisi.shipKeys = [ keys.snakeOilEd25519PublicKey ];
    keisi.shipHub = {
      keys = [ hubKey.public ];
      approvalKeys = [{ inherit (approval) name credentialId publicKey; }];
      inherit rpId origin;
    };
    services.keisi = {
      enable = true;
      perAppUsers = true;
      apps = [ "demo" "other" ];
    };
    environment.systemPackages = [ pkgs.sqlite ];
  };

  testScript = ''
    import json, re, shlex

    box.wait_for_unit("multi-user.target")
    box.wait_for_unit("sshd.service")
    box.succeed(
        "install -m600 ${hubKey.private} /root/hub_key",
        "install -m600 ${approval.private} /root/approval_a",
        "install -m600 ${keys.snakeOilEd25519PrivateKey} /root/ship_key",
    )
    OPTS = "-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o IdentitiesOnly=yes -o BatchMode=yes -o LogLevel=ERROR"
    COMMIT_A, COMMIT_B = "a" * 40, "b" * 40
    D = "/var/lib/apps/demo"

    def ssh(user, key, cmd, stdin="/dev/null"):
        return box.execute(f"ssh {OPTS} -T -i {key} -- {user}@localhost {shlex.quote(cmd)} <{stdin} 2>&1")

    def release(n):
        """A distinct release of the fake app (its own SHA-256): path, sha."""
        box.succeed(f"cp ${fakeApp} /root/demo{n}.bin && echo '# release {n}' >>/root/demo{n}.bin")
        return f"/root/demo{n}.bin", box.succeed(f"sha256sum </root/demo{n}.bin | cut -d' ' -f1").strip()

    def state():
        return json.loads(box.succeed("curl -sf --unix-socket /run/apps/demo/app.sock http://localhost/state"))

    def live():
        status, out = ssh("shiphub", "/root/hub_key", "live demo")
        assert status == 0, (status, out)
        return out.split()

    with subtest("first release through ship; the app runs as app-demo"):
        path, sha = release(1)
        status, out = ssh("ship", "/root/ship_key", f"demo {sha} {COMMIT_A} v2026.12.11 none", stdin=path)
        assert status == 0, (status, out)
        assert state() == {"user": "app-demo", "boots": 1}, state()
        assert live()[:3] == ["keisi-live", "demo", COMMIT_A], live()
        box.succeed(f"test ! -e {D}/backups || test -z \"$(ls -A {D}/backups)\"")

    with subtest("a hub deploy: approved, through the per-app-users keisi-deploy"):
        path, sha = release(2)
        status, out = ssh("shiphub", "/root/hub_key", "nonce demo")
        assert status == 0, (status, out)
        mt = re.fullmatch(r"keisi-nonce demo ([0-9a-f]{32})\n", out)
        assert mt, out
        nonce = mt.group(1)
        notafter = int(box.succeed("date +%s").strip()) + 600
        fields = f"demo {sha} {COMMIT_B} v2026.12.11.1 {COMMIT_A} {notafter} {nonce}"
        st = f"keisi-approve-v1 box {fields}"  # box: networking.hostName
        signed = box.succeed(f"${testsign}/bin/keisi-approve-testsign sign /root/approval_a {shlex.quote('${rpId}')} {shlex.quote('${origin}')} {shlex.quote(st)}").strip()
        status, out = ssh("shiphub", "/root/hub_key", f"approved {fields} {signed}", stdin=path)
        print(out)
        assert status == 0, (status, out)
        assert live()[:4] == ["keisi-live", "demo", COMMIT_B, "v2026.12.11.1"], live()
        assert box.succeed("sha256sum </opt/apps/demo/current | cut -d' ' -f1").strip() == sha
        assert state() == {"user": "app-demo", "boots": 2}, state()
        box.succeed("journalctl -t keisi-hub -o cat | grep -q 'yubikey-a'")

    with subtest("its pre-swap backup was made as app-demo"):
        backups = box.succeed(f"ls -A {D}/backups").split()
        assert len(backups) == 1 and re.fullmatch(r"demo-.*\.db", backups[0]), backups
        b = f"{D}/backups/{backups[0]}"
        assert box.succeed(f"stat -c %U:%G {D}/backups {b}").split() == ["app-demo:app-demo"] * 2
        # the database as it was before the swap: one start
        assert box.succeed(f"sqlite3 {b} 'SELECT count(*) FROM boots'").strip() == "1"
        # nothing of the app's directory is root's
        box.succeed(f"test -z \"$(find {D} -user root)\"")
        # and the other app was not touched
        box.succeed("test ! -e /var/lib/apps/other")
  '';
}
