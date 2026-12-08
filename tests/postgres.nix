{ pkgs, self, sops-nix }:

# NixOS VM test of services.keisi.postgres (modules/postgres.nix) and the
# pre-swap pg_dump in keisi-deploy, on keisi-home's shape: one PostgreSQL app
# beside a SQLite app on a tailnet-only box.
#
#   nix build .#checks.x86_64-linux.postgres -L
#
# The PostgreSQL app is a fake (Python + psycopg, which uses libpq, like
# the URL parsing in Go's pgx) installed by the real keisi-deploy. It
# connects with APP_DATABASE_URL, counts its boots in a table and serves
# /healthz and /state on its socket.
#
# Backups (postgres-backup.nix) are switched on with a bucket that cannot be
# reached: the test checks that the units are there and that the check
# FAILS, not that a backup reaches a bucket.

let
  keys = import "${pkgs.path}/nixos/tests/ssh-keys.nix" pkgs;

  python = pkgs.python3.withPackages (ps: [ ps.psycopg ]);

  fakeApp = pkgs.writeScript "kirkpatrick" ''
    #!${python}/bin/python3
    import http.server, json, os, socketserver
    import psycopg

    con = psycopg.connect(os.environ["APP_DATABASE_URL"], autocommit=True)
    con.execute("CREATE TABLE IF NOT EXISTS boots(at timestamptz DEFAULT now())")
    con.execute("INSERT INTO boots DEFAULT VALUES")

    def state():
        n = con.execute("SELECT count(*) FROM boots").fetchone()[0]
        who = con.execute("SELECT current_user, current_database()").fetchone()
        return {"boots": n, "user": who[0], "db": who[1],
                "sqlite_db_env": os.environ.get("APP_DB")}

    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            if self.path == "/healthz":
                con.execute("SELECT 1")
                code, body = 200, b"ok"
            elif self.path == "/state":
                code, body = 200, json.dumps(state(), sort_keys=True).encode()
            else:
                code, body = 404, b""
            self.send_response(code)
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
  name = "keisi-postgres";

  nodes.box = { lib, ... }: {
    imports = [
      self.nixosModules.base
      self.nixosModules.apps
      sops-nix.nixosModules.sops
    ];
    keisi.caddyEmail = "test@example.invalid";
    keisi.adminKeys = [ keys.snakeOilPublicKey ];
    keisi.tailnetOnly.enable = true;
    services.tailscale.enable = lib.mkForce false;
    services.keisi = {
      enable = true;
      env = "prod";
      wildcardDomain = "keisi.test";
      wildcardTls = "issuer internal";
      apps = [ "kirkpatrick" "other" ];
      postgres = {
        databases = [ "kirkpatrick" ];
        backup = {
          enable = true;
          s3.endpoint = "bucket.invalid";
          s3.bucket = "kirkpatrick-test";
          environmentFile = "/etc/keisi-test/pgbackrest.env";
        };
      };
    };
    environment.etc."keisi-test/pgbackrest.env" = {
      mode = "0400";
      text = ''
        PGBACKREST_REPO1_S3_KEY=test
        PGBACKREST_REPO1_S3_KEY_SECRET=test
        PGBACKREST_REPO1_CIPHER_PASS=test
      '';
    };
    environment.systemPackages = [ pkgs.iproute2 ];
    virtualisation.memorySize = 1536;
  };

  testScript = ''
    import json

    box.wait_for_unit("multi-user.target")
    box.wait_for_unit("postgresql.target")

    URL = "postgres:///kirkpatrick?host=/run/postgresql&user=kirkpatrick"

    def state():
        return json.loads(box.succeed("curl -sf --unix-socket /run/apps/kirkpatrick/app.sock http://localhost/state"))

    def deploy():
        box.succeed("sleep 1 && cp ${fakeApp} /root/kp.bin && keisi-deploy kirkpatrick /root/kp.bin 2>&1")

    with subtest("PostgreSQL has no TCP listener"):
        box.succeed("! ss -Htln | grep -q ':5432'")
        box.succeed("test -S /run/postgresql/.s.PGSQL.5432")

    with subtest("apps logs in as kirkpatrick, and only as kirkpatrick"):
        box.succeed(f"setpriv --reuid=apps --regid=apps --clear-groups psql -XAt '{URL}' -c 'SELECT 1'")
        box.fail("setpriv --reuid=apps --regid=apps --clear-groups psql -XAt 'postgres:///postgres?host=/run/postgresql&user=postgres' -c 'SELECT 1'")
        box.fail("setpriv --reuid=nobody --regid=nogroup --clear-groups psql -XAt '" + URL + "' -c 'SELECT 1'")
        su = box.succeed("runuser -u postgres -- psql -XAtc \"SELECT rolsuper FROM pg_roles WHERE rolname = 'kirkpatrick'\"").strip()
        assert su == "f", su

    with subtest("only the listed app gets APP_DATABASE_URL"):
        env = box.succeed("systemctl show -p Environment app@kirkpatrick")
        assert "APP_DATABASE_URL=" + URL in env, env
        env = box.succeed("systemctl show -p Environment app@other")
        assert "APP_DATABASE_URL" not in env, env

    with subtest("first deploy: the app boots on PostgreSQL"):
        deploy()
        s = state()
        assert s["boots"] == 1 and s["user"] == "kirkpatrick" and s["db"] == "kirkpatrick", s
        # The database exists before the first release (ensureDatabases), so
        # even the first deploy takes a (nearly empty) snapshot.
        dumps = box.succeed("ls /var/lib/apps/kirkpatrick/backups/").split()
        assert len(dumps) == 1 and dumps[0].endswith(".dump"), dumps

    with subtest("second deploy: a pre-swap pg_dump, owned by apps, 0600, readable by pg_restore"):
        deploy()
        assert state()["boots"] == 2, state()
        dumps = box.succeed("ls -1t /var/lib/apps/kirkpatrick/backups/").split()
        assert len(dumps) == 2 and all(x.endswith(".dump") for x in dumps), dumps
        box.succeed("! ls /var/lib/apps/kirkpatrick/backups/*.partial 2>/dev/null")
        d = "/var/lib/apps/kirkpatrick/backups/" + dumps[0]
        assert box.succeed(f"stat -c '%U %a' {d}").strip() == "apps 600"
        box.succeed(f"pg_restore --list {d} | grep -q 'TABLE public boots'")

    with subtest("keisi-deploy never writes the dump as root through the app's symlinks"):
        box.succeed("rm -rf /var/lib/apps/kirkpatrick/backups")
        box.succeed("mkdir -m 0700 /root/target && ln -s /root/target /var/lib/apps/kirkpatrick/backups")
        status, out = box.execute("cp ${fakeApp} /root/kp.bin && keisi-deploy kirkpatrick /root/kp.bin 2>&1")
        assert status == 0, out
        assert "WARNING pg_dump of kirkpatrick failed" in out, out
        box.succeed("test -z \"$(ls -A /root/target)\"")
        box.succeed("rm /var/lib/apps/kirkpatrick/backups")

    with subtest("prunes to KEEP_RELEASES dumps"):
        for _ in range(3):
            box.succeed("sleep 1 && cp ${fakeApp} /root/kp.bin && KEEP_RELEASES=2 keisi-deploy kirkpatrick /root/kp.bin")
        dumps = box.succeed("ls /var/lib/apps/kirkpatrick/backups/").split()
        assert len(dumps) == 2 and all(x.endswith(".dump") for x in dumps), dumps

    with subtest("backups: archiving goes through pgBackRest, and an unreachable bucket fails the check"):
        cmd = box.succeed("runuser -u postgres -- psql -XAtc 'SHOW archive_command'")
        assert "pgbackrest" in cmd and "archive-push" in cmd, cmd
        box.succeed("systemctl list-timers --all | grep -q keisi-pg-backup-check")
        box.succeed("systemctl list-timers --all | grep -q pgbackrest-default-full")
        box.fail("systemctl start keisi-pg-backup-check.service")
        box.succeed("systemctl start keisi-pg-dump.service")
        box.succeed("ls /var/backups/kirkpatrick/*/kirkpatrick.dump")
  '';
}
