{ pkgs, self, sops-nix, perAppUsers ? false }:

# NixOS VM test of services.keisi.postgres (modules/postgres.nix) and the
# pre-swap pg_dump in keisi-deploy, on keisi-home's shape: one PostgreSQL app
# beside a SQLite app on a tailnet-only box.
#
#   nix build .#checks.x86_64-linux.postgres -L
#   nix build .#checks.x86_64-linux.postgres-per-app-users -L
#
# The second is the same test with services.keisi.perAppUsers: the app (and
# keisi-deploy's pg_dump) log in as app-kirkpatrick, which the peer map lets
# be the role kirkpatrick and nothing else; another app's user is refused.
#
# The PostgreSQL app is a fake (Python + psycopg, which uses libpq, like
# the URL parsing in Go's pgx) installed by the real keisi-deploy. It
# connects with APP_DATABASE_URL, counts its boots in a table and serves
# /healthz and /state on its socket.
#
# Backups (postgres-backup.nix) go to a RustFS node over TLS, with the
# options production uses for Cloudflare R2: path-style URIs, region "auto",
# an aes-256-cbc repository. The test proves the first-boot path (stanza,
# first full backup, first dump), that archived WAL lands in the bucket
# encrypted, and that keisi-pg-backup-check passes when all is well and fails
# when the bucket is down or the newest backup is older than its limit.

let
  keys = import "${pkgs.path}/nixos/tests/ssh-keys.nix" pkgs;

  python = pkgs.python3.withPackages (ps: [ ps.psycopg ]);

  # The object store's TLS certificate, self-signed for the name `store`,
  # trusted by both nodes through the system bundle — the same file the
  # module hands pgBackRest as storage-ca-file. pgBackRest speaks only HTTPS
  # to S3. The file names are the ones RustFS looks for.
  tls = pkgs.runCommand "store-tls" { nativeBuildInputs = [ pkgs.openssl ]; } ''
    mkdir $out
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
      -days 36500 -subj /CN=store -addext subjectAltName=DNS:store \
      -keyout $out/rustfs_key.pem -out $out/rustfs_cert.pem
  '';

  s3User = "keisi-test";
  s3Secret = "keisi-test-secret";
  bucket = "kirkpatrick-test";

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
  name = if perAppUsers then "keisi-postgres-per-app-users" else "keisi-postgres";

  # RustFS as the bucket: the store services.keisi.rustfs runs, here on a
  # machine of its own (nixpkgs dropped MinIO, which this used to be).
  nodes.store = { ... }: {
    systemd.services.store = {
      wantedBy = [ "multi-user.target" ];
      after = [ "network.target" ];
      environment = {
        RUSTFS_ACCESS_KEY = s3User;
        RUSTFS_SECRET_KEY = s3Secret;
        # Signed for "auto", as R2 expects; the store checks the region.
        RUSTFS_REGION = "auto";
        RUSTFS_TLS_PATH = "${tls}";
        RUSTFS_CONSOLE_ENABLE = "false";
      };
      serviceConfig = {
        ExecStart = "${pkgs.rustfs}/bin/rustfs server --address :9000 /var/lib/store";
        StateDirectory = "store";
      };
    };
    security.pki.certificateFiles = [ "${tls}/rustfs_cert.pem" ];
    networking.firewall.allowedTCPPorts = [ 9000 ];
    environment.systemPackages = [ pkgs.curl ];
    virtualisation.memorySize = 1024;
  };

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
      inherit perAppUsers;
      env = "prod";
      wildcardDomain = "keisi.test";
      wildcardTls = "issuer internal";
      apps = [ "kirkpatrick" "other" ];
      postgres = {
        databases = [ "kirkpatrick" ];
        backup = {
          enable = true;
          # region and uriStyle stay at their defaults: "auto" and "path".
          s3.endpoint = "store";
          s3.bucket = bucket;
          environmentFile = "/etc/keisi-test/pgbackrest.env";
          # The smallest limit there is, so the test can outrun it.
          check.maxBackupAgeHours = 1;
        };
      };
    };
    # The store listens on 9000, not 443.
    services.pgbackrest.repos.s3.storage-port = 9000;
    # pgBackRest retries a refused connection for io-timeout (60 s) before
    # it gives up; the bucket-down case need not wait that long.
    services.pgbackrest.settings.io-timeout = 10;
    security.pki.certificateFiles = [ "${tls}/rustfs_cert.pem" ];
    # Who each pg_dump logged in as, for the test to read back.
    services.postgresql.settings.log_connections = true;
    environment.etc."keisi-test/pgbackrest.env" = {
      mode = "0400";
      text = ''
        PGBACKREST_REPO1_S3_KEY=${s3User}
        PGBACKREST_REPO1_S3_KEY_SECRET=${s3Secret}
        PGBACKREST_REPO1_CIPHER_PASS=correct-horse-battery-staple
      '';
    };
    environment.systemPackages = [ pkgs.iproute2 ];
    virtualisation.memorySize = 1536;
  };

  testScript = ''
    import json
    import re

    def s3(args, path):
        """One signed request to the store, from the store itself."""
        return store.succeed("curl -sS --fail-with-body --max-time 20 --aws-sigv4 aws:amz:auto:s3 "
                             f"--user '${s3User}:${s3Secret}' {args} 'https://store:9000/${bucket}{path}'")

    # The bucket exists before the box boots, as it does in production —
    # otherwise keisi-pg-stanza would spend its first minute retrying.
    store.wait_for_unit("store.service")
    store.wait_for_open_port(9000)
    store.wait_until_succeeds("curl -sS --fail-with-body --max-time 20 --aws-sigv4 aws:amz:auto:s3 "
                              "--user '${s3User}:${s3Secret}' -X PUT https://store:9000/${bucket}", timeout=60)

    box.wait_for_unit("multi-user.target")
    box.wait_for_unit("postgresql.target")

    URL = "postgres:///kirkpatrick?host=/run/postgresql&user=kirkpatrick"
    # The OS user kirkpatrick's app runs as, and another app's.
    def users() -> tuple[str, str | None]:
        return ${if perAppUsers then "\"app-kirkpatrick\", \"app-other\"" else "\"apps\", None"}
    APP_USER, OTHER_USER = users()

    def as_user(user, cmd):
        return f"setpriv --reuid={user} --regid={user} --clear-groups {cmd}"

    def state():
        return json.loads(box.succeed("curl -sf --unix-socket /run/apps/kirkpatrick/app.sock http://localhost/state"))

    def deploy():
        box.succeed("sleep 1 && cp ${fakeApp} /root/kp.bin && keisi-deploy kirkpatrick /root/kp.bin 2>&1")

    with subtest("PostgreSQL has no TCP listener"):
        box.succeed("! ss -Htln | grep -q ':5432'")
        box.succeed("test -S /run/postgresql/.s.PGSQL.5432")

    with subtest("the app's user logs in as kirkpatrick, and only as kirkpatrick"):
        box.succeed(as_user(APP_USER, f"psql -XAt '{URL}' -c 'SELECT 1'"))
        box.fail(as_user(APP_USER, "psql -XAt 'postgres:///postgres?host=/run/postgresql&user=postgres' -c 'SELECT 1'"))
        box.fail("setpriv --reuid=nobody --regid=nogroup --clear-groups psql -XAt '" + URL + "' -c 'SELECT 1'")
        if OTHER_USER:
            # Another app's user is not kirkpatrick, nor anyone else.
            box.fail(as_user(OTHER_USER, f"psql -XAt '{URL}' -c 'SELECT 1'"))
            box.fail(as_user(OTHER_USER, "psql -XAt 'postgres:///other?host=/run/postgresql&user=other' -c 'SELECT 1'"))
            box.fail("id apps")
            # Nor to any database but its own, as any role: its role
            # elsewhere is refused outright (no fall-through to same-name
            # peer login), and app-kirkpatrick is no role at all.
            for db in ["postgres", "template1", "other"]:
                for role in ["kirkpatrick", "postgres", "app-kirkpatrick", "other"]:
                    box.fail(as_user(APP_USER, f"psql -XAt 'postgres:///{db}?host=/run/postgresql&user={role}' -c 'SELECT 1'"))
        # pg_hba for the role: its own database by the map; with perAppUsers
        # nothing else at all.
        hba = box.succeed("runuser -u postgres -- psql -XAtc \"SELECT database[1], user_name[1], auth_method FROM pg_hba_file_rules WHERE 'kirkpatrick' = ANY(user_name) ORDER BY line_number\"")
        assert hba.split() == ["kirkpatrick|kirkpatrick|peer"] + (["all|kirkpatrick|reject"] if OTHER_USER else []), hba
        # The `keisi` map: the app's user as its role, and `postgres` as it,
        # which postgres-backup.nix adds (backup is on here) so the nightly
        # pg_dump logs in as the owning role rather than the superuser. The
        # box's other maps (pgBackRest's, nixpkgs' own) are not this test's.
        ident = box.succeed("runuser -u postgres -- psql -XAtc \"SELECT map_name, sys_name, pg_username FROM pg_ident_file_mappings WHERE map_name = 'keisi' ORDER BY 2, 3\"")
        assert ident.split() == [f"keisi|{APP_USER}|kirkpatrick", "keisi|postgres|kirkpatrick"], ident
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

    with subtest("second deploy: a pre-swap pg_dump, owned by the app's user, 0600, readable by pg_restore"):
        deploy()
        assert state()["boots"] == 2, state()
        dumps = box.succeed("ls -1t /var/lib/apps/kirkpatrick/backups/").split()
        assert len(dumps) == 2 and all(x.endswith(".dump") for x in dumps), dumps
        box.succeed("! ls /var/lib/apps/kirkpatrick/backups/*.partial 2>/dev/null")
        d = "/var/lib/apps/kirkpatrick/backups/" + dumps[0]
        assert box.succeed(f"stat -c '%U %a' {d}").strip() == f"{APP_USER} 600"
        box.succeed(f"pg_restore --list {d} | grep -q 'TABLE public boots'")

    def live():
        return (box.succeed("readlink /opt/apps/kirkpatrick/current"), box.succeed("ls /opt/apps/kirkpatrick/releases"),
                box.succeed("systemctl show -p MainPID --value app@kirkpatrick").strip())

    with subtest("keisi-deploy never writes the dump as root through the app's symlinks; with no dump it refuses"):
        box.succeed("rm -rf /var/lib/apps/kirkpatrick/backups")
        box.succeed("mkdir -m 0700 /root/target && ln -s /root/target /var/lib/apps/kirkpatrick/backups")
        before = live()
        status, out = box.execute("cp ${fakeApp} /root/kp.bin && keisi-deploy kirkpatrick /root/kp.bin 2>&1")
        assert status == 74 and "REFUSED, no backup: the pg_dump of kirkpatrick failed" in out, (status, out)
        assert live() == before and state()["boots"] == 2, (before, live())
        # One deploy past it, asked for by hand.
        box.succeed("keisi-deploy-without-backup kirkpatrick")
        status, out = box.execute("keisi-deploy kirkpatrick /root/kp.bin 2>&1")
        assert status == 0 and "WARNING the pg_dump of kirkpatrick failed" in out, (status, out)
        assert state()["boots"] == 3, state()
        box.succeed("test -z \"$(ls -A /root/target)\"")
        box.succeed("rm /var/lib/apps/kirkpatrick/backups")

    with subtest("PostgreSQL does not answer: refused, unless the app's SQLite database was just backed up"):
        # Its socket put aside: the running app keeps its connection.
        box.succeed("mv /run/postgresql/.s.PGSQL.5432 /run/postgresql/away")
        # `other` is not on PostgreSQL, but that cannot be told now.
        box.succeed("cp ${fakeApp} /root/other.bin")
        status, out = box.execute("keisi-deploy other /root/other.bin 2>&1")
        assert status == 74 and "REFUSED, no backup: PostgreSQL did not answer" in out, (status, out)
        box.succeed("test ! -e /opt/apps/other/current && test -z \"$(ls -A /opt/apps/other/releases)\"")
        # With a SQLite database of its own it gets past the backups. (It is
        # the PostgreSQL app, so it does not come up: 1.)
        user = OTHER_USER or "apps"
        box.succeed(f"install -d -o {user} -g {user} -m 0750 /var/lib/apps/other")
        box.succeed(as_user(user, "sqlite3 /var/lib/apps/other/other.db 'create table t(x)'"))
        status, out = box.execute("keisi-deploy other /root/other.bin 2>&1")
        assert status == 1 and "PostgreSQL did not answer; other's SQLite database is backed up" in out, (status, out)
        assert "current -> /opt/apps/other/releases/" in out, out
        box.succeed("ls /var/lib/apps/other/backups/other-*.db")
        box.succeed("systemctl stop app@other.service; rm -rf /opt/apps/other /var/lib/apps/other")
        box.succeed("mv /run/postgresql/away /run/postgresql/.s.PGSQL.5432")

    with subtest("prunes to KEEP_RELEASES dumps"):
        for _ in range(3):
            box.succeed("sleep 1 && cp ${fakeApp} /root/kp.bin && KEEP_RELEASES=2 keisi-deploy kirkpatrick /root/kp.bin")
        dumps = box.succeed("ls /var/lib/apps/kirkpatrick/backups/").split()
        assert len(dumps) == 2 and all(x.endswith(".dump") for x in dumps), dumps

    def pg_dump_logins():
        # log_connections: one "connection authorized" line per login, with
        # the role and the client's application_name.
        return box.succeed(
            "journalctl -u postgresql.service -o cat | grep 'connection authorized: user=.*application_name=pg_dump' || true"
        ).splitlines()

    def run_check():
        """Start the check once; return (passed, its PROBLEM lines)."""
        status, _ = box.execute("systemctl start keisi-pg-backup-check.service")
        inv = box.succeed("systemctl show -p InvocationID --value keisi-pg-backup-check.service").strip()
        out = box.succeed(f"journalctl _SYSTEMD_INVOCATION_ID={inv} -o cat")
        return status == 0, [l for l in out.splitlines() if l.startswith("PROBLEM:")]

    with subtest("pre-swap pg_dump logged in as the app's role, not the superuser"):
        logins = pg_dump_logins()
        assert logins and all("user=kirkpatrick database=kirkpatrick" in l for l in logins), logins

    with subtest("backups: archive_command and the timers are in place"):
        cmd = box.succeed("runuser -u postgres -- psql -XAtc 'SHOW archive_command'")
        assert "pgbackrest" in cmd and "archive-push" in cmd, cmd
        box.succeed("systemctl list-timers --all | grep -q keisi-pg-backup-check")
        box.succeed("systemctl list-timers --all | grep -q pgbackrest-default-full")
        box.succeed("systemctl list-timers --all | grep -q keisi-pg-dump")

    with subtest("first boot: stanza-create and a first full backup, encrypted, in the bucket"):
        box.wait_for_unit("keisi-pg-stanza.service")
        assert box.succeed("systemctl show -p Result --value keisi-pg-stanza.service").strip() == "success"
        info = json.loads(box.succeed("keisi-pgbackrest --output=json info"))[0]
        assert info["status"]["code"] == 0, info["status"]
        assert info["cipher"] == "aes-256-cbc", info
        assert [x["type"] for x in info["backup"]] == ["full"], info["backup"]
        # Path-style: the repository is under the bucket, on the one host.
        s3("-o /dev/null", "/pgbackrest/backup/default/backup.info")

    with subtest("first boot: keisi-pg-stanza starts the first nightly dump itself"):
        box.wait_until_succeeds("test -s /var/backups/kirkpatrick/*/kirkpatrick.dump", timeout=120)
        box.wait_until_succeeds("systemctl show -p ActiveState --value keisi-pg-dump.service | grep -qx inactive")
        assert box.succeed("systemctl show -p Result --value keisi-pg-dump.service").strip() == "success"
        # Started by the stanza unit — the timer has never fired.
        box.succeed("journalctl -u keisi-pg-stanza.service -o cat | grep -q 'starting keisi-pg-dump.service'")
        last = box.succeed("systemctl show -p LastTriggerUSec --value keisi-pg-dump.timer").strip()
        assert last in ("", "n/a", "0"), last
        box.succeed("runuser -u postgres -- pg_restore --list /var/backups/kirkpatrick/*/kirkpatrick.dump >/dev/null")
        assert box.succeed("stat -c '%U:%G %a' /var/backups/kirkpatrick").strip() == "postgres:postgres 750"

    with subtest("nightly pg_dump logs in as the database owner, not the superuser"):
        box.succeed("systemctl start keisi-pg-dump.service")
        logins = pg_dump_logins()
        assert logins and all("user=kirkpatrick database=kirkpatrick" in l for l in logins), logins
        box.succeed("runuser -u postgres -- pg_restore --list /var/backups/kirkpatrick/*/kirkpatrick.dump | grep -q 'TABLE public boots'")

    with subtest("WAL archive-push: a switched segment reaches the bucket, encrypted"):
        box.succeed("runuser -u postgres -- psql -XAtc 'CREATE TABLE wal_probe AS SELECT 1 AS x'")
        wal = box.succeed("runuser -u postgres -- psql -XAtc 'SELECT pg_walfile_name(pg_switch_wal())'").strip()
        box.wait_until_succeeds(
            "runuser -u postgres -- psql -XAtc 'SELECT last_archived_wal FROM pg_stat_archiver' | grep -qx " + wal,
            timeout=60,
        )
        failed = box.succeed("runuser -u postgres -- psql -XAtc 'SELECT failed_count FROM pg_stat_archiver'").strip()
        assert failed == "0", failed
        listing = s3("", "?list-type=2&prefix=pgbackrest/archive/")
        assert "<IsTruncated>true" not in listing, listing
        objects = [k for k in re.findall("<Key>([^<]+)</Key>", listing) if k.rsplit("/", 1)[1].startswith(wal + "-")]
        assert len(objects) == 1, (objects, listing)
        # pgBackRest's cipher is OpenSSL's: the object starts "Salted__", not
        # with zstd's magic or anything readable.
        s3("-o /tmp/wal.enc", "/" + objects[0])
        magic = store.succeed("head -c 8 /tmp/wal.enc")
        assert magic == "Salted__", repr(magic)
        # And pgBackRest's own end-to-end check: archive-push + find it again.
        box.succeed("keisi-pgbackrest check")

    with subtest("the check PASSES when everything is healthy"):
        ok, problems = run_check()
        assert ok and not problems, problems

    with subtest("the check FAILS when the bucket is down"):
        store.systemctl("stop store.service")
        ok, problems = run_check()
        assert not ok and any("pgBackRest" in p or "pgbackrest" in p for p in problems), problems
        store.systemctl("start store.service")
        store.wait_for_open_port(9000)
        box.wait_until_succeeds("systemctl start keisi-pg-backup-check.service", timeout=120)

    with subtest("the check FAILS, for that reason alone, once the newest backup is older than its limit"):
        # No backup or dump may run while the clocks move.
        box.succeed("systemctl stop keisi-pg-backup-check.timer keisi-pg-dump.timer "
                    "pgbackrest-default-full.timer pgbackrest-default-diff.timer")
        # Both clocks move together, or the store refuses the skewed signatures.
        for m in (box, store):
            m.succeed("systemctl stop systemd-timesyncd.service || true")
            m.succeed("date -s @$(( $(date +%s) + 2 * 3600 + 120 ))")
        ok, problems = run_check()
        assert not ok, problems
        assert len(problems) == 1 and "newest pgBackRest backup is 2h old (limit 1h)" in problems[0], problems
  '';
}
