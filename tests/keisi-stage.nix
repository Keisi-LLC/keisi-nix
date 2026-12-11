{ pkgs, self, sops-nix, perAppUsers ? false }:

# NixOS VM test of keisi.stagingCopy (modules/staging-copy.nix):
# keisi-stage-load, keisi-stage-reset and the expiry timer.
#
#   nix build .#checks.x86_64-linux.keisi-stage -L
#   nix build .#checks.x86_64-linux.keisi-stage-per-app-users -L
#
# The second is the same test with services.keisi.perAppUsers: the app runs
# as app-demo, and so do keisi-stage's own steps and the sandboxed scrub,
# which then also sees no other user's processes.
#
# The app is a fake (Python) installed by the real keisi-deploy. It serves
# /healthz and /state (which database it is on: its meta name and how many
# people, tokens and outbox rows it holds) on its socket, and implements
# `staging-seed` and `staging-scrub` as the contract says: refuse unless
# APP_STAGING=1, migrate (which needs DEMO_SETTING from the app's env file),
# delete tokens and outbox, record how it was run, and print
# `staging-scrub: ok` last. Files under /etc/keisi-test make it misbehave.
# The client side (tools/keisi-stage-copy) is tested in keisi-infra.

let
  keys = import "${pkgs.path}/nixos/tests/ssh-keys.nix" pkgs;

  fakeSource = ''
    #!${pkgs.python3}/bin/python3
    import http.server, json, os, socketserver, sqlite3, sys, time

    CTL = "/etc/keisi-test"
    MARKER = "/var/lib/keisi-staging/prodcopy-demo"

    def ctl(name):
        try:
            with open(os.path.join(CTL, name)) as f:
                return f.read().strip()
        except FileNotFoundError:
            return None

    SCHEMA = """
      CREATE TABLE IF NOT EXISTS meta(name TEXT);
      CREATE TABLE IF NOT EXISTS people(name TEXT);
      CREATE TABLE IF NOT EXISTS tokens(t TEXT);
      CREATE TABLE IF NOT EXISTS outbox(m TEXT);
    """

    def scrub(path):
        # (a) refuse unless APP_STAGING=1. "ignore-app-staging" makes it
        # behave as if it were not set, exiting with that status.
        refuse_rc = ctl("ignore-app-staging")
        staging = "" if refuse_rc is not None else os.environ.get("APP_STAGING", "")
        if staging != "1":
            print("demo: staging-scrub: refusing, APP_STAGING is not 1", file=sys.stderr)
            sys.exit(int(refuse_rc or 3))
        if ctl("scrub-fail"):
            print("demo: staging-scrub failed (test)", file=sys.stderr)
            sys.exit(1)
        # (b) migrate first, which needs the app's configuration
        setting = os.environ.get("DEMO_SETTING")
        if not setting:
            print("demo: staging-scrub: migrations need DEMO_SETTING", file=sys.stderr)
            sys.exit(4)
        con = sqlite3.connect(path)
        con.execute("CREATE TABLE IF NOT EXISTS migrated(setting TEXT)")
        con.execute("INSERT INTO migrated VALUES (?)", (setting,))
        con.execute("DELETE FROM tokens")
        con.execute("DELETE FROM outbox")
        unit = "/run/systemd/system/app@demo.service"
        masked = os.path.islink(unit) and os.readlink(unit) == "/dev/null"
        hidden = ",".join(d for d in ["/var/lib/apps", "/run/apps", "/etc/apps"] if not os.access(d, os.R_OK))
        # how many processes of other users it can see in /proc
        others = 0
        for p in os.listdir("/proc"):
            try:
                others += p.isdigit() and os.stat("/proc/" + p).st_uid != os.getuid()
            except OSError:
                pass
        con.execute("CREATE TABLE IF NOT EXISTS scrubbed(uid INTEGER, nets TEXT, staging TEXT, env TEXT, db TEXT, path TEXT, masked INTEGER, marker INTEGER, hidden TEXT, others INTEGER)")
        con.execute("INSERT INTO scrubbed VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", (
            os.getuid(), ",".join(sorted(os.listdir("/sys/class/net"))),
            staging, os.environ.get("APP_ENV", ""), os.environ.get("APP_DB", ""), path,
            int(masked), int(os.path.exists(MARKER)), hidden, others))
        con.commit()
        con.close()
        # "scrub-linger": leave a process behind, in a session of its own,
        # that could change w/ after the scrub has said it is done.
        if ctl("scrub-linger"):
            r, w = os.pipe()
            if os.fork() == 0:
                os.setsid()
                print("demo: lingering", file=sys.stderr, flush=True)
                os.write(w, b"x")
                time.sleep(300)
                os._exit(0)
            os.read(r, 1)
        plant_symlink(path, "scrub-symlink")
        # (c) the acknowledgement, last on stdout; "scrub-ack" breaks it
        ack = ctl("scrub-ack")
        print("demo: scrubbed")
        if ack is None:
            print("staging-scrub: ok")
        elif ack == "not-last":
            print("staging-scrub: ok")
            print("demo: one more thing")
        elif ack == "stderr":
            print("staging-scrub: ok", file=sys.stderr)
        elif ack == "trailing-space":
            print("staging-scrub: ok ")
        elif ack == "nul":
            print("staging-scrub: ok\0")
        elif ack == "huge":
            sys.stdout.write("x" * (2 * 1024 * 1024) + "\n")
            print("staging-scrub: ok")
        # "none": no acknowledgement at all

    def plant_symlink(path, name):
        # "scrub-symlink" / "seed-symlink" <rel>: move the database to <rel>
        # under its own directory and leave at its path a symlink to
        # /proc/self/cwd/<rel>. In the sandbox (working directory: that
        # directory) it is the database; to root (working directory /) it is
        # /<rel>.
        rel = ctl(name)
        if rel:
            d = os.path.dirname(path)
            os.makedirs(os.path.join(d, os.path.dirname(rel)), exist_ok=True)
            os.rename(path, os.path.join(d, rel))
            os.symlink("/proc/self/cwd/" + rel, path)

    def seed(path):
        if os.path.exists(path):
            print("demo: staging-seed: %s exists" % path, file=sys.stderr)
            sys.exit(1)
        if ctl("seed-fail"):
            sys.exit(1)
        con = sqlite3.connect(path)
        con.executescript(SCHEMA + "INSERT INTO meta VALUES ('seed'); INSERT INTO people VALUES ('Test Person');")
        con.commit()
        con.close()
        plant_symlink(path, "seed-symlink")

    def serve():
        con = sqlite3.connect(os.environ["APP_DB"], check_same_thread=False)
        con.executescript(SCHEMA)
        con.commit()

        def state():
            row = con.execute("SELECT name FROM meta LIMIT 1").fetchone()
            n = lambda t: con.execute("SELECT count(*) FROM " + t).fetchone()[0]
            return {"db": row[0] if row else None, "people": n("people"),
                    "tokens": n("tokens"), "outbox": n("outbox")}

        print("demo: booted on " + json.dumps(dict(state(), marker=os.path.exists(MARKER)), sort_keys=True), flush=True)

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                s = state()
                if self.path == "/healthz":
                    bad = ctl("unhealthy-on")
                    code = 500 if bad is not None and bad == s["db"] else 200
                    body = b"ok"
                elif self.path == "/state":
                    code, body = 200, json.dumps(s, sort_keys=True).encode()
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

    args = sys.argv[1:]
    old = ctl("no-subcommands")
    if args and old == "hang":
        # An old binary that ignores its arguments and runs as a server.
        time.sleep(3600)
    elif args and old == "usage":
        print("usage: demo", file=sys.stderr)
        sys.exit(2)
    elif len(args) == 2 and args[0] == "staging-scrub":
        scrub(args[1])
    elif len(args) == 2 and args[0] == "staging-seed":
        seed(args[1])
    elif not args:
        serve()
    else:
        sys.exit(@unknownExit@)
  '';

  fakeApp = pkgs.writeScript "demo" (builtins.replaceStrings [ "@unknownExit@" ] [ "2" ] fakeSource);
  # An older release: no staging-scrub or staging-seed, ignores what it does
  # not know and exits 0.
  oldApp = pkgs.writeScript "demo-old" (builtins.replaceStrings
    [ "@unknownExit@" "staging-scrub" "staging-seed" ] [ "0" "old-scrub" "old-seed" ]
    fakeSource);
in
pkgs.testers.runNixOSTest {
  name = if perAppUsers then "keisi-stage-per-app-users" else "keisi-stage";

  nodes.box = { lib, ... }: {
    imports = [
      self.nixosModules.base
      self.nixosModules.apps
      sops-nix.nixosModules.sops
    ];
    keisi.caddyEmail = "test@example.invalid";
    keisi.adminKeys = [ keys.snakeOilPublicKey ];
    # keisi-home's shape (README "A tailnet-only staging box"), with Caddy's
    # internal CA and no tailnet. The box's own loopback addresses are the
    # restricted client ("Forge"), so the test can check that Caddy refuses
    # it the app exactly while keisi-stage-load's marker exists.
    keisi.tailnetOnly.enable = true;
    services.tailscale.enable = lib.mkForce false;
    services.keisi = {
      enable = true;
      inherit perAppUsers;
      env = "prod";
      wildcardDomain = "staging.keisi.test";
      wildcardTls = "issuer internal";
      apps = [ "demo" "other" ];
      restrictedClients = {
        addresses = [ "127.0.0.1/32" "::1/128" ];
        apps = [ "demo" ];
      };
    };
    keisi.stagingCopy = {
      enable = true;
      apps = [ "demo" ];
      scrubTimeoutSec = 20; # so "a binary that hangs" is cheap to test
      maxBytes = 262144; # so "too large" is cheap to test
    };
    # The ship user, so its per-app deploy lock is there to be taken.
    keisi.shipKeys = [ keys.snakeOilEd25519PublicKey ];
    environment.systemPackages = [ pkgs.python3 ];
    virtualisation.memorySize = 1536;
    # The expiry test moves the clock on by days; keep other timers quiet.
    nix.gc.automatic = lib.mkForce false;
  };

  testScript = ''
    import json, re, shlex
    from datetime import datetime

    box.wait_for_unit("multi-user.target")
    box.wait_for_unit("sshd.service")
    box.succeed("install -m600 ${keys.snakeOilPrivateKey} /root/admin_key")
    OPTS = "-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o IdentitiesOnly=yes -o BatchMode=yes -o LogLevel=ERROR"

    MARKER = "/var/lib/keisi-staging/prodcopy-demo"
    DATA = "/var/lib/apps/demo"
    # The user the app, and keisi-stage's work on its data, run as.
    APP_USER = "${if perAppUsers then "app-demo" else "apps"}"
    APP_UID = box.succeed(f"id -u {APP_USER}").strip()

    def state():
        return json.loads(box.succeed("curl -sf --unix-socket /run/apps/demo/app.sock http://localhost/state"))

    def load(path, sha=None, via_ssh=False):
        if sha is None:
            sha = box.succeed(f"sha256sum <{path} | cut -d' ' -f1").strip()
        if via_ssh:
            # exactly what tools/keisi-stage-copy (keisi-infra) sends
            remote = f"/run/wrappers/bin/sudo -n /run/current-system/sw/bin/keisi-stage-load demo {sha}"
            cmd = f"ssh {OPTS} -T -i /root/admin_key deploy@localhost {shlex.quote(remote)} <{path} 2>&1"
        else:
            cmd = f"keisi-stage-load demo {sha} <{path} 2>&1"
        return box.execute(cmd)

    def make_db(path, name, tokens=True):
        sql = (f"CREATE TABLE meta(name TEXT); INSERT INTO meta VALUES('{name}');"
               "CREATE TABLE people(name TEXT); INSERT INTO people VALUES('Ada'),('Grace');"
               "CREATE TABLE tokens(t TEXT); CREATE TABLE outbox(m TEXT);")
        if tokens:
            sql += (f"INSERT INTO tokens VALUES('SECRET-TOKEN-{name}');"
                    f"INSERT INTO outbox VALUES('PENDING-MAIL-{name}');")
        box.succeed(f"rm -f {path} && sqlite3 {path} {shlex.quote(sql)}")

    def marker():
        return box.succeed(f"cat {MARKER}")

    def via_caddy():
        """What the restricted client ("Forge") gets for demo through Caddy: (status, body)."""
        out = box.succeed(
            "curl -sk -o /tmp/body -w '%{http_code}' --max-time 10 "
            "--resolve demo.staging.keisi.test:443:127.0.0.1 https://demo.staging.keisi.test/state; echo; cat /tmp/body"
        )
        code, _, body = out.partition("\n")
        return int(code), body

    def no_leftovers():
        box.succeed("! ls -d /var/lib/keisi-stage/load-* /var/lib/keisi-stage/reset-* 2>/dev/null")
        box.succeed(f"! ls -d {DATA}/.stage-incoming.* 2>/dev/null")
        box.succeed("! test -e /run/systemd/system/app@demo.service")

    def nowhere_in_data(text):
        box.succeed(f"! grep -r -a -l -F {shlex.quote(text)} {DATA}")

    def boots():
        log = box.succeed("journalctl -u app@demo -o cat")
        return [json.loads(l[len("demo: booted on "):]) for l in log.splitlines() if l.startswith("demo: booted on ")]

    def never_booted_on(name):
        assert all(b["db"] != name for b in boots()), boots()

    def never_booted_unscrubbed():
        assert all(b["tokens"] == 0 and b["outbox"] == 0 for b in boots()), boots()
        # and never on a production copy without its marker
        assert all(b["marker"] for b in boots() if (b["db"] or "").startswith("prodcopy")), boots()

    def deploy(binary):
        box.succeed(f"sleep 1 && cp {binary} /root/demo.bin && keisi-deploy demo /root/demo.bin")

    def ctl(name, value=None):
        if value is None:
            box.succeed(f"rm -f /etc/keisi-test/{name}")
        else:
            box.succeed(f"echo {value} >/etc/keisi-test/{name}")

    box.succeed("mkdir -p /etc/keisi-test")
    ENV_FILE = "APP_STAGING=1\nDEMO_SETTING=from-env-file\n"
    def env_file(text):
        box.succeed(f"install -m 0400 /dev/null /etc/apps/demo.env && printf %s {shlex.quote(text)} >/etc/apps/demo.env")
    env_file(ENV_FILE)

    with subtest("set up: the fake app, deployed by keisi-deploy, then reset to its seed"):
        deploy("${fakeApp}")
        box.succeed("keisi-stage-reset demo")
        assert state() == {"db": "seed", "people": 1, "tokens": 0, "outbox": 0}, state()
        box.succeed(f"test ! -e {MARKER}")
        box.succeed("systemctl is-active keisi-stage-expire.timer")
        box.wait_for_unit("caddy.service")
        box.wait_until_succeeds("curl -sk -o /dev/null --max-time 5 --resolve demo.staging.keisi.test:443:127.0.0.1 https://demo.staging.keisi.test/state")
        code, body = via_caddy()
        assert code == 200 and '"db": "seed"' in body, (code, body)

    make_db("/root/p1.db", "prodcopy-1")

    with subtest("refused before anything is read or changed"):
        sha = box.succeed("sha256sum </root/p1.db | cut -d' ' -f1").strip()
        for args, why in [
            ("", "usage"),
            ("demo", "usage"),
            (f"other {sha}", "not a staging app"),
            (f"nope {sha}", "not a staging app"),
            (f"'demo;id' {sha}", "bad app name"),
            (f"demo {sha.upper()}", "bad sha256"),
            (f"demo {sha} extra", "usage"),
        ]:
            status, out = box.execute(f"keisi-stage-load {args} </root/p1.db 2>&1")
            assert status == 2 and why in out, (args, status, out)
        status, out = box.execute(f"sudo -u nobody ${"$"}(readlink -f /run/current-system/sw/bin/keisi-stage-load) demo {sha} </root/p1.db 2>&1")
        assert status == 2 and "run as root" in out, (status, out)
        # an app not flagged APP_STAGING=1
        box.succeed("mv /etc/apps/demo.env /root/demo.env")
        status, out = load("/root/p1.db")
        assert status == 2 and "not flagged APP_STAGING=1" in out, (status, out)
        status, out = box.execute("keisi-stage-reset demo 2>&1")
        assert status == 2 and "not flagged APP_STAGING=1" in out, (status, out)
        box.succeed("mv /root/demo.env /etc/apps/demo.env")
        # any APP_STAGING line in the env file that systemd could read as
        # something other than 1 (it wins over the unit), or a continued line
        for extra in ["APP_STAGING=0\n", " APP_STAGING = 0\n", "APP_STAGING=\n", "X=a \\\n"]:
            env_file(ENV_FILE + extra)
            status, out = load("/root/p1.db")
            assert status == 2 and "not flagged APP_STAGING=1" in out, (extra, status, out)
        env_file(ENV_FILE)
        # without the marker directory Caddy cannot be refusing Forge
        box.succeed("mv /var/lib/keisi-staging /root/keisi-staging")
        status, out = load("/root/p1.db")
        assert status == 2 and "/var/lib/keisi-staging is missing" in out, (status, out)
        box.succeed("mv /root/keisi-staging /var/lib/keisi-staging")
        assert state()["db"] == "seed", state()
        box.succeed(f"test ! -e {MARKER}")
        no_leftovers()

    with subtest("happy path: over ssh as deploy, with sudo"):
        # leftovers of a load that was killed are cleared first
        box.succeed("install -d -m 0700 /var/lib/keisi-stage/load-demo.killed/w")
        box.succeed(f"sudo -u {APP_USER} touch {DATA}/.stage-incoming.killed")
        status, out = load("/root/p1.db", via_ssh=True)
        assert status == 0, (status, out)
        assert "upload verified" in out and "healthy on the production copy" in out, out
        assert re.search(r"it expires \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ ", out), out
        assert state() == {"db": "prodcopy-1", "people": 2, "tokens": 0, "outbox": 0}, state()
        m = dict(l.split("=", 1) for l in marker().splitlines())
        assert set(m) == {"loaded", "expires"}, m
        loaded = datetime.strptime(m["loaded"], "%Y-%m-%dT%H:%M:%SZ")
        expires = datetime.strptime(m["expires"], "%Y-%m-%dT%H:%M:%SZ")
        assert (expires - loaded).total_seconds() == 3 * 86400, m
        assert box.succeed(f"stat -c '%U %a' {MARKER}").strip() == "root 644"
        # scrubbed as APP_USER, with no network but loopback, APP_STAGING=1,
        # the app's APP_ENV, APP_DB pointing at the copy, the app masked and
        # the marker already there, the copy still in the root-only
        # directory (bound in, not under /var/lib/apps), the other apps'
        # data, sockets and env files out of sight
        row = box.succeed(f"sqlite3 -separator ' ' {DATA}/demo.db 'SELECT uid, nets, staging, env, db, path, masked, marker, hidden FROM scrubbed'").strip()
        assert row == f"{APP_UID} lo 1 prod /tmp/keisi-stage/demo.db /tmp/keisi-stage/demo.db 1 1 /var/lib/apps,/run/apps,/etc/apps", row
        # perAppUsers: ProtectProc=invisible, so not one process of another user
        others = int(box.succeed(f"sqlite3 {DATA}/demo.db 'SELECT others FROM scrubbed'").strip())
        assert (others == 0) if APP_USER != "apps" else (others > 0), others
        # migrated first, with the setting from /etc/apps/demo.env (read by
        # systemd, not by the scrub, which cannot see /etc/apps)
        assert box.succeed(f"sqlite3 {DATA}/demo.db 'SELECT setting FROM migrated'").strip() == "from-env-file"
        assert "staging-scrub stdout: demo: scrubbed" in out, out
        # the env file's values are not in anything systemd shows
        nowhere = box.succeed("journalctl -o cat --no-pager | grep -c from-env-file || true").strip()
        assert nowhere == "0", nowhere
        # the deleted rows are not left behind in free pages
        nowhere_in_data("SECRET-TOKEN-prodcopy-1")
        nowhere_in_data("PENDING-MAIL-prodcopy-1")
        never_booted_unscrubbed()
        # the previous (seed) database is kept aside
        assert box.succeed(f"sqlite3 {DATA}/stage-previous/demo.db 'SELECT name FROM meta'").strip() == "seed"
        assert box.succeed(f"stat -c %U {DATA}/demo.db").strip() == APP_USER
        # Caddy (services.keisi.restrictedClients) refuses Forge the copy
        code, body = via_caddy()
        assert code == 403 and "production copy" in body, (code, body)
        no_leftovers()

    m1 = marker()

    with subtest("a bad hash: nothing changes"):
        make_db("/root/p2.db", "prodcopy-2")
        status, out = load("/root/p2.db", sha="0" * 64)
        assert status == 97 and "does not match SHA-256" in out, (status, out)
        box.succeed("cp /root/p2.db /root/p2-cut.db && truncate -s 4096 /root/p2-cut.db")
        sha2 = box.succeed("sha256sum </root/p2.db | cut -d' ' -f1").strip()
        status, out = load("/root/p2-cut.db", sha=sha2)
        assert status == 97, (status, out)
        status, out = box.execute(f"keisi-stage-load demo {sha2} </dev/null 2>&1")
        assert status == 97 and "the upload is empty" in out, (status, out)
        assert state()["db"] == "prodcopy-1", state()
        assert marker() == m1
        nowhere_in_data("prodcopy-2")
        no_leftovers()

    with subtest("too large: nothing changes"):
        box.succeed("head -c 300000 /dev/urandom >/root/big.db")
        status, out = load("/root/big.db")
        assert status == 97 and "larger than 262144 bytes" in out, (status, out)
        assert state()["db"] == "prodcopy-1", state()
        assert marker() == m1
        no_leftovers()

    with subtest("one load or reset at a time, and none during a keisi-ship deploy"):
        for lock in ["/var/lib/keisi-stage/demo.lock", "/var/lib/keisi-ship/demo.lock"]:
            box.succeed(f"systemd-run --collect --unit=hold-lock flock {lock} ${pkgs.coreutils}/bin/sleep 600")
            box.wait_until_succeeds(f"! flock -n {lock} true")
            status, out = load("/root/p2.db")
            assert status == 75 and "under way" in out, (lock, status, out)
            status, out = box.execute("keisi-stage-reset demo 2>&1")
            assert status == 75, (lock, status, out)
            box.succeed("systemctl stop hold-lock")
        assert state()["db"] == "prodcopy-1", state()
        assert marker() == m1
        no_leftovers()

    with subtest("a failed integrity check: nothing changes"):
        bad_sql = ("CREATE TABLE meta(name TEXT); INSERT INTO meta VALUES('prodcopy-bad');"
                   "CREATE TABLE big(x); CREATE INDEX bx ON big(x);"
                   "WITH RECURSIVE c(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM c WHERE i<1500)"
                   " INSERT INTO big SELECT hex(randomblob(20)) FROM c;")
        box.succeed(f"sqlite3 /root/bad.db {shlex.quote(bad_sql)}")
        # scribble over a few pages in the middle of the file
        box.succeed("dd if=/dev/urandom of=/root/bad.db bs=4096 seek=20 count=4 conv=notrunc")
        status, out = load("/root/bad.db")
        assert status == 97 and "integrity_check" in out, (status, out)
        box.succeed("head -c 100000 /dev/urandom >/root/junk.db")
        status, out = load("/root/junk.db")
        assert status == 97, (status, out)
        assert state()["db"] == "prodcopy-1", state()
        assert marker() == m1
        nowhere_in_data("prodcopy-bad")
        no_leftovers()

    with subtest("a failed scrub: the app never starts on the copy"):
        ctl("scrub-fail", "1")
        status, out = load("/root/p2.db")
        assert status == 1 and "staging-scrub failed" in out, (status, out)
        assert "running on its previous database" in out, out
        assert state()["db"] == "prodcopy-1", state()
        never_booted_on("prodcopy-2")
        nowhere_in_data("prodcopy-2")
        # an earlier copy is still loaded: its marker stays as it was
        assert marker() == m1
        no_leftovers()
        ctl("scrub-fail")

    with subtest("a scrub that does not acknowledge: the app never starts on the copy"):
        for ack in ["none", "not-last", "stderr", "trailing-space", "nul", "huge"]:
            ctl("scrub-ack", ack)
            status, out = load("/root/p2.db")
            # "huge": its stdout is cut at 1 MiB, so the scrub dies of
            # SIGPIPE or the ack is not last; either way, not loaded
            assert status == 1 and ("did not acknowledge a scrub" in out or (ack == "huge" and "exited with status" in out)), (ack, status, out)
            assert "running on its previous database" in out, (ack, out)
            assert state()["db"] == "prodcopy-1", state()
            never_booted_on("prodcopy-2")
            nowhere_in_data("prodcopy-2")
            assert marker() == m1
            no_leftovers()
        ctl("scrub-ack")

    with subtest("a scrub that refuses without APP_STAGING: the app never starts on the copy"):
        # refuses properly (non-zero), or sloppily (exit 0, no acknowledgement)
        for rc, why in [("3", "exited with status 3"), ("0", "did not acknowledge a scrub")]:
            ctl("ignore-app-staging", rc)
            status, out = load("/root/p2.db")
            assert status == 1 and why in out and "APP_STAGING is not 1" in out, (rc, status, out)
            assert "running on its previous database" in out, (rc, out)
            assert state()["db"] == "prodcopy-1", state()
            never_booted_on("prodcopy-2")
            nowhere_in_data("prodcopy-2")
            assert marker() == m1
            no_leftovers()
        ctl("ignore-app-staging")

    with subtest("a scrub without the app's configuration cannot migrate: fails"):
        env_file("APP_STAGING=1\n")
        status, out = load("/root/p2.db")
        assert status == 1 and "migrations need DEMO_SETTING" in out, (status, out)
        assert state()["db"] == "prodcopy-1", state()
        never_booted_on("prodcopy-2")
        nowhere_in_data("prodcopy-2")
        assert marker() == m1
        no_leftovers()
        env_file(ENV_FILE)

    with subtest("a binary without staging-scrub: refused"):
        for mode in ["usage", "hang"]:
            ctl("no-subcommands", mode)
            status, out = load("/root/p2.db")
            assert status == 1 and "staging-scrub failed" in out, (mode, status, out)
            assert state()["db"] == "prodcopy-1", state()
            never_booted_on("prodcopy-2")
            nowhere_in_data("prodcopy-2")
            assert marker() == m1
            no_leftovers()
        ctl("no-subcommands")

    with subtest("unhealthy on the copy: back on the previous database"):
        make_db("/root/p3.db", "prodcopy-3")
        ctl("unhealthy-on", "prodcopy-3")
        status, out = load("/root/p3.db")
        assert status == 1 and "putting the previous database back" in out, (status, out)
        assert "the marker stays" in out, out
        assert state()["db"] == "prodcopy-1", state()
        box.succeed(f"test -e {MARKER}")
        box.succeed(f"test ! -e {DATA}/stage-previous")
        ctl("unhealthy-on")
        no_leftovers()

    with subtest("reset: everything derived from the copy goes, then the seed"):
        # what keisi-deploy or the app may have written beside the copy
        box.succeed(f"sudo -u {APP_USER} mkdir -p {DATA}/backups {DATA}/uploads")
        box.succeed(f"sudo -u {APP_USER} cp {DATA}/demo.db {DATA}/backups/demo-20261205.db")
        box.succeed(f"sudo -u {APP_USER} sh -c 'echo prodcopy-1 >{DATA}/uploads/photo'")
        # from a directory APP_USER cannot enter, as over ssh from deploy's home
        box.succeed("install -d -m 0700 /root/private && cd /root/private && keisi-stage-reset demo")
        assert state() == {"db": "seed", "people": 1, "tokens": 0, "outbox": 0}, state()
        box.succeed(f"test ! -e {MARKER}")
        nowhere_in_data("prodcopy")
        box.succeed(f"test ! -e {DATA}/backups && test ! -e {DATA}/uploads && test ! -e {DATA}/stage-previous")
        # and Forge may reach the app again
        code, body = via_caddy()
        assert code == 200 and '"db": "seed"' in body, (code, body)

    with subtest("an older binary without staging-scrub or staging-seed"):
        deploy("${oldApp}")
        assert state()["db"] == "seed", state()
        status, out = load("/root/p1.db")
        assert status == 2 and "does not provide staging-scrub" in out, (status, out)
        # no copy loaded and no seed to be had: a reset changes nothing
        status, out = box.execute("keisi-stage-reset demo 2>&1")
        assert status == 1 and "nothing changed" in out, (status, out)
        assert state()["db"] == "seed", state()
        box.succeed(f"test ! -e {MARKER}")
        # a copy loaded under the current binary, then an older one shipped:
        # the reset deletes the copy all the same, and leaves the app stopped
        deploy("${fakeApp}")
        status, out = load("/root/p1.db")
        assert status == 0, (status, out)
        deploy("${oldApp}")
        status, out = box.execute("keisi-stage-reset demo 2>&1")
        assert status == 1 and "deleting it all the same" in out, (status, out)
        box.succeed(f"test ! -e {MARKER}")
        box.fail("systemctl is-active app@demo.service")
        assert box.succeed(f"find {DATA} -mindepth 1 | wc -l").strip() == "0"
        # back to the current binary and its seed
        deploy("${fakeApp}")
        box.succeed("keisi-stage-reset demo")
        assert state()["db"] == "seed", state()
        never_booted_unscrubbed()
        no_leftovers()

    with subtest("a failed scrub with no earlier copy: the marker goes again"):
        ctl("scrub-fail", "1")
        status, out = load("/root/p2.db")
        assert status == 1, (status, out)
        box.succeed(f"test ! -e {MARKER}")
        assert state()["db"] == "seed", state()
        ctl("scrub-fail")
        never_booted_unscrubbed()

    with subtest("expiry: the timer resets the app and removes the marker"):
        status, out = load("/root/p1.db")
        assert status == 0, (status, out)
        assert state()["db"] == "prodcopy-1", state()
        # not expired yet: the timer's service leaves it alone
        box.succeed("systemctl start keisi-stage-expire.service")
        box.succeed(f"test -e {MARKER}")
        assert state()["db"] == "prodcopy-1", state()
        # three days and a bit later, the timer fires by itself
        box.succeed("date -s @$(( $(date +%s) + 3 * 86400 + 600 ))")
        box.wait_until_succeeds(f"test ! -e {MARKER}", timeout=180)
        box.wait_until_succeeds('[ "$(systemctl show -p ActiveState --value keisi-stage-expire.service)" = inactive ]')
        assert state() == {"db": "seed", "people": 1, "tokens": 0, "outbox": 0}, state()
        nowhere_in_data("prodcopy")
        out = box.succeed("journalctl -t keisi-stage -o cat")
        assert "marker has expired" in out, out

    with subtest("an unreadable marker counts as expired"):
        status, out = load("/root/p1.db")
        assert status == 0, (status, out)
        box.succeed(f"echo garbage >{MARKER}")
        box.succeed("systemctl start keisi-stage-expire.service")
        box.succeed(f"test ! -e {MARKER}")
        assert state()["db"] == "seed", state()

    with subtest("a data directory deleted by hand: a reset and a load make it again, the app's"):
        # app@demo makes it at every start and a reset only empties it, so
        # this is the by-hand case. With perAppUsers the app cannot make it
        # (/var/lib/apps is root's, 0711): root does, and gives it to the app.
        for step in ("reset", "load"):
            box.succeed(f"systemctl stop app@demo.service && rm -rf {DATA}")
            if step == "reset":
                box.succeed("keisi-stage-reset demo")
                assert state()["db"] == "seed", state()
            else:
                status, out = load("/root/p1.db")
                assert status == 0, (status, out)
                assert state()["db"] == "prodcopy-1", state()
            assert box.succeed(f"stat -c '%U %G' {DATA} {DATA}/demo.db").split() == [APP_USER] * 4
        box.succeed("keisi-stage-reset demo")
        never_booted_unscrubbed()
        no_leftovers()

    with subtest("a scrub or seed that leaves a symlink: root reads nothing through it"):
        # A root-only file, at the path the symlink means to root.
        box.succeed("install -m 0400 /dev/null /etc/keisi-test/root-only && echo ROOT-ONLY-SECRET >/etc/keisi-test/root-only")
        assert state()["db"] == "seed", state()
        ctl("scrub-symlink", "etc/keisi-test/root-only")
        ctl("scrub-linger", "1")
        status, out = load("/root/p1.db")
        ctl("scrub-symlink")
        ctl("scrub-linger")
        # Nothing of the scrub's outlived its unit (systemd-run --wait
        # returns once the unit has stopped and its cgroup is empty).
        box.fail("pgrep -f staging-scrub")
        assert status == 1 and "no regular file" in out and "demo: lingering" in out, (status, out)
        assert state()["db"] == "seed", state()
        box.succeed(f"test ! -e {MARKER}")
        nowhere_in_data("ROOT-ONLY-SECRET")
        nowhere_in_data("prodcopy")
        no_leftovers()
        # The same from staging-seed: the reset changes nothing.
        ctl("seed-symlink", "etc/keisi-test/root-only")
        status, out = box.execute("keisi-stage-reset demo 2>&1")
        ctl("seed-symlink")
        assert status == 1 and "no sound database" in out and "nothing changed" in out, (status, out)
        assert state()["db"] == "seed", state()
        nowhere_in_data("ROOT-ONLY-SECRET")
        no_leftovers()
        box.succeed("grep -qx ROOT-ONLY-SECRET /etc/keisi-test/root-only")
  '';
}
