{ pkgs, self, sops-nix }:

# NixOS VM test of services.keisi.perAppUsers and services.keisi.dataWriters
# (modules/apps.nix), with two apps, alpha and beta, deployed by the real
# keisi-deploy, and a real Litestream replicating alpha's database to a local
# file replica.
#
#   nix build .#checks.x86_64-linux.per-app-users -L
#
# The box boots as the hosts run today: the option off, every app and
# Litestream (User = lib.mkForce "apps") as `apps`. The test fills alpha's
# directory (database, backups/, a tree of uploads, Litestream's own
# directory), then switches to the `on` specialisation (perAppUsers, and
# Litestream as its own user through dataWriters.alpha) the way
# nixos-rebuild would (switch-to-configuration test), checks ownership,
# data and replication, checks what each app can and cannot reach from
# inside its own process, deploys, backs up and rolls back, and finally
# switches back to the configuration it booted (the operator's way back).
#
# The apps are a fake (Python) that keeps notes in its SQLite database and,
# for this test only, runs a shell command it is sent (POST /sh) in its own
# process: as its own user, in its own unit's sandbox (namespaces, seccomp,
# ProtectProc, capabilities). Whatever that command can or cannot reach is
# exactly what a release of that app could.

let
  keys = import "${pkgs.path}/nixos/tests/ssh-keys.nix" pkgs;
  domain = "keisi.test";

  fakeApp = pkgs.writeScript "probe-app" ''
    #!${pkgs.python3}/bin/python3
    import http.server, json, os, pwd, socketserver, sqlite3, subprocess, threading, urllib.parse

    con = sqlite3.connect(os.environ["APP_DB"], isolation_level=None, timeout=30, check_same_thread=False)
    con.execute("PRAGMA busy_timeout=30000")
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("CREATE TABLE IF NOT EXISTS notes(n TEXT)")

    lock = threading.Lock()

    def state():
        return {"notes": [r[0] for r in con.execute("SELECT n FROM notes ORDER BY rowid")],
                "uid": os.getuid(), "user": pwd.getpwuid(os.getuid()).pw_name}

    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def reply(self, code, obj):
            body = json.dumps(obj, sort_keys=True).encode()
            self.send_response(code)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.path == "/healthz":
                with lock:
                    con.execute("SELECT count(*) FROM notes").fetchone()
                self.reply(200, "ok")
            elif self.path == "/state":
                with lock:
                    s = state()
                self.reply(200, s)
            else:
                self.reply(404, None)

        def do_POST(self):
            u = urllib.parse.urlparse(self.path)
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
            if u.path == "/write":
                try:
                    with lock:
                        con.execute("INSERT INTO notes VALUES (?)", (body,))
                        s = state()
                    self.reply(200, s)
                except sqlite3.Error as e:
                    self.reply(500, str(e))
            elif u.path == "/sh":
                p = subprocess.run(["/bin/sh", "-c", body], capture_output=True, text=True, timeout=60)
                self.reply(200, {"rc": p.returncode, "out": p.stdout + p.stderr})
            else:
                self.reply(404, None)

    # Threads: a command sent to /sh may itself connect to this socket.
    class S(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
        daemon_threads = True

        def get_request(self):
            req, _ = self.socket.accept()
            return req, ("local", 0)

    addr = os.environ["APP_ADDR"]
    if os.path.exists(addr):
        os.unlink(addr)
    S(addr, H).serve_forever()
  '';

  # A release that dies at once: keisi-deploy must roll back.
  badApp = pkgs.writeScript "bad-app" ''
    #!${pkgs.runtimeShell}
    echo "bad release" >&2
    exit 1
  '';

  # Assertions, evaluated only (no VM): what perAppUsers refuses.
  failedAssertions = extra: map (a: a.message) (lib.filter (a: !a.assertion)
    (import "${pkgs.path}/nixos/lib/eval-config.nix" {
      inherit (pkgs.stdenv.hostPlatform) system;
      modules = [
        self.nixosModules.base
        self.nixosModules.apps
        sops-nix.nixosModules.sops
        {
          networking.hostName = "guard";
          keisi.caddyEmail = "test@example.invalid";
          services.keisi = { enable = true; wildcardDomain = "example.test"; dnsProvider = "cloudflare"; perAppUsers = true; apps = [ "x" "y" ]; };
          users.users.w = { isSystemUser = true; group = "w"; };
          users.groups.w = { };
          boot.loader.grub.enable = false;
          fileSystems."/" = { device = "nodev"; fsType = "tmpfs"; };
        }
        extra
      ];
    }).config.assertions);
  refuses = hint: extra: lib.any (lib.hasInfix hint) (failedAssertions extra)
    || throw "per-app-users: expected a failed assertion containing `${hint}`";
  guards =
    assert failedAssertions { } == [ ] || throw "per-app-users: the good box fails: ${toString (failedAssertions { })}";
    # app x runs as app-x, which would be app app-x's database role
    assert refuses "may start with `app-`" { services.keisi.apps = [ "app-x" ]; };
    # one writer for two apps would join them
    assert refuses "serves one app only" { services.keisi.dataWriters = { x = [ "w" ]; y = [ "w" ]; }; };
    "ok";

  inherit (pkgs) lib;
in
pkgs.testers.runNixOSTest {
  name = "per-app-users";

  nodes.box = { config, lib, pkgs, ... }:
    let on = config.services.keisi.perAppUsers; in {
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
        wildcardDomain = domain;
        wildcardTls = "issuer internal";
        apps = [ "alpha" "beta" ];
      };

      # Litestream as keisi-home runs it today (hosts/keisi-home.nix): as
      # `apps` with the option off (the nixpkgs unit's UMask, 0022); with it
      # on, as its own user, through services.keisi.dataWriters, with the
      # UMask=0007 that option asks writers for. Its replica is a directory
      # of its own (a StateDirectory, so that it follows the unit's user too).
      environment.etc."keisi-test/litestream.env" = {
        mode = "0400";
        text = "LITESTREAM_TEST_SECRET=litestream-secret-value\n";
      };
      services.litestream = {
        enable = true;
        environmentFile = "/etc/keisi-test/litestream.env";
        settings.dbs = [{
          path = "/var/lib/apps/alpha/alpha.db";
          replicas = [{ url = "file:///var/lib/ls-replica/alpha"; }];
        }];
      };
      systemd.services.litestream = {
        unitConfig.StartLimitIntervalSec = 0;
        serviceConfig = {
          User = lib.mkForce (if on then "litestream" else "apps");
          Group = lib.mkForce (if on then "litestream" else "apps");
          UMask = lib.mkIf on "0007";
          RestartSec = 5;
          StateDirectory = "ls-replica";
          StateDirectoryMode = "0700";
        };
        restartTriggers = [ config.environment.etc."litestream.yml".source ];
      };

      specialisation.on.configuration = {
        services.keisi.perAppUsers = true;
        services.keisi.dataWriters.alpha = [ "litestream" ];
      };

      environment.systemPackages = [ pkgs.python3 pkgs.litestream pkgs.util-linux ];
      virtualisation.memorySize = 1536;
    };

  testScript = ''
    import base64, json

    # evaluation-only guards: ${guards}

    box.wait_for_unit("multi-user.target")
    BASE = box.succeed("readlink -f /run/current-system").strip()
    ON = f"{BASE}/specialisation/on"
    D = "/var/lib/apps"

    def switch(to):
        status, out = box.execute(f"{to}/bin/switch-to-configuration test >/tmp/switch.log 2>&1; rc=$?; tail -n 60 /tmp/switch.log; exit $rc")
        assert status == 0, (to, status, out)

    def api(app, method, path, body=None, ok=True):
        data = ""
        if body is not None:
            b64 = base64.b64encode(body.encode()).decode()
            data = f"--data-binary \"$(echo {b64} | base64 -d)\" "
        status, out = box.execute(f"curl -s -X {method} {data}--unix-socket /run/apps/{app}/app.sock http://localhost{path}")
        assert status == 0, (app, path, status, out)
        return json.loads(out)

    def state(app):
        return api(app, "GET", "/state")

    def note(app, text):
        notes = api(app, "POST", "/write", text)["notes"]
        assert notes[-1] == text, notes
        return notes

    def sh(app, cmd):
        """Run cmd inside app's own process (its uid, its unit's sandbox)."""
        r = api(app, "POST", "/sh", cmd)
        return r["rc"], r["out"]

    def can(app, cmd):
        rc, out = sh(app, cmd)
        assert rc == 0, f"{app} should be able to: {cmd}: {out}"
        return out

    def cannot(app, cmd):
        rc, out = sh(app, cmd)
        assert rc != 0, f"{app} should NOT be able to: {cmd}: {out}"
        return out

    def deploy(app, binary, expect=0):
        status, out = box.execute(f"sleep 1 && cp {binary} /root/{app}.bin && keisi-deploy {app} /root/{app}.bin 2>&1")
        assert status == expect, (app, status, out)
        return out

    def main_pid(unit):
        pid = box.succeed(f"systemctl show -p MainPID --value {unit}").strip()
        assert pid != "0", unit
        return pid

    def proc_user(unit):
        return box.succeed(f"stat -c %U /proc/{main_pid(unit)}").strip()

    def replicated(text):
        """Litestream's replica holds a note `text` (restored as root to /tmp)."""
        box.wait_until_succeeds(
            "rm -f /tmp/r.db* && litestream restore -o /tmp/r.db file:///var/lib/ls-replica/alpha >/dev/null 2>&1 && "
            f"sqlite3 /tmp/r.db \"SELECT count(*) FROM notes WHERE n = '{text}'\" | grep -qx 1",
            timeout=90,
        )

    def via_caddy(app):
        return box.succeed(
            f"curl -sfk --max-time 10 --resolve {app}.${domain}:443:127.0.0.1 https://{app}.${domain}/state"
        )

    def owners(path):
        """Each owner:group under path, and how many entries have it."""
        out = box.succeed(f"find {path} -printf '%u:%g\\n' | sort | uniq -c")
        return {l.split()[1]: int(l.split()[0]) for l in out.splitlines()}

    def nothing_failed(when):
        """No failed unit, and no word from systemd-tmpfiles about the app directories."""
        failed = box.succeed("systemctl --failed --no-legend --plain").strip()
        assert failed == "", (when, failed)
        # The whole boot's systemd-tmpfiles messages (boot, and every
        # switch's systemd-tmpfiles-resetup so far).
        out = box.succeed("journalctl -b -t systemd-tmpfiles -o cat | grep -E '/var/lib/apps|/etc/apps' || true").strip()
        assert out == "", (when, out)

    def litestream_made_is_shared():
        """What Litestream (UMask 0007) made in alpha's directory since the
        switch: group app-alpha, group-writable, directories setgid, so the
        app can change all of it too."""
        n = int(box.succeed(f"find {D}/alpha -user litestream | wc -l").strip())
        assert n > 0, "Litestream has made nothing in alpha's directory"
        bad = box.succeed(
            f"find {D}/alpha -user litestream \\( ! -group app-alpha -o -type f ! -perm -0060 -o -type d ! -perm -2070 \\) "
            "-printf '%M %u:%g %p\\n'"
        ).strip()
        assert bad == "", bad
        box.succeed(f"find {D}/alpha -user litestream -print0 | xargs -0 -r -n1 setpriv --reuid=app-alpha --regid=app-alpha --init-groups test -w")

    def fingerprint():
        """Every regular file of the carried-over data that must survive as it is."""
        return box.succeed(
            f"cd {D} && find alpha/backups alpha/uploads beta/backups -type f -print0 | sort -z | xargs -0 sha256sum"
        )

    # beta's env file as a secret should be; alpha's as a hand-made one is
    # (`sudo tee`: 0644). Switching on makes both root's, 0400.
    box.succeed("install -m 0400 /dev/null /etc/apps/beta.env && echo SECRET=beta-secret-value >/etc/apps/beta.env")
    box.succeed("umask 022 && echo SECRET=alpha-secret-value >/etc/apps/alpha.env && test $(stat -c %a /etc/apps/alpha.env) = 644")

    # ── Off: as the hosts run today ──────────────────────────────────────
    with subtest("off: both apps deployed and running as apps, Litestream as apps"):
        deploy("alpha", "${fakeApp}")
        deploy("beta", "${fakeApp}")
        assert state("alpha")["user"] == "apps" and state("beta")["user"] == "apps"
        box.wait_for_unit("litestream.service")
        assert proc_user("litestream.service") == "apps"
        # An app deployed on the wildcard box but not in services.keisi.apps:
        # the option off, keisi-deploy takes any name.
        deploy("gamma", "${fakeApp}")
        assert state("gamma")["user"] == "apps"
        nothing_failed("booted off")
        APPS_UID = box.succeed("id -u apps").strip()

    with subtest("off: the threat, for the record: one app reads the other's keys"):
        out = can("alpha", f"cat /proc/{main_pid('app@beta.service')}/environ | tr '\\0' '\\n'")
        assert "SECRET=beta-secret-value" in out, out
        can("alpha", f"ls {D}/beta")
        # And Caddy's whole configuration, which it could also replace.
        box.succeed("runuser -u apps -- curl -sf --max-time 5 http://localhost:2019/config/ >/dev/null")

    with subtest("off: nested data in alpha, and Litestream's own directory beside the database"):
        for i in range(3):
            note("alpha", f"off-{i}")
        note("beta", "beta-off")
        replicated("off-2")
        # Made by the app itself (as apps): a tree of uploads.
        can("alpha", f"mkdir -p {D}/alpha/uploads/2026/12 && echo photo >{D}/alpha/uploads/2026/12/a.jpg && echo doc >{D}/alpha/uploads/b.txt")
        # A second deploy of each: pre-swap backups in backups/.
        deploy("alpha", "${fakeApp}")
        deploy("beta", "${fakeApp}")
        box.succeed(f"ls {D}/alpha/backups/alpha-*.db {D}/beta/backups/beta-*.db")
        box.succeed(f"test -d {D}/alpha/.alpha.db-litestream")
        # As Litestream (as apps, UMask 0022) and the app (UMask 0007) left
        # them: neither its directories nor the database are group-writable,
        # so a member of the app's group could not use them as they are.
        box.succeed(f"test -n \"$(find {D}/alpha/.alpha.db-litestream -type d ! -perm -g+w)\"")
        box.succeed(f"test -z \"$(find {D}/alpha/alpha.db -perm -g+w)\"")
        assert set(owners(f"{D}/alpha")) == {"apps:apps"}, owners(f"{D}/alpha")
        BEFORE = fingerprint()
        ALPHA_NOTES = state("alpha")["notes"]
        assert ALPHA_NOTES == ["off-0", "off-1", "off-2"], ALPHA_NOTES

    # ── On ───────────────────────────────────────────────────────────────
    with subtest("switch on: users, groups, the apps user gone"):
        switch(ON)
        for app in ["alpha", "beta"]:
            box.succeed(f"id app-{app}")
            assert box.succeed(f"id -nG app-{app}").split() == [f"app-{app}"]
        box.fail("id apps")
        box.fail("getent group apps")
        assert set(box.succeed("id -nG litestream").split()) == {"litestream", "app-alpha"}
        # The writer is in alpha's group only, and alpha's group has no one
        # else in it (beta's user included); Caddy gets it on its unit only.
        assert box.succeed("getent group app-alpha | cut -d: -f4").strip() == "litestream"
        assert box.succeed("getent group app-beta | cut -d: -f4").strip() == ""
        assert "app-alpha" not in box.succeed("id -nG app-beta").split()
        # Caddy's unit has the app groups; its user is in none of them.
        assert set(box.succeed("id -nG caddy").split()) == {"caddy"}
        groups = box.succeed(f"grep ^Groups: /proc/{main_pid('caddy.service')}/status").split()[1:]
        for app in ["alpha", "beta"]:
            assert box.succeed(f"getent group app-{app} | cut -d: -f3").strip() in groups, groups

    with subtest("switch on: each app runs as its own user (User=app-%i resolved per instance)"):
        for app in ["alpha", "beta"]:
            box.wait_for_unit(f"app@{app}.service")
            assert box.succeed(f"systemctl show -p User --value app@{app}").strip() == f"app-{app}"
            assert proc_user(f"app@{app}.service") == f"app-{app}"
            assert state(app)["user"] == f"app-{app}"
        box.wait_for_unit("litestream.service")
        assert proc_user("litestream.service") == "litestream"
        assert box.succeed(f"grep ^Umask: /proc/{main_pid('litestream.service')}/status").split()[1] == "0007"
        nothing_failed("switched on")

    with subtest("switch on: everything carried over now belongs to the app's user (recursive chown)"):
        o = owners(f"{D}/alpha")
        # Only alpha's user, and Litestream (writing since the switch), whose
        # files are group app-alpha through the setgid directory.
        assert set(o) <= {"app-alpha:app-alpha", "litestream:app-alpha"}, o
        assert o["app-alpha:app-alpha"] > 10, o
        assert set(owners(f"{D}/beta")) == {"app-beta:app-beta"}, owners(f"{D}/beta")
        # (gamma, which has no user, keeps what it had: see below.)
        box.succeed(f"test -z \"$(find {D}/alpha {D}/beta /var/lib/ls-replica -uid {APPS_UID} -o -gid {APPS_UID} -o -nouser -o -nogroup)\"")
        # Every file that existed before the switch is app-alpha's.
        box.succeed(f"cd {D}/alpha && test -z \"$(find backups uploads alpha.db -not -user app-alpha)\"")
        # What Litestream (as apps) had made in the off phase, for the record.
        print(box.succeed(f"cd {D}/alpha && find .alpha.db-litestream -printf '%M %u:%g %p\\n' | head -n 20"))
        assert set(owners("/var/lib/ls-replica")) == {"litestream:litestream"}

    with subtest("switch on: a deployed app with no user is skipped, not failed"):
        # The switch itself succeeded (switch() checks its status) and
        # nothing failed (nothing_failed above).
        box.fail("systemctl is-active app@gamma.service")
        assert box.succeed("systemctl show -p ConditionResult --value app@gamma.service").strip() == "no"
        box.succeed("journalctl -b -u keisi-apps-boot -o cat | grep -F 'not starting gamma: it is deployed under /opt/apps/gamma but has no user app-gamma'")

    with subtest("switch on: directory modes"):
        st = lambda p: box.succeed(f"stat -c '%U:%G %a' {p}").strip()
        assert st(D) == "root:root 711", st(D)
        assert st("/etc/apps") == "root:root 711", st("/etc/apps")
        assert st(f"{D}/alpha") == "app-alpha:app-alpha 2770", st(f"{D}/alpha")  # dataWriters
        assert st(f"{D}/beta") == "app-beta:app-beta 750", st(f"{D}/beta")
        for app in ["alpha", "beta"]:
            assert st(f"/run/apps/{app}") == f"app-{app}:app-{app} 750", st(f"/run/apps/{app}")
            assert st(f"/etc/apps/{app}.env") == "root:root 400"  # alpha's was 0644
        # what alpha owned is now group-writable for Litestream; directories setgid
        box.succeed(f"test -z \"$(find {D}/alpha -user app-alpha -type f ! -perm -0060)\"")
        box.succeed(f"test -z \"$(find {D}/alpha -user app-alpha -type d ! -perm -2070)\"")

    with subtest("switch on: data intact, apps healthy, through Caddy too"):
        assert fingerprint() == BEFORE
        assert state("alpha")["notes"] == ALPHA_NOTES
        assert state("beta")["notes"] == ["beta-off"]
        box.wait_for_unit("caddy.service")
        for app in ["alpha", "beta"]:
            box.wait_until_succeeds(f"curl -sfk --max-time 5 --resolve {app}.${domain}:443:127.0.0.1 https://{app}.${domain}/healthz")
            assert json.loads(via_caddy(app))["user"] == f"app-{app}"

    with subtest("switch on: Litestream, now its own user, keeps replicating with no manual step"):
        note("alpha", "after-switch")
        replicated("after-switch")
        # Its carried-over directory is the app's now, and writable by it.
        assert box.succeed(f"stat -c %U {D}/alpha/.alpha.db-litestream").strip() == "app-alpha"
        box.succeed(f"runuser -u litestream -- test -w {D}/alpha/.alpha.db-litestream")
        litestream_made_is_shared()

    with subtest("a writer reaches only the app it is listed for"):
        for cmd in [f"ls {D}/beta", f"cat {D}/beta/beta.db", f"test -r {D}/beta/beta.db",
                    f"touch {D}/beta/x", f"ls {D}", "cat /etc/apps/beta.env"]:
            box.fail(f"runuser -u litestream -- {cmd}")
        box.succeed(f"runuser -u litestream -- test -r {D}/alpha/alpha.db")

    with subtest("setgid survives restarts; what the app keeps private stays private"):
        # A file and a directory the app made private on purpose (no group
        # permission at all): no start widens them.
        can("alpha", f"umask 077 && echo private >{D}/alpha/private.bin && mkdir {D}/alpha/private && echo private >{D}/alpha/private/inner")
        for _ in range(2):
            box.succeed("systemctl restart app@alpha.service")
        assert box.succeed(f"stat -c %a {D}/alpha").strip() == "2770"
        modes = box.succeed(f"stat -c '%A %U:%G %n' {D}/alpha/private.bin {D}/alpha/private {D}/alpha/private/inner")
        assert [l.split()[0] for l in modes.splitlines()] == ["-rw-------", "drwx--S---", "-rw-------"], modes
        for p in ["private.bin", "private/inner"]:
            box.fail(f"runuser -u litestream -- cat {D}/alpha/{p}")
        box.fail(f"runuser -u litestream -- ls {D}/alpha/private")
        note("alpha", "after-restarts")

    # ── What each app can reach from inside its own process ──────────────
    with subtest("an app cannot read another app's data, nor list /var/lib/apps"):
        for me, other in [("alpha", "beta"), ("beta", "alpha")]:
            can(me, f"test -r {D}/{me}/{me}.db && test -w {D}/{me}/{me}.db")
            can(me, f"ls {D}/{me}")
            cannot(me, f"ls {D}/{other}")
            cannot(me, f"cat {D}/{other}/{other}.db")
            cannot(me, f"cat {D}/{other}/backups/*")
            cannot(me, f"ls {D}")
            cannot(me, f"touch {D}/{me}-was-here")
            cannot(me, f"touch {D}/{other}/x")

    with subtest("an app cannot see another app's processes, nor read their environment or env file"):
        for me, other in [("alpha", "beta"), ("beta", "alpha")]:
            pid = main_pid(f"app@{other}.service")
            # ProtectProc=invisible: the pid is not even there.
            cannot(me, f"test -e /proc/{pid}")
            cannot(me, f"cat /proc/{pid}/environ")
            out = can(me, "for p in /proc/[0-9]*; do stat -c %U $p 2>/dev/null; done | sort -u")
            assert out.split() == [f"app-{me}"], out
            # And without ProtectProc (a plain process of that user): the
            # kernel refuses another uid's environ all the same.
            box.fail(f"setpriv --reuid=app-{me} --regid=app-{me} --clear-groups cat /proc/{pid}/environ")
            # The env file stays root's, the directory unlistable.
            cannot(me, f"cat /etc/apps/{other}.env")
            cannot(me, "ls /etc/apps")
        # The test itself can read them, so the refusals above are real.
        box.succeed(f"grep -qa SECRET=beta-secret-value /proc/{main_pid('app@beta.service')}/environ")

    with subtest("a hand-made env file (0644) is made root's 0400: at a switch's tmpfiles run, at the app's start"):
        def hand_made(value):
            box.succeed(f"rm /etc/apps/beta.env && umask 022 && echo SECRET={value} >/etc/apps/beta.env && test $(stat -c %a /etc/apps/beta.env) = 644")
        hand_made("beta-secret-value")
        box.succeed("systemctl restart systemd-tmpfiles-resetup.service")
        assert box.succeed("stat -c '%U:%G %a' /etc/apps/beta.env").strip() == "root:root 400"
        hand_made("beta-secret-value-2")
        box.succeed("systemctl restart app@beta.service")
        assert box.succeed("stat -c '%U:%G %a' /etc/apps/beta.env").strip() == "root:root 400"
        box.succeed(f"grep -qa SECRET=beta-secret-value-2 /proc/{main_pid('app@beta.service')}/environ")
        cannot("alpha", "cat /etc/apps/beta.env")
        # A file one app reads itself: any name but *.env, root:app-<app> 0640.
        box.succeed("install -m 0640 -g app-alpha /dev/null /etc/apps/alpha-allowlist.csv && echo a@example.test >/etc/apps/alpha-allowlist.csv")
        assert "a@example.test" in can("alpha", "cat /etc/apps/alpha-allowlist.csv")
        cannot("beta", "cat /etc/apps/alpha-allowlist.csv")
        box.succeed("systemctl restart app@alpha.service")
        assert box.succeed("stat -c '%U:%G %a' /etc/apps/alpha-allowlist.csv").strip() == "root:app-alpha 640"

    with subtest("no app can reach Litestream's environment or its environment file"):
        pid = main_pid("litestream.service")
        box.succeed(f"grep -qa litestream-secret-value /proc/{pid}/environ")
        for me in ["alpha", "beta"]:
            cannot(me, f"test -e /proc/{pid}")
            box.fail(f"setpriv --reuid=app-{me} --regid=app-{me} --clear-groups cat /proc/{pid}/environ")
            cannot(me, "cat /etc/keisi-test/litestream.env")
            cannot(me, "ls /var/lib/ls-replica")

    with subtest("an app cannot connect to another app's socket; Caddy can"):
        # The expectation: /run/apps/<app> is app-<app>'s, 0750, the socket
        # 0770; only that app and Caddy (group) get in.
        for me, other in [("alpha", "beta"), ("beta", "alpha")]:
            can(me, f"${pkgs.curl}/bin/curl -sf --unix-socket /run/apps/{me}/app.sock http://localhost/healthz")
            cannot(me, f"${pkgs.curl}/bin/curl -sf --unix-socket /run/apps/{other}/app.sock http://localhost/healthz")
            cannot(me, f"ls /run/apps/{other}")
        for app in ["alpha", "beta"]:
            json.loads(via_caddy(app))

    with subtest("no app reaches Caddy's admin API, which could re-route another app's domain; Caddy still reloads"):
        box.fail("ss -ltn | grep -E ':2019 '")
        box.succeed("curl -sf --unix-socket /run/caddy/admin.sock http://localhost/config/ >/dev/null")  # root
        for user in ["app-alpha", "app-beta"]:
            box.fail(f"runuser -u {user} -- curl -s --max-time 5 http://localhost:2019/config/")
            box.fail(f"runuser -u {user} -- curl -s --max-time 5 --unix-socket /run/caddy/admin.sock http://localhost/config/")
        before = main_pid("caddy.service")
        box.succeed("systemctl reload caddy.service")
        assert main_pid("caddy.service") == before
        for app in ["alpha", "beta"]:
            json.loads(via_caddy(app))

    with subtest("Caddy cannot see /var/lib/apps"):
        pid = main_pid("caddy.service")
        # As root, in Caddy's mount namespace: an empty, inaccessible directory.
        assert box.succeed(f"nsenter -t {pid} -m ls -A {D}").strip() == ""
        assert box.succeed(f"ls -A {D}").split() == ["alpha", "beta", "gamma"]

    # ── keisi-deploy as each app's user ──────────────────────────────────
    with subtest("deploy with a pre-swap backup, as the app's user"):
        before = set(box.succeed(f"ls {D}/alpha/backups").split())
        deploy("alpha", "${fakeApp}")
        new = set(box.succeed(f"ls {D}/alpha/backups").split()) - before
        assert len(new) == 1, new
        b = f"{D}/alpha/backups/{new.pop()}"
        assert box.succeed(f"stat -c %U:%G {b}").strip() == "app-alpha:app-alpha"
        assert "after-restarts" in box.succeed(f"sqlite3 {b} 'SELECT n FROM notes'")
        assert state("alpha")["notes"][-1] == "after-restarts"

    with subtest("a bad release rolls back automatically"):
        notes = state("beta")["notes"]
        cur = box.succeed("readlink /opt/apps/beta/current").strip()
        out = deploy("beta", "${badApp}", expect=1)
        assert "rolling back" in out and "rollback healthy" in out, out
        assert box.succeed("readlink /opt/apps/beta/current").strip() == cur
        assert state("beta")["notes"] == notes and state("beta")["user"] == "app-beta"

    with subtest("an app with no user is refused before anything happens"):
        for app in ["gamma", "delta"]:  # deployed while off; never deployed
            box.succeed(f"cp ${fakeApp} /root/{app}.bin")
            before = box.succeed(f"ls -R /opt/apps/{app} 2>&1 || true")
            status, out = box.execute(f"keisi-deploy {app} /root/{app}.bin 2>&1")
            assert status == 2 and f"{app} is not in services.keisi.apps" in out and f"app-{app}" in out, (status, out)
            assert box.succeed(f"ls -R /opt/apps/{app} 2>&1 || true") == before
            box.succeed(f"test -e /root/{app}.bin")
        box.succeed("test ! -e /opt/apps/delta")

    with subtest("a data directory the app has not taken over yet: refused, and started once it is the app's"):
        # As it is after the switch until app@beta's first start.
        def not_taken_over():
            box.succeed("systemctl stop app@beta.service")
            box.succeed(f"chown -R {APPS_UID}:{APPS_UID} {D}/beta")
        not_taken_over()
        cur = box.succeed("readlink /opt/apps/beta/current")
        out = deploy("beta", "${fakeApp}", expect=74)
        assert "app-beta cannot open it" in out and "sudo systemctl restart app@beta" in out, out
        assert box.succeed("readlink /opt/apps/beta/current") == cur
        assert set(owners(f"{D}/beta")) == {f"{APPS_UID}:{APPS_UID}"}, owners(f"{D}/beta")
        # What the message says to do.
        box.succeed("systemctl restart app@beta")
        deploy("beta", "${fakeApp}")
        assert set(owners(f"{D}/beta")) == {"app-beta:app-beta"}, owners(f"{D}/beta")
        assert state("beta")["notes"] == ["beta-off"]
        # With no release to start it cannot be taken over by itself: the
        # message says how to do it by hand.
        not_taken_over()
        box.succeed("mv /opt/apps/beta/current /root/beta-current")
        out = deploy("beta", "${fakeApp}", expect=74)
        assert f"sudo chown -hR app-beta:app-beta {D}/beta" in out, out
        # Or once without a backup: its start takes the directory over.
        box.succeed("mv /root/beta-current /opt/apps/beta/current && keisi-deploy-without-backup beta")
        out = deploy("beta", "${fakeApp}")
        assert "deploying WITHOUT a backup" in out, out
        assert set(owners(f"{D}/beta")) == {"app-beta:app-beta"}, owners(f"{D}/beta")
        assert state("beta")["notes"] == ["beta-off"]

    with subtest("keisi-deploy never follows an app's symlinks as root"):
        box.succeed("install -d -m 0700 /root/target && touch /root/target/keep.db")
        # The app itself points its backups/ at a root-only directory.
        can("beta", f"rm -rf {D}/beta/backups && ln -s /root/target {D}/beta/backups")
        out = deploy("beta", "${fakeApp}", expect=74)
        assert f"REFUSED, no backup: the backup of {D}/beta/beta.db failed" in out, out
        assert box.succeed("ls -A /root/target").split() == ["keep.db"]
        assert box.succeed("stat -c '%U %a' /root/target").strip() == "root 700"
        can("beta", f"rm {D}/beta/backups")

    # ── Litestream as a data writer: no lockout, whoever starts first ────
    with subtest("app first, then Litestream"):
        box.succeed("systemctl stop litestream.service")
        box.succeed("systemctl restart app@alpha.service")
        box.succeed("systemctl start litestream.service")
        note("alpha", "app-first")
        replicated("app-first")

    with subtest("Litestream first, then the app: SQLite files Litestream made stay the app's to write"):
        box.succeed("systemctl stop app@alpha.service")
        box.succeed("systemctl stop litestream.service")
        # Neither closes the database on its way out, so -wal and -shm stay.
        # A last, clean connection (as the app's user) folds the WAL in and
        # removes both, so that Litestream is the one to make them again.
        box.succeed(f"setpriv --reuid=app-alpha --regid=app-alpha --init-groups sqlite3 {D}/alpha/alpha.db 'PRAGMA wal_checkpoint(TRUNCATE);'")
        box.succeed(f"test ! -e {D}/alpha/alpha.db-wal && test ! -e {D}/alpha/alpha.db-shm")
        box.succeed("systemctl start litestream.service")
        box.wait_until_succeeds(f"test -e {D}/alpha/alpha.db-shm")
        for f in ["alpha.db-wal", "alpha.db-shm"]:
            # made by Litestream, group app-alpha (setgid), the database's mode
            assert box.succeed(f"stat -c '%U:%G %a' {D}/alpha/{f}").strip() == "litestream:app-alpha 660", f
        box.succeed("systemctl start app@alpha.service")
        note("alpha", "litestream-first")
        # The start's group fix-up (as app-alpha) touched none of
        # Litestream's files: it changes only what app-alpha owns.
        out = box.succeed("journalctl -b -u app@alpha.service -o cat | grep -c 'chmod: ' || true").strip()
        assert out == "0", box.succeed("journalctl -b -u app@alpha.service -o cat | grep 'chmod: '")
        replicated("litestream-first")

    with subtest("sqlite3 .backup as the writer, and the app can still write"):
        box.succeed(f"runuser -u litestream -- sqlite3 {D}/alpha/alpha.db \".backup '/var/lib/ls-replica/snapshot.db'\"")
        assert "litestream-first" in box.succeed("sqlite3 /var/lib/ls-replica/snapshot.db 'SELECT n FROM notes'")
        note("alpha", "after-backup")
        replicated("after-backup")
        box.succeed("systemctl restart app@alpha.service")
        note("alpha", "after-backup-restart")
        # Nothing next to the database that alpha cannot write.
        box.succeed(f"for f in {D}/alpha/alpha.db*; do setpriv --reuid=app-alpha --regid=app-alpha --init-groups test -w \"$f\"; done")
        assert set(owners(f"{D}/alpha/.alpha.db-litestream")) <= {"app-alpha:app-alpha", "litestream:app-alpha"}
        litestream_made_is_shared()

    # ── The way back ─────────────────────────────────────────────────────
    with subtest("switch back off: the apps run as apps again, with all their data"):
        switch(BASE)
        assert box.succeed("id -u apps").strip() == APPS_UID
        box.fail("id app-alpha")
        for app in ["alpha", "beta"]:
            box.wait_for_unit(f"app@{app}.service")
            assert proc_user(f"app@{app}.service") == "apps"
            assert set(owners(f"{D}/{app}")) == {"apps:apps"}, owners(f"{D}/{app}")
        assert state("alpha")["notes"][-1] == "after-backup-restart"
        assert state("beta")["notes"] == ["beta-off"]
        assert box.succeed(f"stat -c '%U:%G %a' {D}").strip() == "apps:apps 750"
        assert proc_user("litestream.service") == "apps"
        # gamma, skipped while on, is started again by the switch back.
        box.wait_for_unit("app@gamma.service")
        assert state("gamma")["user"] == "apps"
        note("alpha", "off-again")
        replicated("off-again")
        assert json.loads(via_caddy("alpha"))["user"] == "apps"
        box.succeed("systemctl reload caddy.service")
        assert json.loads(via_caddy("beta"))["user"] == "apps"
        nothing_failed("switched back off")
  '';
}
