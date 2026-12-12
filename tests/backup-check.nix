{ pkgs, self, sops-nix, perAppUsers ? false, litestreamInstances ? false }:

# NixOS VM test: no deploy without a backup. services.keisi.backupCheck
# (modules/backup-check.nix), keisi-deploy's refusals (exit 74),
# keisi-deploy-without-backup, and keisi-receive-hub's `build <app>` and
# `backup <app>`.
#
#   nix build .#checks.x86_64-linux.backup-check -L
#   nix build .#checks.x86_64-linux.backup-check-per-app-users -L
#   nix build .#checks.x86_64-linux.backup-check-litestream-instances -L
#
# The second is the same test with services.keisi.perAppUsers. The third too,
# but with no services.litestream: each app has a Litestream of its own, as
# litestream-<app>, declared in services.keisi.litestreamInstances; and a
# second checked app, `other`, that the first one's restore must not reach.
#
# Everything is real but the app: the `ship` and `shiphub` users, the box's
# own keisi-deploy, and a Litestream that replicates `demo` to an S3 bucket
# (the box's RustFS) with credentials that are only in its environment file.
# `plain` has no off-site check. The app is a fake (Python) that keeps notes
# in its SQLite database. (A failed pg_dump, and a PostgreSQL that does not
# answer: tests/postgres.nix.)

let
  inherit (pkgs) lib;
  keys = import "${pkgs.path}/nixos/tests/ssh-keys.nix" pkgs;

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
    name = "yubikey-a";
    credentialId = "XTymnkmML0_c4FVJGBh4TdygjZgbYaKfZM2v4Yime74";
    publicKey = "BAudFiAtv-Mp7sIVn3bCtOL1sWLAwjs9ajtnxSUE-gp5uRk_RKj2PIuFrNIezRkH1sBqDBQYbBS4kglV5_Ng9oU";
  };

  fakeApp = pkgs.writeScript "notes-app" ''
    #!${pkgs.python3}/bin/python3
    import http.server, json, os, socketserver, sqlite3

    con = sqlite3.connect(os.environ["APP_DB"], isolation_level=None, timeout=30)
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("CREATE TABLE IF NOT EXISTS notes(n TEXT)")

    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def reply(self, body):
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.path == "/state":
                notes = [r[0] for r in con.execute("SELECT n FROM notes ORDER BY rowid")]
                self.reply(json.dumps({"notes": notes, "pid": os.getpid()}).encode())
            else:
                self.reply(b"ok")

        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"])).decode()
            con.execute("INSERT INTO notes VALUES (?)", (body,))
            self.reply(b"ok")

    class S(socketserver.UnixStreamServer):
        def get_request(self):
            req, _ = self.socket.accept()
            return req, ("local", 0)

    addr = os.environ["APP_ADDR"]
    if os.path.exists(addr):
        os.unlink(addr)
    S(addr, H).serve_forever()
  '';

  name = if litestreamInstances then "backup-check-litestream-instances" else if perAppUsers then "backup-check-per-app-users" else "backup-check";

  # Litestream's entry for an app: its bucket, with the credentials and the
  # bucket's name from the environment.
  replicate = app: {
    path = "/var/lib/apps/${app}/${app}.db";
    replicas = [{
      type = "s3";
      bucket = "\${S3_BUCKET}";
      path = app;
      region = "us-east-1";
      endpoint = "http://127.0.0.1:9000";
      force-path-style = true;
    }];
  };
  rustfsNames = {
    endpoint = null;
    region = null;
    accessKey = "LITESTREAM_ACCESS_KEY_ID";
    secretKey = "LITESTREAM_SECRET_ACCESS_KEY";
  };

  # An app's own Litestream, the way a module that runs one per app would.
  ownLitestream = app: { pkgs, ... }:
    let configFile = (pkgs.formats.yaml { }).generate "litestream-${app}.yml" { dbs = [ (replicate app) ]; }; in {
      services.keisi.litestreamInstances.${app} = {
        package = pkgs.litestream;
        inherit configFile;
        environmentFile = "/run/keisi-rustfs/${app}.env";
        unit = "litestream-${app}.service";
      };
      services.keisi.dataWriters.${app} = [ "litestream-${app}" ];
      users.users."litestream-${app}" = { isSystemUser = true; group = "litestream-${app}"; };
      users.groups."litestream-${app}" = { };
      systemd.services."litestream-${app}" = {
        wantedBy = [ "multi-user.target" ];
        after = [ "keisi-rustfs-apps.service" ];
        wants = [ "keisi-rustfs-apps.service" ];
        unitConfig.StartLimitIntervalSec = 0;
        # Not before the app has made its database and shared it.
        script = ''
          until [ -w /var/lib/apps/${app}/${app}.db ]; do sleep 1; done
          exec ${pkgs.litestream}/bin/litestream replicate -config ${configFile}
        '';
        serviceConfig = {
          EnvironmentFile = "/run/keisi-rustfs/${app}.env";
          User = "litestream-${app}";
          Group = "litestream-${app}";
          UMask = "0007";
          Restart = "always";
          RestartSec = 2;
        };
      };
    };

  # Evaluation only (no VM): what the options refuse, and a box without them.
  boxWith = extra: (import "${pkgs.path}/nixos/lib/eval-config.nix" {
    inherit (pkgs.stdenv.hostPlatform) system;
    modules = [
      self.nixosModules.base
      self.nixosModules.apps
      sops-nix.nixosModules.sops
      {
        networking.hostName = "guard";
        keisi.caddyEmail = "test@example.invalid";
        services.keisi = { enable = true; wildcardDomain = "example.test"; dnsProvider = "cloudflare"; apps = [ "x" "y" ]; inherit perAppUsers; };
        services.litestream = {
          enable = true;
          settings.dbs = [
            { path = "/var/lib/apps/x/x.db"; replicas = [{ url = "file:///r/x"; }]; }
            { dir = "/var/lib/apps/y"; pattern = "*.db"; replica.url = "file:///r/y"; }
          ];
        };
        boot.loader.grub.enable = false;
        fileSystems."/" = { device = "nodev"; fsType = "tmpfs"; };
      }
      extra
    ];
  }).config;
  refuses = hint: extra: lib.any (a: !a.assertion && lib.hasInfix hint a.message) (boxWith extra).assertions
    || throw "backup-check: expected a failed assertion containing `${hint}`";
  passes = extra: lib.all (a: a.assertion) (boxWith extra).assertions;
  toplevel = extra: (boxWith extra).system.build.toplevel.drvPath;
  own = app: { package = pkgs.litestream; configFile = "/etc/litestream/${app}.yml"; unit = "litestream-${app}.service"; };
  noBoxWide = { services.litestream.enable = lib.mkForce false; };
  long = n: lib.concatStrings (lib.genList (_: "a") n); # an app's name
  longBox = n: {
    services.keisi = { apps = [ (long n) ]; backupCheck.${long n} = { }; litestreamInstances.${long n} = own "x"; };
  };
  traces = c: lib.filter (n: lib.hasInfix "backup-check" n || lib.hasPrefix "restore-" n)
    (lib.attrNames c.systemd.services ++ lib.attrNames c.systemd.timers ++ lib.attrNames c.users.users
      ++ lib.attrNames c.users.groups ++ c.systemd.tmpfiles.rules ++ map lib.getName c.environment.systemPackages);
  guards =
    assert passes { services.keisi.backupCheck.x = { }; } || throw "backup-check: the good box fails";
    assert traces (boxWith { }) == [ ] || throw "backup-check: a box without the option has ${toString (traces (boxWith { }))}";
    assert lib.length (traces (boxWith { services.keisi.backupCheck.x = { }; })) == 6 || throw "backup-check: traces does not see what it looks for";
    assert refuses "each app must be in services.keisi.apps" { services.keisi.backupCheck.z = { }; };
    # y is replicated by directory, which `litestream restore` cannot look up.
    assert refuses "needs services.litestream.enable and an entry" { services.keisi.backupCheck.y = { }; };
    assert refuses "needs services.litestream.enable and an entry" { services.keisi.backupCheck.x = { }; services.litestream.enable = lib.mkForce false; };
    # Declaring an app's own Litestream turns nothing on, for a box with no
    # check and for one that checks another app.
    assert toplevel { services.keisi.litestreamInstances = { x = own "x"; y = own "y"; }; } == toplevel { }
      || throw "backup-check: litestreamInstances alone changes the box";
    assert toplevel { services.keisi.backupCheck.x = { }; services.keisi.litestreamInstances.y = own "y"; } == toplevel { services.keisi.backupCheck.x = { }; }
      || throw "backup-check: litestreamInstances.y changes a box that checks only x";
    # A check reads it, with or without services.litestream for other apps.
    assert passes { imports = [ noBoxWide ]; services.keisi = { backupCheck = { x = { }; y = { }; }; litestreamInstances = { x = own "x"; y = own "y"; }; }; }
      || throw "backup-check: the box with an own Litestream for each app fails";
    assert passes { services.keisi = { backupCheck = { x = { }; y = { }; }; litestreamInstances.y = own "y"; }; }
      || throw "backup-check: the box with services.litestream for x and an own Litestream for y fails";
    assert refuses "needs services.litestream.enable and an entry" { imports = [ noBoxWide ]; services.keisi = { backupCheck = { x = { }; y = { }; }; litestreamInstances.x = own "x"; }; };
    assert refuses "which copy to check" { services.keisi = { backupCheck.x = { }; litestreamInstances.x = own "x"; }; };
    # The credentials are never a file in the store.
    assert !(builtins.tryEval (boxWith { services.keisi.litestreamInstances.x = own "x" // { environmentFile = "${pkgs.writeText "x.env" ""}"; }; }).services.keisi.litestreamInstances.x.environmentFile).success
      || throw "backup-check: an environmentFile in the store is accepted";
    # The restore's users: one, or with perAppUsers one per app, whose name
    # has to fit.
    assert lib.filter (n: lib.hasInfix "backup-check" n || lib.hasPrefix "restore-" n)
      (lib.attrNames (boxWith { services.keisi = { backupCheck = { x = { }; y = { }; }; litestreamInstances.y = own "y"; }; }).users.users)
    == (if perAppUsers then [ "restore-x" "restore-y" ] else [ "keisi-backup-check" ])
    || throw "backup-check: not the users expected";
    assert !perAppUsers || refuses "must not be one of services.keisi.dataWriters" { services.keisi = { backupCheck.x = { }; dataWriters.y = [ "restore-x" ]; }; };
    assert passes (longBox 23) || throw "backup-check: a name of 23 characters is refused";
    assert if perAppUsers then refuses "at most 23 characters" (longBox 24) else passes (longBox 24);
    "ok";
in
pkgs.testers.runNixOSTest {
  inherit name;

  nodes.box = { lib, pkgs, ... }: {
    imports = [ self.nixosModules.base self.nixosModules.apps sops-nix.nixosModules.sops ]
      ++ lib.optionals litestreamInstances (map ownLitestream [ "demo" "other" ]);
    keisi.caddyEmail = "test@example.invalid";
    keisi.tailnetOnly.enable = true;
    services.tailscale.enable = lib.mkForce false;
    keisi.shipKeys = [ keys.snakeOilEd25519PublicKey ];
    keisi.shipHub = {
      keys = [ hubKey.public ];
      approvalKeys = [ approval ];
      rpId = "keisi-hub.test.ts.net";
      origin = "https://keisi-hub.test.ts.net";
    };
    services.keisi = {
      enable = true;
      inherit perAppUsers;
      wildcardDomain = "keisi.test";
      wildcardTls = "issuer internal";
      apps = [ "demo" "plain" ] ++ lib.optional litestreamInstances "other";
      dataWriters = lib.mkIf (perAppUsers && !litestreamInstances) { demo = [ "litestream" ]; };
      backupCheck = { demo.requireForDeploy = true; } // lib.optionalAttrs litestreamInstances { other = { }; };
      rustfs = {
        enable = true;
        apps = { demo.envNames = rustfsNames; } // lib.optionalAttrs litestreamInstances { other.envNames = rustfsNames; };
      };
    };

    services.litestream = lib.mkIf (!litestreamInstances) {
      enable = true;
      environmentFile = "/run/keisi-rustfs/demo.env";
      settings.dbs = [ (replicate "demo") ];
    };
    systemd.services.litestream = lib.mkIf (!litestreamInstances) {
      after = [ "keisi-rustfs-apps.service" ];
      wants = [ "keisi-rustfs-apps.service" ];
      unitConfig.StartLimitIntervalSec = 0;
      serviceConfig = {
        User = lib.mkIf (!perAppUsers) (lib.mkForce "apps");
        Group = lib.mkIf (!perAppUsers) (lib.mkForce "apps");
        UMask = "0007";
        RestartSec = 2;
      };
    };
    # The test says when: no check of the timer's own in the middle of it.
    systemd.timers = { keisi-backup-check-demo.timerConfig.OnCalendar = lib.mkForce "2099-01-01"; }
      // lib.optionalAttrs litestreamInstances { keisi-backup-check-other.timerConfig.OnCalendar = lib.mkForce "2099-01-01"; };
    virtualisation.memorySize = 1536;
  };

  testScript = ''
    import json, re, shlex

    # evaluation-only guards: ${guards}

    OPTS = "-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o IdentitiesOnly=yes -o BatchMode=yes -o LogLevel=ERROR"
    A, B, C, D = (c * 40 for c in "abcd")
    DATA = "/var/lib/apps/demo"
    STAMPS = "/var/lib/keisi-backup-check"
    STAMP = f"{STAMPS}/demo"
    INSTANCES = ${if litestreamInstances then "True" else "False"}
    PER_APP = ${if perAppUsers then "True" else "False"}
    USER = "app-demo" if PER_APP else "apps"
    # The unit that replicates demo, the users that write beside its
    # database, and the one that restores its copy.
    LITESTREAM = "litestream-demo.service" if INSTANCES else "litestream.service"
    WRITERS = [USER] + (["litestream-demo"] if INSTANCES else ["litestream"] if PER_APP else [])
    RESTORE = "restore-demo" if PER_APP else "keisi-backup-check"
    CHECK = "keisi-backup-check demo" if INSTANCES else "keisi-backup-check"
    WHEN = r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z"

    box.wait_for_unit("multi-user.target")
    box.wait_for_unit("sshd.service")
    box.wait_for_unit("keisi-rustfs-apps.service")
    box.succeed(
        "install -m600 ${hubKey.private} /root/hub_key",
        "install -m600 ${keys.snakeOilEd25519PrivateKey} /root/ship_key",
    )

    def as_user(cmd):
        return f"setpriv --reuid={USER} --regid={USER} --clear-groups sh -c {shlex.quote(cmd)}"

    def as_unit(user, cmd):
        """As a unit with User=<user> runs: in the user's own groups."""
        return f"setpriv --reuid={user} --regid={user} --init-groups sh -c {shlex.quote(cmd)}"

    def hub(request):
        """A request as keisi-hub makes it: status 0, one line, nothing on stderr."""
        status, out = box.execute(f"ssh {OPTS} -T -i /root/hub_key shiphub@localhost {shlex.quote(request)} </dev/null 2>/root/hub.err")
        err = box.succeed("cat /root/hub.err")
        assert status == 0 and err == "" and out.count("\n") == 1, (request, status, out, err)
        return out.rstrip("\n")

    def release(n, app="demo"):
        path = f"/root/{app}{n}.bin"
        box.succeed(f"cp ${fakeApp} {path} && echo '# {app} release {n}' >>{path}")
        return path, box.succeed(f"sha256sum <{path} | cut -d' ' -f1").strip()

    def ship(n, commit, tag, expect, app="demo"):
        path, sha = release(n, app)
        status, out = box.execute(f"ssh {OPTS} -T -i /root/ship_key ship@localhost {shlex.quote(f'{app} {sha} {commit} {tag} {expect}')} <{path} 2>&1")
        print(out)
        return status, out, sha

    def deploy(n, app="demo"):
        """keisi-deploy by hand, as root."""
        release(n, app)
        status, out = box.execute(f"keisi-deploy {app} /root/{app}{n}.bin 2>&1")
        print(out)
        return status, out

    def state():
        return json.loads(box.succeed("curl -sf --unix-socket /run/apps/demo/app.sock http://localhost/state"))

    def note(text, app="demo"):
        box.succeed(f"curl -sf --unix-socket /run/apps/{app}/app.sock --data-binary {shlex.quote(text)} http://localhost/")

    def releases():
        return set(box.succeed("ls /opt/apps/demo/releases").split())

    def snapshots():
        return set(box.succeed(f"ls {DATA}/backups 2>/dev/null || true").split())

    def check():
        status, out = box.execute(f"{CHECK} 2>&1")
        print(out)
        # However it ended: no copy of the data left, and nothing of root's
        # or the restore's beside the database.
        assert set(box.succeed(f"ls -A {STAMPS}").split()) <= {"demo", "other"}, box.succeed(f"ls -lA {STAMPS}")
        box.succeed(f"id {RESTORE}")
        box.succeed(f"test -z \"$(find {DATA} -user root -o -user {RESTORE})\"")
        # The database and what SQLite put beside it (-wal, -shm): still its
        # writers', each of which can write it.
        for f in box.succeed(f"ls -d {DATA}/demo.db* 2>/dev/null || true").split():
            owner, group, mode = box.succeed(f"stat -c '%U %G %a' {f}").split()
            assert owner in WRITERS and group == USER and (mode == "660" or not PER_APP), (f, owner, group, mode)
            for user in WRITERS:
                box.succeed(as_unit(user, f"test -r {f} && test -w {f}"))
        return status, out

    class untouched:
        """What was live still is, the same process of it, and no trace of the refused release."""
        def __enter__(self):
            self.before = (state(), box.succeed("readlink /opt/apps/demo/current"), releases())

        def __exit__(self, exc_type, *_):
            if exc_type is None:
                after = (state(), box.succeed("readlink /opt/apps/demo/current"), releases())
                assert after == self.before, (self.before, after)

    def refused(result, why):
        status, out = result
        assert status == 74 and "REFUSED, no backup: " in out and why in out, (status, out)
        assert "sudo keisi-deploy-without-backup demo" in out, out

    with subtest("nothing there yet: build, backup, the check"):
        assert hub("build demo") == "keisi-build demo none"
        assert hub("backup demo") == "keisi-backup demo bad never"
        assert hub("backup plain") == "keisi-backup plain off"
        for request in ["build", "build nope", "build demo x", "build  demo", "build demo ", "BUILD demo", "build ../demo",
                        "backup", "backup nope", "backup demo x", "backup demo\nid", "Backup demo"]:
            status, out = box.execute(f"ssh {OPTS} -T -i /root/hub_key shiphub@localhost {shlex.quote(request)} </dev/null 2>/dev/null")
            assert (status, out) == (2, ""), (request, status, out)
        status, out = check()
        assert status == 0 and out == "demo: nothing to check yet: never deployed, and no database\n", (status, out)
        assert hub("backup demo") == "keisi-backup demo bad never"

    with subtest("a first release, with no database yet, needs no backup"):
        status, out, sha = ship(1, A, "v2026.12.12", "none")
        assert status == 0 and "has no database yet" in out, (status, out)
        mt = re.fullmatch(f"keisi-build demo {A} v2026.12.12 ({WHEN}) {sha}", hub("build demo"))
        assert mt, hub("build demo")
        assert hub("live demo") == f"keisi-live demo {A} v2026.12.12 {mt.group(1)}"
        status, out, _ = ship(1, A, "v2026.12.12", "none", app="plain")
        assert status == 0, out

    with subtest("the proof: restored from the bucket, and it matches"):
        box.wait_for_unit(LITESTREAM)
        note("one")
        status, out = check()
        assert status == 0 and out == "demo: ok, the off-site copy restores and matches\n", (status, out)
        assert box.succeed(f"stat -c '%U:%G %a' {STAMPS} {STAMP}").splitlines() == ["root:root 755", "root:root 644"]
        assert re.fullmatch(WHEN + "\n", box.succeed(f"cat {STAMP}"))
        assert hub("backup demo") == "keisi-backup demo ok " + box.succeed(f"cat {STAMP}").strip()
        # The app is not disturbed.
        note("two")
        assert state()["notes"] == ["one", "two"]
        # One app by name; an app with no check.
        box.succeed("keisi-backup-check demo | grep -qx 'demo: ok, the off-site copy restores and matches'")
        assert box.execute("keisi-backup-check plain")[0] == 2
        box.succeed("systemctl list-timers --all | grep -q keisi-backup-check-demo")
        box.fail("systemctl cat keisi-backup-check-plain.service")

    if INSTANCES:
        with subtest("two apps, each with a Litestream and a restore of its own"):
            assert box.execute("systemctl cat litestream.service")[0] != 0
            assert box.execute("test -e /etc/litestream.yml")[0] != 0
            assert box.execute("id keisi-backup-check")[0] != 0
            for app in ["demo", "other"]:
                assert box.succeed(f"id -Gn restore-{app}") == f"restore-{app}\n"
                # The credentials are in the environment file and nowhere else.
                unit = box.succeed(f"systemctl cat keisi-backup-check-{app}.service")
                assert f"EnvironmentFile=/run/keisi-rustfs/{app}.env\n" in unit, unit
                assert f"litestream-{app}.service" in box.succeed(f"systemctl show -p After --value keisi-backup-check-{app}.service")
                prove = re.search(r"/nix/store/\S+/bin/keisi-backup-prove", unit)
                assert prove, unit
                config = box.succeed(f"cat $(sed -n 's/^config=//p' {prove.group()})")
                assert f"/var/lib/apps/{app}/{app}.db" in config, config
                secret = box.succeed(f"sed -n 's/^LITESTREAM_SECRET_ACCESS_KEY=//p' /run/keisi-rustfs/{app}.env").strip()
                assert len(secret) > 8 and secret not in unit and secret not in config
            status, out, _ = ship(1, A, "v2026.12.12", "none", app="other")
            assert status == 0, out
            note("other's", app="other")
            status, out = box.execute("keisi-backup-check")
            assert status == 0 and out == "".join(f"{app}: ok, the off-site copy restores and matches\n" for app in ["demo", "other"]), (status, out)

        # Everyone who is not restore-other.
        strangers = ["restore-demo", "app-demo", "litestream-demo", "app-other", "litestream-other"]

        def freeze(on):
            # (systemctl freeze refuses a oneshot that has not finished.)
            box.succeed(f"echo {on} >/sys/fs/cgroup/system.slice/keisi-backup-check-other.service/cgroup.freeze")

        with subtest("no other user reads an app's restored copy"):
            # Its Litestream is stopped and the app writes on: the check finds
            # a difference and waits 10 s before its next try, with the copy
            # it restored still there. There it is frozen.
            box.succeed("systemctl stop litestream-other.service")
            note("not replicated", app="other")
            box.succeed("systemctl start --no-block keisi-backup-check-other.service")
            box.wait_until_succeeds("journalctl -o cat _SYSTEMD_INVOCATION_ID=$(systemctl show -p InvocationID --value keisi-backup-check-other.service) | grep -q 'other: try 1: .*the live database holds something else'", timeout=60)
            freeze(1)
            work = f"{STAMPS}/.work-other"
            modes = box.succeed(f"stat -c '%U:%G %a' {STAMPS} {work} {work}/restored {work}/live").splitlines()
            assert modes == ["root:root 755", "root:root 711", "restore-other:restore-other 700", "app-other:app-other 700"], modes
            box.succeed(as_unit("restore-other", f"sqlite3 -readonly {work}/restored/copy.db 'SELECT n FROM notes' | grep -qx \"other's\""))
            for who in strangers:
                box.fail(as_unit(who, f"cat {work}/restored/copy.db"))
                box.fail(as_unit(who, f"ls {work}/restored"))
            for who in ["restore-demo", "restore-other", "app-demo", "litestream-demo"]:
                box.fail(as_unit(who, f"ls {work}/live"))
            # demo's check is not held up by other's.
            box.succeed("keisi-backup-check demo")
            freeze(0)
            box.wait_until_succeeds("systemctl is-failed keisi-backup-check-other.service", timeout=120)
            box.succeed(f"test ! -e {work}")

        with subtest("no other user reads the credentials of an app's restore"):
            # With no bucket to reach, Litestream keeps trying.
            box.succeed("systemctl stop keisi-rustfs.service")
            box.succeed("systemctl start --no-block keisi-backup-check-other.service")
            pid = box.wait_until_succeeds("pgrep -u restore-other litestream", timeout=60).strip()
            freeze(1)
            box.succeed(as_unit("restore-other", f"grep -qa LITESTREAM_SECRET_ACCESS_KEY=. /proc/{pid}/environ"))
            for who in strangers:
                box.fail(as_unit(who, f"cat /proc/{pid}/environ"))
                box.fail(as_unit(who, f"kill -0 {pid}"))
            freeze(0)
            box.succeed("systemctl stop keisi-backup-check-other.service")
            box.succeed(f"test ! -e {STAMPS}/.work-other")
            box.succeed("systemctl start keisi-rustfs.service")
            box.wait_for_open_port(9000)
            box.succeed("systemctl start litestream-other.service")
            box.succeed("keisi-backup-check")

    with subtest("proven: deployed, with its snapshot"):
        status, out, sha = ship(2, B, "v2026.12.12.1", A)
        assert status == 0 and "off-site backup of demo was proven at" in out, (status, out)
        assert len(snapshots()) == 1, snapshots()
        assert hub("build demo").split()[2:4] == [B, "v2026.12.12.1"] and hub("build demo").split()[5] == sha

    with subtest("the app cannot make a stamp, or a way past it"):
        for cmd in [f"echo 2026-12-12T00:00:00Z >{STAMP}", f"rm -f {STAMP}", f"mv -f /dev/null {STAMP}", f"touch {STAMPS}/x",
                    f"mkdir {STAMPS}/.work-demo", "echo ok >/run/keisi-backup-check/demo",
                    "mkdir /run/keisi-deploy-without-backup", "keisi-deploy-without-backup demo",
                    "systemctl --no-ask-password start keisi-backup-check-demo.service"]:
            box.fail(as_user(cmd))
        # Nor see the bucket's credentials in the restore.
        box.succeed("grep -q LITESTREAM_SECRET_ACCESS_KEY=. /run/keisi-rustfs/demo.env")
        box.fail(as_user("cat /run/keisi-rustfs/demo.env"))
        # Everything the check runs as the app's user, watched as that user.
        # (Only the check: in this test the app's own environment has them.)
        box.succeed("cat >/tmp/watch.py <<'EOF'\n"
                    "import os, time\n"
                    "seen, end = 0, time.time() + 6\n"
                    "while time.time() < end:\n"
                    "    for p in os.listdir('/proc'):\n"
                    "        if p.isdigit() and int(p) != os.getpid():\n"
                    "            try:\n"
                    "                if 'keisi-backup-check' not in open(f'/proc/{p}/cgroup').read():\n"
                    "                    continue\n"
                    "                e = open(f'/proc/{p}/environ', 'rb').read()\n"
                    "            except OSError:\n"
                    "                continue\n"
                    "            seen += b'PATH=' in e\n"
                    "            assert b'LITESTREAM_SECRET' not in e, open(f'/proc/{p}/cmdline').read()\n"
                    "print('seen', seen)\n"
                    "EOF")
        box.succeed("systemd-run --unit=watch --property=Type=exec --property=RemainAfterExit=yes "
                    f"--uid={USER} --gid={USER} ${pkgs.python3}/bin/python3 /tmp/watch.py")
        box.succeed("for i in 1 2 3 4; do keisi-backup-check >&2; done")
        box.wait_until_succeeds("journalctl -u watch -o cat | grep -E 'seen [1-9]|Error'", timeout=30)
        print(box.succeed("journalctl -u watch -o cat"))
        box.succeed("test $(systemctl show -p ExecMainStatus --value watch) = 0")

    with subtest("a database nobody has open: what reading it leaves beside it is the app's"):
        box.succeed(f"systemctl stop app@demo.service {LITESTREAM}")
        box.succeed(as_user(f"sqlite3 {DATA}/demo.db 'PRAGMA wal_checkpoint(TRUNCATE);' >/dev/null"))
        box.succeed(f"test ! -e {DATA}/demo.db-shm")
        db = box.succeed(f"sha256sum <{DATA}/demo.db")
        status, out = check()
        assert status == 0, out
        assert box.succeed(f"sha256sum <{DATA}/demo.db") == db, "the check wrote to the live database"
        mode = box.succeed(f"stat -c '%U:%G %a' {DATA}/demo.db").strip()
        for f in box.succeed(f"ls -d {DATA}/demo.db-* || true").split():
            assert box.succeed(f"stat -c '%U:%G %a' {f}").strip() == mode, (f, mode)
        if PER_APP:
            # Litestream first: it opens what the check left there.
            box.succeed(f"systemctl start {LITESTREAM}")
            box.sleep(3)
            assert check()[0] == 0
            box.succeed("systemctl start app@demo.service")
        box.succeed(f"systemctl start app@demo.service {LITESTREAM}")
        note("three")
        assert check()[0] == 0

    with subtest("Litestream stops and the app writes on: the check fails, the old proof stays"):
        proven = box.succeed(f"cat {STAMP}").strip()
        box.succeed(f"systemctl stop {LITESTREAM}")
        note("four")
        status, out = check()
        assert status == 1 and out.startswith("demo: FAILED, the off-site copy restores, but the live database holds something else"), (status, out)
        assert f"last proven {proven}" in out, out
        box.succeed("systemctl is-failed keisi-backup-check-demo.service")
        assert box.succeed(f"cat {STAMP}").strip() == proven
        assert hub("backup demo") == f"keisi-backup demo ok {proven}"

    with subtest("that proof gets too old: backup says bad, and a deploy is refused"):
        old = box.succeed("date -u -d '27 hours ago' +%Y-%m-%dT%H:%M:%SZ").strip()
        box.succeed(f"echo {old} >{STAMP}")
        assert hub("backup demo") == f"keisi-backup demo bad {old}"
        live = hub("live demo")
        with untouched():
            status, out, _ = ship(3, C, "v2026.12.12.2", B)
            refused((status, out), f"the off-site backup of demo is not proven to be good (last: {old}; at most 26 hours ago")
            # It looked once more itself before it refused.
            assert "checking it now" in out and "replication is behind or has stopped" in out, out
            assert f"(is {LITESTREAM} running?)" in out, out
            status, out = deploy(3)
            refused((status, out), "the off-site backup of demo is not proven to be good")
            box.succeed("test -e /root/demo3.bin")  # to be run again
        assert hub("live demo") == live
        box.succeed("journalctl -t keisi-deploy -o cat | grep -q 'demo: REFUSED, no backup'")
        # An app without the check is deployed as ever.
        assert ship(2, B, "v2026.12.12.1", A, app="plain")[0] == 0

    with subtest("a stamp that says nothing is no proof"):
        future = box.succeed("date -u -d '10 minutes' +%Y-%m-%dT%H:%M:%SZ").strip()
        now = box.succeed("date -u +%Y-%m-%dT%H:%M:%SZ").strip()
        box.succeed(f"echo {now} >/root/good-stamp && chmod 644 /root/good-stamp && chmod 755 /root")
        for make in [f": >{STAMP}", f"echo yes >{STAMP}", f"printf {now} >{STAMP}", f"printf '{now}\\n{now}\\n' >{STAMP}",
                     f"echo 2026-13-45T00:00:00Z >{STAMP}", f"echo {future} >{STAMP}", f"printf '{now}\\n\\0' >{STAMP}",
                     f"rm {STAMP} && ln -s /root/good-stamp {STAMP}", f"rm {STAMP}", f"mkdir {STAMP}"]:
            box.succeed(make)
            assert hub("backup demo") == "keisi-backup demo bad never", make
        box.succeed(f"rmdir {STAMP} && chmod 700 /root && echo {now} >{STAMP}")
        assert hub("backup demo") == f"keisi-backup demo ok {now}"
        box.succeed(f"rm {STAMP}")

    with subtest("keisi-deploy-without-backup: one deploy, and only one"):
        assert box.execute("keisi-deploy-without-backup")[0] == 2
        assert box.execute("keisi-deploy-without-backup dmeo")[0] == 2
        assert box.execute("keisi-deploy-without-backup ../demo")[0] == 2
        box.succeed("test ! -e /run/keisi-deploy-without-backup")
        print(box.succeed("keisi-deploy-without-backup demo"))
        assert box.succeed("stat -c '%U %a' /run/keisi-deploy-without-backup").strip() == "root 700"
        before = snapshots()
        status, out, _ = ship(3, C, "v2026.12.12.2", B)
        assert status == 0 and "WARNING keisi-deploy-without-backup was run for demo" in out and "deploying WITHOUT a backup" in out, (status, out)
        # What it can back up, it still does.
        assert len(snapshots() - before) == 1, (before, snapshots())
        assert state()["notes"][-1] == "four"
        box.succeed("test ! -e /run/keisi-deploy-without-backup/demo")
        box.succeed("journalctl -t keisi-deploy -o cat | grep -q 'demo: WARNING .* ran keisi-deploy-without-backup'")
        box.succeed("journalctl -t keisi-deploy -o cat | grep -q 'demo: WARNING keisi-deploy-without-backup was run'")
        with untouched():
            refused(deploy(4), "the off-site backup of demo is not proven to be good (last: never")
        # After an hour it no longer counts, and is cleared away.
        box.succeed("keisi-deploy-without-backup demo && touch -d '61 minutes ago' /run/keisi-deploy-without-backup/demo")
        with untouched():
            status, out = deploy(4)
            refused((status, out), "is not proven to be good")
            assert "no longer counts" in out, out
        box.succeed("test ! -e /run/keisi-deploy-without-backup/demo")

    with subtest("the bucket cannot be reached: the check fails"):
        box.succeed("systemctl stop keisi-rustfs.service")
        status, out = check()
        assert status == 1 and "FAILED, the off-site copy cannot be restored; never proven" in out, (status, out)
        box.succeed("systemctl start keisi-rustfs.service")
        box.wait_for_open_port(9000)

    with subtest("Litestream is back: the next deploy finds that out by itself"):
        box.succeed(f"systemctl start {LITESTREAM}")
        status, out, _ = ship(4, D, "v2026.12.12.3", C)
        assert status == 0 and "checking it now" in out and "was proven at" in out, (status, out)
        assert hub("backup demo").startswith("keisi-backup demo ok ")

    with subtest("no snapshot, no deploy"):
        before = snapshots()
        # backups/ is something SQLite cannot write into.
        box.succeed(as_user(f"mv {DATA}/backups {DATA}/b && touch {DATA}/backups"))
        with untouched():
            refused(deploy(5), f"the backup of {DATA}/demo.db failed")
        box.succeed("keisi-deploy-without-backup demo")
        status, out = deploy(5)
        assert status == 0 and "deploying WITHOUT a backup" in out, (status, out)
        # Not the build ship recorded any more.
        assert hub("build demo") == "keisi-build demo unknown"
        with untouched():
            refused(deploy(6), f"the backup of {DATA}/demo.db failed")
        box.succeed(as_user(f"rm {DATA}/backups && mv {DATA}/b {DATA}/backups"))
        status, out = deploy(6)
        assert status == 0, out
        assert len(snapshots() - before) == 1

    with subtest("the database is gone, though it was backed up: refused"):
        box.succeed(f"systemctl stop app@demo.service {LITESTREAM}")
        box.succeed(as_user(f"mkdir {DATA}/away && mv {DATA}/demo.db* {DATA}/away/"))
        refused(deploy(7), "demo.db is not there, though its off-site backup was proven before")
        assert "FAILED, there is no database at" in check()[1]
        box.succeed(as_user(f"mv {DATA}/away/* {DATA}/"))
        box.succeed(f"systemctl start app@demo.service {LITESTREAM}")
        assert state()["notes"] == ["one", "two", "three", "four"]
        assert deploy(7)[0] == 0
  '';
}
