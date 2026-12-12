{ pkgs, self, sops-nix }:

# NixOS VM test of the `ship` user (modules/ship.nix): the ship key reaches
# keisi-deploy for a good upload, keeps and reads the live record
# (/var/lib/keisi-ship-live), and can do nothing else.
#
#   nix build .#checks.x86_64-linux.keisi-ship -L
#
# keisi-deploy is a stub that records how it was run and, when it succeeds,
# installs a release and points /opt/apps/<app>/current at it as the real one
# does (on a failure `current` stays where it was); the real one is run
# directly once, to check it never follows an app's symlinks as root. The
# real keisi-ship client is tested in keisi-infra (tools/tests/keisi-ship-test.sh).

let
  # Fixed test keys from nixpkgs (published; never used outside tests).
  keys = import "${pkgs.path}/nixos/tests/ssh-keys.nix" pkgs;

  realDeploy = pkgs.callPackage ../pkgs/keisi-deploy.nix { };

  stubDeploy = pkgs.writeShellScriptBin "keisi-deploy" ''
    set -eu
    out=/var/lib/keisi-stub
    mkdir -p "$out"
    {
      echo "uid=$(id -u)"
      echo "args=$*"
      echo "sha=$(sha256sum <"$2" | cut -d' ' -f1)"
      echo "dir=$(stat -c '%U %a' "$(dirname "$2")")"
      echo "cgroup=$(cat /proc/self/cgroup)"
    } >"$out/last"
    echo "keisi-deploy: stub deployed $1"
    rc=$(cat "$out/rc" 2>/dev/null || echo 0)
    if [ "$rc" = 0 ]; then
      # Like the real one: releases/<ts>/<app>, then flip current. A fresh
      # <ts> each time (the real one would reuse a second's directory).
      base=/opt/apps/$1
      ts=$(date +%Y%m%d-%H%M%S)
      while [ -e "$base/releases/$ts" ]; do sleep 0.2; ts=$(date +%Y%m%d-%H%M%S); done
      install -d "$base/releases/$ts"
      install -m0755 "$2" "$base/releases/$ts/$1"
      if [ -e "$out/current-to" ]; then
        ln -sfn "$(cat "$out/current-to")" "$base/current"
      else
        ln -sfn "$base/releases/$ts/$1" "$base/current"
      fi
    fi
    rm -f "$2"
    if [ -e "$out/sleep" ]; then sleep "$(cat "$out/sleep")"; fi
    exit "$rc"
  '';
in
pkgs.testers.runNixOSTest {
  name = "keisi-ship";

  nodes.box = { ... }: {
    imports = [
      self.nixosModules.base
      self.nixosModules.apps
      sops-nix.nixosModules.sops
    ];
    keisi.caddyEmail = "test@example.invalid";
    keisi.adminKeys = [ keys.snakeOilPublicKey ];
    keisi.shipKeys = [ keys.snakeOilEd25519PublicKey ];
    keisi.shipMaxBytes = 1048576; # 1 MiB, so "too large" is cheap to test
    services.keisi = {
      enable = true;
      apps = [ "demo" "other" "fresh" ]; # fresh: never deployed
      package = stubDeploy;
    };
    # apps.nix puts the caddy user in the apps group, which needs Caddy on
    # (real boxes always have it, through domains or wildcardDomain).
    services.caddy.enable = true;
  };

  testScript = ''
    import base64, hashlib, re, shlex

    box.wait_for_unit("multi-user.target")
    box.wait_for_unit("sshd.service")
    box.succeed("install -m600 ${keys.snakeOilEd25519PrivateKey} /root/ship_key")
    box.succeed("install -m600 ${keys.snakeOilPrivateKey} /root/admin_key")

    OPTS = "-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o IdentitiesOnly=yes -o BatchMode=yes -o LogLevel=ERROR"

    def ssh(cmd=None, stdin="/dev/null", key="/root/ship_key", user="ship", extra="-T"):
        remote = "" if cmd is None else shlex.quote(cmd)
        return box.execute(f"ssh {OPTS} {extra} -i {key} -- {user}@localhost {remote} <{stdin} 2>&1")

    def refused(cmd, **kw):
        status, out = ssh(cmd, **kw)
        assert status == 2 and "keisi-receive: refused" in out, f"{cmd!r}: status {status}, output {out!r}"
        return out

    def reset_stub():
        box.succeed("rm -rf /var/lib/keisi-stub && mkdir -p /var/lib/keisi-stub")

    def stub_ran():
        return box.execute("test -e /var/lib/keisi-stub/last")[0] == 0

    def no_temp_dirs():
        box.succeed("! ls -d /var/lib/keisi-ship/upload.* /tmp/keisi-ship.* 2>/dev/null")

    box.succeed("head -c 300000 /dev/urandom >/root/good.bin")
    good_sha = box.succeed("sha256sum </root/good.bin | cut -d' ' -f1").strip()
    assert len(good_sha) == 64

    COMMIT_A, COMMIT_B, COMMIT_C, COMMIT_D = ("a" * 40, "b" * 40, "c" * 40, "d" * 40)
    LIVE_DIR = "/var/lib/keisi-ship-live"

    with subtest("the ship user is not an admin"):
        groups = box.succeed("id -nG ship").split()
        assert "wheel" not in groups, groups
        listing = box.succeed("sudo -u ship /run/wrappers/bin/sudo -n -l")
        allowed = [l.strip() for l in listing.splitlines() if "NOPASSWD" in l]
        assert len(allowed) == 1 and allowed[0].startswith("(root) NOPASSWD: /nix/store/") \
            and allowed[0].endswith("/bin/keisi-ship-deploy"), listing
        box.fail("sudo -u ship /run/wrappers/bin/sudo -n /run/current-system/sw/bin/id")
        box.fail("sudo -u ship /run/wrappers/bin/sudo -n -s")

    with subtest("no shell, no command, no pty"):
        refused(None)
        status, out = ssh(None, extra="-tt")
        assert status != 0 and "PTY allocation request failed" in out, (status, out)
        status, out = ssh("id", extra="-tt")
        assert status != 0 and "uid=" not in out, (status, out)
        refused("id")
        refused("/bin/sh -i")
        refused("bash")
        refused("sudo -n id")
        refused("touch /tmp/pwned")
        refused("demo $(touch /tmp/pwned)")
        refused("demo `touch /tmp/pwned`")
        refused(f"demo {good_sha};touch /tmp/pwned")
        box.succeed("test ! -e /tmp/pwned")

    with subtest("malformed requests are refused before anything is read"):
        reset_stub()
        for cmd in [
            "demo",
            f"demo {good_sha.upper()}",
            f"demo {good_sha[:63]}",
            f"demo {good_sha}0",
            f"demo  {good_sha}",
            f" demo {good_sha}",
            f"demo {good_sha} ",
            f"demo {good_sha} extra",
            f"demo\t{good_sha}",
            f"Demo {good_sha}",
            f"../demo {good_sha}",
            f"demo/x {good_sha}",
            f"-demo {good_sha}",
            f"nope {good_sha}",
            f"bresson {good_sha}",
            f"demo {good_sha}\nid",
        ]:
            refused(cmd, stdin="/root/good.bin")
        assert not stub_ran()
        no_temp_dirs()

    with subtest("no forwarding, no subsystems"):
        status, out = ssh(None, extra="-W localhost:22")
        assert status != 0 and "SSH-2.0" not in out, (status, out)
        status, out = box.execute(f"sftp {OPTS} -i /root/ship_key -b /dev/null ship@localhost 2>&1")
        assert status != 0, out
        status, out = box.execute(f"scp -O {OPTS} -i /root/ship_key /root/good.bin ship@localhost:/tmp/x 2>&1")
        assert status != 0 and "keisi-receive: refused" in out, out
        status, out = box.execute(f"scp {OPTS} -i /root/ship_key /root/good.bin ship@localhost:/tmp/x 2>&1")
        assert status != 0, out
        status, out = ssh(f"demo {good_sha}", stdin="/root/good.bin", extra="-T -o ExitOnForwardFailure=yes -R 9999:localhost:22")
        assert status == 255 and "forwarding failed" in out, (status, out)
        box.fail("ss -ltn | grep -q ':9999 '")
        box.succeed("test ! -e /tmp/x")

    with subtest("the ship key is not an admin key, and admin keys still work"):
        status, out = ssh("true", user="deploy")
        assert status == 255, (status, out)
        box.succeed(f"ssh {OPTS} -T -i /root/admin_key deploy@localhost sudo -n true </dev/null")

    with subtest("a good upload reaches keisi-deploy, as root, in its own unit"):
        reset_stub()
        status, out = ssh(f"demo {good_sha}", stdin="/root/good.bin")
        assert status == 0, (status, out)
        assert "keisi-ship: upload verified; deploying" in out, out
        assert "keisi-deploy: stub deployed demo" in out, out
        last = dict(l.split("=", 1) for l in box.succeed("cat /var/lib/keisi-stub/last").splitlines())
        assert last["uid"] == "0", last
        assert last["sha"] == good_sha, last
        assert last["dir"] == "root 700", last
        app, path = last["args"].split(" ")
        assert app == "demo" and path.startswith("/var/lib/keisi-ship/upload.") and path.endswith("/demo.bin"), last
        assert "keisi-deploy-demo.service" in last["cgroup"], last
        no_temp_dirs()

    with subtest("the client's environment is not passed on"):
        reset_stub()
        box.succeed("printf 'touch /tmp/pwned-env\\n' >/tmp/evil-env && chmod 644 /tmp/evil-env")
        status, out = ssh(f"demo {good_sha}", stdin="/root/good.bin",
                          extra="-T -o SetEnv='BASH_ENV=/tmp/evil-env ENV=/tmp/evil-env LD_PRELOAD=/tmp/evil-env SSH_ORIGINAL_COMMAND=id'")
        assert status == 0 and "keisi-deploy: stub deployed demo" in out, (status, out)
        box.succeed("test ! -e /tmp/pwned-env")

    with subtest("an upload cut short is not deployed"):
        reset_stub()
        status, out = box.execute(f"head -c 1000 /root/good.bin | ssh {OPTS} -T -i /root/ship_key -- ship@localhost 'demo {good_sha}' 2>&1")
        assert status == 97 and "does not match SHA-256" in out, (status, out)
        assert not stub_ran()
        no_temp_dirs()

    with subtest("one deploy per app at a time"):
        reset_stub()
        box.succeed("echo 8 >/var/lib/keisi-stub/sleep")
        box.succeed(f"(ssh {OPTS} -T -i /root/ship_key -- ship@localhost 'demo {good_sha}' </root/good.bin >/root/first.out 2>&1; echo $? >/root/first.rc) >/dev/null 2>&1 &")
        box.wait_until_succeeds("test -e /var/lib/keisi-stub/last")
        status, out = ssh(f"demo {good_sha}", stdin="/root/good.bin")
        assert status == 75 and "a deploy of demo is already under way on this box; nothing deployed" in out, (status, out)
        # another app is not held up
        box.succeed("rm /var/lib/keisi-stub/sleep")
        status, out = ssh(f"other {good_sha}", stdin="/root/good.bin")
        assert status == 0, (status, out)
        box.wait_until_succeeds("test -s /root/first.rc")
        assert box.succeed("cat /root/first.rc").strip() == "0", box.succeed("cat /root/first.out")
        no_temp_dirs()

    with subtest("keisi-deploy's status comes back"):
        reset_stub()
        box.succeed("echo 3 >/var/lib/keisi-stub/rc")
        status, out = ssh(f"other {good_sha}", stdin="/root/good.bin")
        assert status == 3 and "keisi-deploy: stub deployed other" in out, (status, out)
        # ... except the codes keisi-ship reads as "nothing deployed"
        for code in ["2", "75", "76", "97", "255"]:
            box.succeed(f"echo {code} >/var/lib/keisi-stub/rc")
            status, out = ssh(f"other {good_sha}", stdin="/root/good.bin")
            assert status == 1 and "keisi-deploy: stub deployed other" in out, (code, status, out)
        no_temp_dirs()

    with subtest("a damaged upload is not deployed"):
        reset_stub()
        box.succeed("cp /root/good.bin /root/bad.bin && printf x >>/root/bad.bin")
        status, out = ssh(f"demo {good_sha}", stdin="/root/bad.bin")
        assert status == 97, (status, out)
        assert f"keisi-ship: the upload does not match SHA-256 {good_sha}; nothing deployed" in out, out
        assert "upload verified" not in out, out
        assert not stub_ran()
        no_temp_dirs()

    with subtest("an empty or oversized upload is not deployed"):
        reset_stub()
        empty_sha = hashlib.sha256(b"").hexdigest()
        status, out = ssh(f"demo {empty_sha}")
        assert status == 97 and "the upload is empty" in out, (status, out)
        box.succeed("head -c 1048577 /dev/zero >/root/big.bin")
        big_sha = box.succeed("sha256sum </root/big.bin | cut -d' ' -f1").strip()
        status, out = ssh(f"demo {big_sha}", stdin="/root/big.bin")
        assert status == 97 and "larger than 1048576 bytes" in out, (status, out)
        box.succeed("head -c 1048576 /dev/zero >/root/max.bin")
        max_sha = box.succeed("sha256sum </root/max.bin | cut -d' ' -f1").strip()
        assert not stub_ran()
        status, out = ssh(f"demo {max_sha}", stdin="/root/max.bin")
        assert status == 0 and "upload verified" in out, (status, out)
        no_temp_dirs()

    with subtest("keisi-ship-deploy checks its arguments again"):
        reset_stub()
        deploy = box.succeed("grep -o '/nix/store/[^ ]*/bin/keisi-ship-deploy' /etc/sudoers").strip().splitlines()[0]
        for args in [
            "",
            "demo",
            f"nope {good_sha}",
            f"'demo;id' {good_sha}",
            f"demo {good_sha.upper()}",
            f"demo {good_sha} extra",
            f"demo {good_sha} {COMMIT_A} v2026.12.09",
            f"demo {good_sha} {COMMIT_A} v2026.12.09 none extra",
            f"demo {good_sha} {COMMIT_A.upper()} v2026.12.09 none",
            f"demo {good_sha} {COMMIT_A[:39]} v2026.12.09 none",
            f"demo {good_sha} {COMMIT_A} 2026.12.09 none",
            f"demo {good_sha} {COMMIT_A} v2026.12.9 none",
            f"demo {good_sha} {COMMIT_A} v2026.12.09.1234 none",
            f"demo {good_sha} {COMMIT_A} v2026.12.09 None",
            f'demo {good_sha} {COMMIT_A} v2026.12.09 ""',
            f"demo {good_sha} {COMMIT_A} v2026.12.09 {COMMIT_A[:12]}",
            f"'demo;id' {good_sha} {COMMIT_A} v2026.12.09 none",
            f"nope {good_sha} {COMMIT_A} v2026.12.09 none",
        ]:
            status, out = box.execute(f"sudo -u ship /run/wrappers/bin/sudo -n {deploy} {args} </root/good.bin 2>&1")
            assert status == 2 and "keisi-ship-deploy: refused" in out, (args, status, out)
        assert not stub_ran()
        no_temp_dirs()

    def live(app):
        """`live <app>` over the ship key: exactly one line on stdout, nothing on stderr."""
        status, out = box.execute(f"ssh {OPTS} -T -i /root/ship_key -- ship@localhost {shlex.quote('live ' + app)} </dev/null 2>/root/live.err")
        err = box.succeed("cat /root/live.err")
        assert status == 0 and err == "", (app, status, out, err)
        assert out.endswith("\n") and out.count("\n") == 1, (app, out)
        return out[:-1]

    def ship5(app, commit, tag, expect, stdin="/root/good.bin"):
        return ssh(f"{app} {good_sha} {commit} {tag} {expect}", stdin=stdin)

    def current(app):
        return box.succeed(f"readlink /opt/apps/{app}/current").strip()

    def record(app):
        return box.succeed(f"cat {LIVE_DIR}/{app}")

    WHEN = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")

    def assert_live(app, commit, tag):
        # `live` prints commit, tag and time only: not the release or sha256.
        words = live(app).split(" ")
        assert words[:4] == ["keisi-live", app, commit, tag] and len(words) == 5, words
        assert WHEN.fullmatch(words[4]), words
        assert record(app) == f"{commit} {tag} {words[4]} {current(app)} {good_sha}\n", (record(app), current(app))
        # The release the stub installed is the uploaded bytes.
        assert box.succeed(f"sha256sum <{current(app)} | cut -d' ' -f1").strip() == good_sha

    with subtest("live record: the directory is root's, and ship cannot write it"):
        assert box.succeed(f"stat -c '%U %G %a %F' {LIVE_DIR}").strip() == "root root 755 directory"
        box.fail(f"sudo -u ship touch {LIVE_DIR}/demo")
        box.fail(f"sudo -u ship ln -s /tmp {LIVE_DIR}/demo")
        box.fail(f"sudo -u ship mkdir {LIVE_DIR}/x")
        box.succeed(f"test -z \"$(ls -A {LIVE_DIR})\"")

    with subtest("live: none only when there is no record and nothing live"):
        box.succeed("test ! -e /opt/apps/fresh && test ! -L /opt/apps/fresh")
        assert live("fresh") == "keisi-live fresh none"
        box.succeed("install -d -m 0755 /opt/apps/fresh")
        assert live("fresh") == "keisi-live fresh none"
        # A dangling `current`: something was deployed.
        box.succeed("ln -s /opt/apps/fresh/releases/20260101-000000/fresh /opt/apps/fresh/current")
        assert live("fresh") == "keisi-live fresh unknown"
        # A release and `current` made by hand.
        box.succeed("install -D -m 0755 /root/good.bin /opt/apps/fresh/releases/20260101-000000/fresh")
        assert live("fresh") == "keisi-live fresh unknown"
        # ship cannot look in the app's directory: a missing `current` proves nothing.
        box.succeed("rm -rf /opt/apps/fresh/current /opt/apps/fresh/releases && chmod 0700 /opt/apps/fresh")
        assert live("fresh") == "keisi-live fresh unknown"
        box.succeed("chmod 0755 /opt/apps/fresh")
        assert live("fresh") == "keisi-live fresh none"
        box.succeed("rm -rf /opt/apps/fresh")
        # Earlier (legacy) deploys left `current` in place, but no record:
        # running for a while without a record is unknown, not none.
        box.succeed("test -L /opt/apps/demo/current && test -L /opt/apps/other/current")
        assert live("demo") == "keisi-live demo unknown"
        assert live("other") == "keisi-live other unknown"
        reset_stub()
        cur = current("other")
        status, out = ship5("other", COMMIT_A, "v2026.12.09", "none")
        assert status == 76, (status, out)
        assert "keisi-ship: other's record changed: expected none, it is unknown; nothing deployed" in out, out
        assert not stub_ran() and current("other") == cur
        reset_stub()
        status, out = ship5("other", COMMIT_A, "v2026.12.09", "unknown")
        assert status == 0 and "keisi-ship: recorded" in out, (status, out)
        assert_live("other", COMMIT_A, "v2026.12.09")
        no_temp_dirs()

    with subtest("a deploy that expects none records commit, tag and time"):
        # Nothing live for demo any more.
        box.succeed("rm -rf /opt/apps/demo")
        assert live("demo") == "keisi-live demo none"
        reset_stub()
        status, out = ship5("demo", COMMIT_A, "v2026.12.09", "none")
        assert status == 0, (status, out)
        assert "keisi-deploy: stub deployed demo" in out, out
        assert f"keisi-ship: recorded {COMMIT_A} v2026.12.09 as live for demo" in out, out
        last = dict(l.split("=", 1) for l in box.succeed("cat /var/lib/keisi-stub/last").splitlines())
        assert last["sha"] == good_sha and last["args"].startswith("demo /var/lib/keisi-ship/upload."), last
        assert_live("demo", COMMIT_A, "v2026.12.09")
        assert re.fullmatch(r"/opt/apps/demo/releases/[0-9]{8}-[0-9]{6}/demo", current("demo")), current("demo")
        assert box.succeed(f"stat -c '%U %G %a %F' {LIVE_DIR}/demo").strip() == "root root 644 regular file"
        assert box.succeed(f"ls -A {LIVE_DIR}").split() == ["demo", "other"]  # no temp files left
        assert_live("other", COMMIT_A, "v2026.12.09")
        box.succeed(f"journalctl -t keisi-ship | grep -q 'demo: recorded {COMMIT_A} v2026.12.09'")
        no_temp_dirs()

    with subtest("a stale expect is refused with 76 before anything is read"):
        cur, rec = current("demo"), record("demo")
        for expect in ["none", "unknown", COMMIT_B]:
            reset_stub()
            status, out = ship5("demo", COMMIT_B, "v2026.12.10", expect)
            assert status == 76, (expect, status, out)
            assert f"keisi-ship: demo's record changed: expected {expect}, it is {COMMIT_A}; nothing deployed" in out, out
            assert "upload verified" not in out, out
            assert not stub_ran()
            assert current("demo") == cur and record("demo") == rec
            no_temp_dirs()
        # Not one byte of stdin was read: an upload that would be damaged
        # still gets 76, not 97.
        status, out = ship5("demo", COMMIT_B, "v2026.12.10", "none", stdin="/root/bad.bin")
        assert status == 76, (status, out)

    with subtest("the right expect deploys and moves the record"):
        reset_stub()
        status, out = ship5("demo", COMMIT_B, "v2026.12.10.1", COMMIT_A)
        assert status == 0, (status, out)
        assert_live("demo", COMMIT_B, "v2026.12.10.1")

    with subtest("a failed deploy leaves the state as it was"):
        cur, rec = current("demo"), record("demo")
        for code, want in [("3", 3), ("76", 1)]:
            reset_stub()
            box.succeed(f"echo {code} >/var/lib/keisi-stub/rc")
            status, out = ship5("demo", COMMIT_C, "v2026.12.11", COMMIT_B)
            assert status == want and "keisi-deploy: stub deployed demo" in out, (code, status, out)
            assert "recorded" not in out, out
            assert current("demo") == cur and record("demo") == rec
            assert_live("demo", COMMIT_B, "v2026.12.10.1")

    with subtest("a legacy deploy writes no record, and the state becomes unknown"):
        reset_stub()
        rec = record("demo")
        status, out = ssh(f"demo {good_sha}", stdin="/root/good.bin")
        assert status == 0 and "keisi-deploy: stub deployed demo" in out, (status, out)
        assert "recorded" not in out, out
        assert record("demo") == rec
        assert live("demo") == "keisi-live demo unknown"
        reset_stub()
        status, out = ship5("demo", COMMIT_C, "v2026.12.11", COMMIT_B)
        assert status == 76 and f"expected {COMMIT_B}, it is unknown; nothing deployed" in out, (status, out)
        assert not stub_ran()

    with subtest("expect unknown then deploys and records"):
        reset_stub()
        status, out = ship5("demo", COMMIT_C, "v2026.12.11", "unknown")
        assert status == 0, (status, out)
        assert_live("demo", COMMIT_C, "v2026.12.11")

    with subtest("current moved by hand: unknown"):
        cur = current("demo")
        other = [r for r in box.succeed("ls -d /opt/apps/demo/releases/*/demo").split() if r != cur][0]
        box.succeed(f"ln -sfn {other} /opt/apps/demo/current")
        assert live("demo") == "keisi-live demo unknown"
        box.succeed("rm /opt/apps/demo/current")
        assert live("demo") == "keisi-live demo unknown"
        box.succeed(f"ln -sfn {cur} /opt/apps/demo/current")
        assert_live("demo", COMMIT_C, "v2026.12.11")

    with subtest("a malformed record: unknown"):
        rec = record("demo")
        commit, tag, when, rel, sha = rec.rstrip("\n").split(" ")
        assert sha == good_sha, rec
        box.succeed(f"cp -p {LIVE_DIR}/demo /root/record.good")
        for bad in [
            rec.rstrip("\n"),                                   # no newline
            rec + "\n",                                         # two lines
            rec + rec,
            rec.replace("\n", " \n"),                           # trailing space
            rec.replace("\n", "\r\n"),
            " " + rec,
            rec.replace(" ", "  ", 1),
            f"{commit} {tag} {when} {rel}\n",                   # the old four fields
            f"{commit} {tag} {when}\n",
            f"{commit} {tag} {when} {rel} {sha} extra\n",       # six fields
            f"{commit} {tag} {when} {rel} {hashlib.sha256(b'x').hexdigest()}\n",  # wrong sha256
            f"{commit} {tag} {when} {rel} {sha.upper()}\n",
            f"{commit} {tag} {when} {rel} {sha[:63]}\n",
            f"{commit} {tag} {when} {sha} {rel}\n",
            f"{commit.upper()} {tag} {when} {rel} {sha}\n",
            f"{commit[:39]} {tag} {when} {rel} {sha}\n",
            f"{commit} 2026.12.11 {when} {rel} {sha}\n",
            f"{commit} {tag} 2026-12-09 {rel} {sha}\n",
            f"{commit} {tag} {when} {rel.replace('/demo/releases', '/other/releases')} {sha}\n",
            f"{commit} {tag} {when} {rel}/ {sha}\n",
            f"{commit} {tag} {when} {rel} {sha}\n".replace("\n", "\x00\n"),
            "",
        ]:
            b64 = base64.b64encode(bad.encode()).decode()
            box.succeed(f"echo {b64} | base64 -d >{LIVE_DIR}/demo")
            assert live("demo") == "keisi-live demo unknown", repr(bad)
        box.succeed(f"cp -p /root/record.good {LIVE_DIR}/demo")
        assert_live("demo", COMMIT_C, "v2026.12.11")

    with subtest("the same release path with other bytes: unknown"):
        rel = current("demo")
        box.succeed(f"cp -p {rel} /root/release.good")
        # Overwritten in place: `current` and the record's path still agree.
        box.succeed(f"printf x >>{rel}")
        assert current("demo") == rel
        assert live("demo") == "keisi-live demo unknown"
        reset_stub()
        status, out = ship5("demo", COMMIT_D, "v2026.12.12", COMMIT_C)
        assert status == 76 and "it is unknown" in out and not stub_ran(), (status, out)
        # The same bytes, but behind a symlink at the release path.
        box.succeed(f"cp -p /root/release.good /root/release.copy && rm {rel} && ln -s /root/release.copy {rel}")
        assert live("demo") == "keisi-live demo unknown"
        # A fifo there must not hang `live`.
        box.succeed(f"rm {rel} && mkfifo -m 755 {rel}")
        assert live("demo") == "keisi-live demo unknown"
        # Not readable by ship.
        box.succeed(f"rm {rel} && cp -p /root/release.good {rel} && chmod 700 {rel}")
        assert live("demo") == "keisi-live demo unknown"
        box.succeed(f"rm {rel} && cp -p /root/release.good {rel}")
        assert_live("demo", COMMIT_C, "v2026.12.11")

    with subtest("a symlinked record, or something else in its place: unknown"):
        box.succeed(f"mv {LIVE_DIR}/demo /root/record.real && ln -s /root/record.real {LIVE_DIR}/demo")
        assert live("demo") == "keisi-live demo unknown"
        reset_stub()
        status, out = ship5("demo", COMMIT_D, "v2026.12.12", COMMIT_C)
        assert status == 76 and "it is unknown" in out and not stub_ran(), (status, out)
        box.succeed(f"rm {LIVE_DIR}/demo && ln -s /nonexistent {LIVE_DIR}/demo")
        assert live("demo") == "keisi-live demo unknown"
        box.succeed(f"rm {LIVE_DIR}/demo && mkfifo -m 644 {LIVE_DIR}/demo")
        assert live("demo") == "keisi-live demo unknown"
        # A directory there: the deploy is live, the record cannot be written,
        # which is said loudly; the exit status is still keisi-deploy's 0.
        box.succeed(f"rm {LIVE_DIR}/demo && mkdir {LIVE_DIR}/demo")
        assert live("demo") == "keisi-live demo unknown"
        reset_stub()
        status, out = ship5("demo", COMMIT_D, "v2026.12.12", "unknown")
        assert status == 0 and "keisi-deploy: stub deployed demo" in out, (status, out)
        assert "keisi-ship: WARNING demo is live but its record was NOT written" in out, out
        assert live("demo") == "keisi-live demo unknown"
        box.succeed(f"rmdir {LIVE_DIR}/demo")
        assert box.succeed(f"ls -A {LIVE_DIR}").split() == ["other"], box.succeed(f"ls -lA {LIVE_DIR}")
        # No record, but demo is live: unknown.
        assert live("demo") == "keisi-live demo unknown"
        no_temp_dirs()

    with subtest("current that is not a release after the deploy: no record"):
        reset_stub()
        status, out = ship5("demo", COMMIT_D, "v2026.12.12", "unknown")
        assert status == 0, (status, out)
        assert_live("demo", COMMIT_D, "v2026.12.12")
        cur, rec = current("demo"), record("demo")
        # keisi-deploy says 0, but `current` is not releases/<ts>/demo.
        for odd in ["/opt/apps/demo/releases/x y/demo", "/opt/apps/other/releases/20261209-120000/other", "relative/demo"]:
            reset_stub()
            box.succeed(f"echo {shlex.quote(odd)} >/var/lib/keisi-stub/current-to")
            status, out = ship5("demo", COMMIT_A, "v2026.12.13", COMMIT_D)
            assert status == 0 and "keisi-deploy: stub deployed demo" in out, (odd, status, out)
            assert "keisi-ship: WARNING demo is live but its record was NOT written" in out and "is not a release of demo" in out, out
            assert "recorded" not in out, out
            assert record("demo") == rec
            assert live("demo") == "keisi-live demo unknown"
            box.succeed(f"ln -sfn {cur} /opt/apps/demo/current")
            assert_live("demo", COMMIT_D, "v2026.12.12")
        box.succeed("journalctl -t keisi-ship | grep -q 'WARNING .* is live but its record was NOT written'")

    with subtest("a dropped connection still deploys and records"):
        reset_stub()
        box.succeed("echo 6 >/var/lib/keisi-stub/sleep")
        box.succeed("rm -f /root/dropped.rc")
        # set +e: the driver's shell has errexit, and this ssh is meant to fail.
        box.succeed(f"(set +e; ssh {OPTS} -T -i /root/ship_key -- ship@localhost 'demo {good_sha} {COMMIT_A} v2026.12.14 {COMMIT_D}' </root/good.bin >/root/dropped.out 2>&1; echo $? >/root/dropped.rc) >/dev/null 2>&1 &")
        box.wait_until_succeeds("test -e /var/lib/keisi-stub/last")
        box.succeed("systemctl is-active --quiet keisi-deploy-demo")
        box.succeed("pkill -KILL -x ssh")
        box.wait_until_succeeds("test -s /root/dropped.rc", timeout=30)
        assert box.succeed("cat /root/dropped.rc").strip() != "0", box.succeed("cat /root/dropped.out")
        # The deploy goes on without its caller, then the record is written.
        box.succeed("systemctl is-active --quiet keisi-deploy-demo")
        box.wait_until_fails("systemctl is-active --quiet keisi-deploy-demo", timeout=60)
        # [k]: so pgrep does not find the shell running it.
        box.wait_until_fails("pgrep -f '/bin/[k]eisi-ship-deploy'", timeout=60)
        assert_live("demo", COMMIT_A, "v2026.12.14")
        box.succeed(f"journalctl -t keisi-ship | grep -q 'demo: recorded {COMMIT_A} v2026.12.14'")
        box.succeed("rm /var/lib/keisi-stub/sleep")
        no_temp_dirs()

    with subtest("live and the 5-word request refuse anything else, running nothing"):
        reset_stub()
        rec = record("demo")
        for cmd in [
            "live",
            "live ",
            "live nope",
            "live bresson",
            "live Demo",
            "LIVE demo",
            "live  demo",
            " live demo",
            "live demo ",
            "live demo extra",
            "live demo other",
            "live demo\nid",
            "live ../demo",
            f"live demo {good_sha}",
            f"demo {good_sha} {COMMIT_A}",
            f"demo {good_sha} {COMMIT_A} v2026.12.09",
            f"demo {good_sha} {COMMIT_A} v2026.12.09 none extra",
            f"demo {good_sha} {COMMIT_A.upper()} v2026.12.09 none",
            f"demo {good_sha} {COMMIT_A[:39]} v2026.12.09 none",
            f"demo {good_sha} {COMMIT_A}0 v2026.12.09 none",
            f"demo {good_sha} {COMMIT_A} 2026.12.09 none",
            f"demo {good_sha} {COMMIT_A} v2026.12.9 none",
            f"demo {good_sha} {COMMIT_A} v2026.12.09.1234 none",
            f"demo {good_sha} {COMMIT_A} v2026.12.09-rc1 none",
            f"demo {good_sha} {COMMIT_A} V2026.12.09 none",
            f"demo {good_sha} {COMMIT_A} v2026.12.09 None",
            f"demo {good_sha} {COMMIT_A} v2026.12.09 NONE",
            f"demo {good_sha} {COMMIT_A} v2026.12.09 {COMMIT_A[:12]}",
            f"demo {good_sha} {COMMIT_A} v2026.12.09 {COMMIT_A.upper()}",
            f"demo {good_sha} {COMMIT_A} v2026.12.09  none",
            f"demo {good_sha} {COMMIT_A} v2026.12.09 none\nid",
            f"nope {good_sha} {COMMIT_A} v2026.12.09 none",
            f"live {good_sha} {COMMIT_A} v2026.12.09 none",
        ]:
            refused(cmd, stdin="/root/good.bin")
        assert not stub_ran()
        assert record("demo") == rec
        assert box.succeed(f"ls -A {LIVE_DIR}").split() == ["demo", "other"]
        no_temp_dirs()

    with subtest("keisi-deploy never follows an app's symlinks as root"):
        # The stub's releases are not programs: without them the real
        # keisi-deploy has nothing to roll back to, and does not spend
        # minutes on failed restarts of one.
        box.succeed("rm -rf /opt/apps/demo /opt/apps/other")
        # The app (as `apps`) points backups/ at a root-only directory.
        box.succeed(
            "install -d -o apps -g apps -m 0750 /var/lib/apps /var/lib/apps/demo /var/lib/apps/other",
            "sudo -u apps sqlite3 /var/lib/apps/demo/demo.db 'create table t(x)'",
            "sudo -u apps sqlite3 /var/lib/apps/other/other.db 'create table t(x)'",
            "install -d -m 0700 /root/target",
            "for i in 1 2 3 4 5 6 7; do touch -d \"2020-01-0$i\" /root/target/old$i.db; done",
            "sudo -u apps ln -s /root/target /var/lib/apps/demo/backups",
            "printf 'not a program' >/root/demo.bin",
        )
        status, out = box.execute("${realDeploy}/bin/keisi-deploy demo /root/demo.bin 2>&1")
        # No backup, no deploy: 74, nothing live, no release left behind.
        assert status == 74 and "REFUSED, no backup: the backup of /var/lib/apps/demo/demo.db failed" in out, (status, out)
        box.succeed("test ! -e /opt/apps/demo/current && test -z \"$(ls -A /opt/apps/demo/releases)\"")
        assert box.succeed("stat -c '%U %a' /root/target").strip() == "root 700"
        assert box.succeed("ls /root/target | wc -l").strip() == "7", box.succeed("ls -l /root/target")
        # A normal backup still works, and is the app's own file.
        box.succeed("printf 'not a program' >/root/other.bin")
        status, out = box.execute("${realDeploy}/bin/keisi-deploy other /root/other.bin 2>&1")
        assert status == 1 and "no backup" not in out, (status, out)
        owner = box.succeed("stat -c %U /var/lib/apps/other/backups/other-*.db").strip()
        assert owner == "apps", owner

    with subtest("tmpfiles ages out upload leftovers, never the deploy locks"):
        box.succeed("test -e /var/lib/keisi-ship/demo.lock && test -e /var/lib/keisi-ship/other.lock")
        box.succeed("install -d -m 0700 /var/lib/keisi-ship/upload.leftover && touch /var/lib/keisi-ship/upload.leftover/demo.bin")
        # ctime cannot be backdated, so the clock goes forward instead.
        box.succeed("date -s '+3 days' && systemd-tmpfiles --clean; rc=$?; date -s '-3 days'; exit $rc")
        box.succeed("test ! -e /var/lib/keisi-ship/upload.leftover")
        box.succeed("test -e /var/lib/keisi-ship/demo.lock && test -e /var/lib/keisi-ship/other.lock")

    with subtest("the Match block forces keisi-receive even for a key without restrict"):
        box.succeed(
            "cp -rL /etc/ssh/authorized_keys.d /root/akd && chmod 755 /root/akd && chmod 644 /root/akd/*",
            "rm -rf /etc/ssh/authorized_keys.d && mv /root/akd /etc/ssh/authorized_keys.d",
            "echo '${keys.snakeOilPublicKey}' >>/etc/ssh/authorized_keys.d/ship",
        )
        out = refused("id", key="/root/admin_key")
        status, out = ssh("id", key="/root/admin_key", extra="-tt")
        assert status != 0 and "uid=" not in out, (status, out)
  '';
}
