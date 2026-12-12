{ pkgs, self, sops-nix }:

# NixOS VM test of the `shiphub` user (keisi.shipHub, modules/ship.nix):
# keisi-hub's key can ask `live <app>`, `build <app>`, `backup <app>` (off
# here: tests/backup-check.nix has one on) and `nonce <app>`, and deploy a binary
# only with a valid, current WebAuthn approval by an enrolled key over a
# statement naming this box, the app, the binary's SHA-256, commit, tag, the
# live commit it replaces and a nonce this box issued, used once; everything
# else is refused, before a byte of the binary is read.
# The `ship` user (keisi.shipKeys) on the same box keeps working as before.
# Neither box has keisi.shipHub.automatic (tests/keisi-ship-hub-auto.nix), so
# both refuse a deploy without an approval.
#
#   nix build .#checks.x86_64-linux.keisi-ship-hub -L
#
# Nodes: `box` has both keisi.shipKeys and keisi.shipHub; `hubonly` has only
# keisi.shipHub. Approvals are made in the VM by keisi-approve-testsign, a
# software authenticator (TEST ONLY), with the fixed keys below; an
# unenrolled key is generated in the test. keisi-deploy is a stub, as in
# tests/keisi-ship.nix. Times come from the VM's own clock.

let
  inherit (pkgs) lib;
  # Fixed test keys from nixpkgs (published; never used outside tests).
  keys = import "${pkgs.path}/nixos/tests/ssh-keys.nix" pkgs;

  testsign = pkgs.callPackage ../pkgs/keisi-approve-testsign.nix { };

  # keisi-hub's ssh key, made for this test only (published here; never
  # used anywhere else).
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

  # Two approval keys, made with `keisi-approve-testsign keygen` for this
  # test only: the private key file, and the enrolled keys file line.
  approvalA = {
    private = pkgs.writeText "approval_a" "keisi-testsign-v1 XTymnkmML0_c4FVJGBh4TdygjZgbYaKfZM2v4Yime74 dyaHLDqVABNTST4nKnwXM6vHJtpmtUXwbiQJgknNOhM\n";
    line = "yubikey-a XTymnkmML0_c4FVJGBh4TdygjZgbYaKfZM2v4Yime74 BAudFiAtv-Mp7sIVn3bCtOL1sWLAwjs9ajtnxSUE-gp5uRk_RKj2PIuFrNIezRkH1sBqDBQYbBS4kglV5_Ng9oU";
  };
  approvalB = {
    private = pkgs.writeText "approval_b" "keisi-testsign-v1 rRLC884HFqgqmeT0RXEqHeMpf_rxUUrAAGgNJCxo6pQ GsAWUztyCbnwkEY47j0Lb9TJRUsHc5EQ40F0VK8RPh4\n";
    line = "yubikey-b rRLC884HFqgqmeT0RXEqHeMpf_rxUUrAAGgNJCxo6pQ BG5to-z0S6PC8IBwwWoY5L_D6tYoqJX4SLQXsL51CJMZ3ekp5AU3Of6cLk-UDkF34jodp0O27HG-UFBdsrmGvGw";
  };
  toKey = line:
    let f = lib.splitString " " line;
    in { name = builtins.elemAt f 0; credentialId = builtins.elemAt f 1; publicKey = builtins.elemAt f 2; };

  rpId = "keisi-hub.test.ts.net";
  origin = "https://keisi-hub.test.ts.net";

  # Records each run (runs), fails with the status in rc (and then leaves
  # `current` alone), and sleeps if asked.
  stubDeploy = pkgs.writeShellScriptBin "keisi-deploy" ''
    set -eu
    out=/var/lib/keisi-stub
    mkdir -p "$out"
    {
      echo "uid=$(id -u)"
      echo "args=$*"
      echo "sha=$(sha256sum <"$2" | cut -d' ' -f1)"
    } >"$out/last"
    echo run >>"$out/runs"
    echo "keisi-deploy: stub deployed $1"
    rc=$(cat "$out/rc" 2>/dev/null || echo 0)
    if [ "$rc" = 0 ]; then
      base=/opt/apps/$1
      ts=$(date +%Y%m%d-%H%M%S)
      while [ -e "$base/releases/$ts" ]; do sleep 0.2; ts=$(date +%Y%m%d-%H%M%S); done
      install -d "$base/releases/$ts"
      install -m0755 "$2" "$base/releases/$ts/$1"
      ln -sfn "$base/releases/$ts/$1" "$base/current"
    fi
    rm -f "$2"
    if [ -e "$out/sleep" ]; then sleep "$(cat "$out/sleep")"; fi
    exit "$rc"
  '';

  boxModule = apps: { ... }: {
    imports = [
      self.nixosModules.base
      self.nixosModules.apps
      sops-nix.nixosModules.sops
    ];
    keisi.caddyEmail = "test@example.invalid";
    keisi.adminKeys = [ keys.snakeOilPublicKey ];
    keisi.shipHub = {
      keys = [ hubKey.public ];
      approvalKeys = [ (toKey approvalA.line) (toKey approvalB.line) ];
      inherit rpId origin;
    };
    services.keisi = {
      enable = true;
      inherit apps;
      package = stubDeploy;
    };
    services.caddy.enable = true;
  };
in
pkgs.testers.runNixOSTest {
  name = "keisi-ship-hub";

  # box: the ship and shiphub users, user verification required (the
  # default). hubonly: shiphub only, user verification not required.
  nodes.box = { ... }: {
    imports = [ (boxModule [ "demo" "other" ]) ];
    keisi.shipKeys = [ keys.snakeOilEd25519PublicKey ];
  };
  nodes.hubonly = { ... }: {
    imports = [ (boxModule [ "solo" ]) ];
    keisi.shipHub.requireUserVerification = false;
  };

  testScript = ''
    import re, shlex

    start_all()
    for m in (box, hubonly):
        m.wait_for_unit("multi-user.target")
        m.wait_for_unit("sshd.service")
        m.succeed(
            "install -m600 ${hubKey.private} /root/hub_key",
            "install -m600 ${approvalA.private} /root/approval_a",
            "install -m600 ${approvalB.private} /root/approval_b",
        )
    box.succeed("install -m600 ${keys.snakeOilEd25519PrivateKey} /root/ship_key")
    box.succeed("install -m600 ${keys.snakeOilPrivateKey} /root/admin_key")

    TS = "${testsign}/bin/keisi-approve-testsign"
    RP = "${rpId}"
    ORIGIN = "${origin}"
    OPTS = "-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o IdentitiesOnly=yes -o BatchMode=yes -o LogLevel=ERROR"
    LIVE_DIR = "/var/lib/keisi-ship-live"
    NONCES = "/var/lib/keisi-ship-hub/nonces"
    USED = "/var/lib/keisi-ship-hub/used"
    NONCE_REFUSED = "keisi-hub-deploy: nonce unknown, expired or already used; nothing deployed"
    COMMIT_A, COMMIT_B, COMMIT_C, COMMIT_D, COMMIT_E = ("a" * 40, "b" * 40, "c" * 40, "d" * 40, "e" * 40)

    def ssh(cmd=None, stdin="/dev/null", key="/root/hub_key", user="shiphub", extra="-T", m=box):
        remote = "" if cmd is None else shlex.quote(cmd)
        return m.execute(f"ssh {OPTS} {extra} -i {key} -- {user}@localhost {remote} <{stdin} 2>&1")

    def refused(cmd, prog="keisi-receive-hub", **kw):
        status, out = ssh(cmd, **kw)
        assert status == 2 and f"{prog}: refused" in out, f"{cmd!r}: status {status}, output {out!r}"
        return out

    def reset_stub(m=box):
        m.succeed("rm -rf /var/lib/keisi-stub && mkdir -p /var/lib/keisi-stub")

    def stub_ran(m=box):
        return m.execute("test -e /var/lib/keisi-stub/last")[0] == 0

    def stub_runs(m=box):
        return int(m.succeed("cat /var/lib/keisi-stub/runs 2>/dev/null | wc -l").strip())

    def no_temp_dirs(m=box):
        m.succeed("! ls -d /var/lib/keisi-ship/upload.* 2>/dev/null")

    def now(m=box):
        return int(m.succeed("date +%s").strip())

    def clear_nonces(m=box):
        m.succeed(f"find {NONCES} -mindepth 1 -maxdepth 1 -name '*.*' -delete")

    def live(app, m=box, user="shiphub", key="/root/hub_key"):
        status, out = m.execute(f"ssh {OPTS} -T -i {key} -- {user}@localhost {shlex.quote('live ' + app)} </dev/null 2>/root/live.err")
        err = m.succeed("cat /root/live.err")
        assert status == 0 and err == "", (app, status, out, err)
        assert out.endswith("\n") and out.count("\n") == 1, (app, out)
        return out[:-1]

    def get_nonce(app, m=box):
        status, out = m.execute(f"ssh {OPTS} -T -i /root/hub_key -- shiphub@localhost {shlex.quote('nonce ' + app)} </dev/null 2>/root/nonce.err")
        err = m.succeed("cat /root/nonce.err")
        assert status == 0 and err == "", (app, status, out, err)
        mt = re.fullmatch(f"keisi-nonce {app} ([0-9a-f]{{32}})\n", out)
        assert mt, out
        return mt.group(1)

    def record(app, m=box):
        return m.succeed(f"cat {LIVE_DIR}/{app}")

    def current(app, m=box):
        return m.succeed(f"readlink /opt/apps/{app}/current").strip()

    def assert_live(app, commit, tag, sha, m=box):
        for user, key in [("shiphub", "/root/hub_key")] + ([("ship", "/root/ship_key")] if m is box else []):
            words = live(app, m=m, user=user, key=key).split(" ")
            assert words[:4] == ["keisi-live", app, commit, tag] and len(words) == 5, (user, words)
        assert record(app, m) == f"{commit} {tag} {words[4]} {current(app, m)} {sha}\n", record(app, m)
        status, out = ssh(f"build {app}", m=m)
        assert (status, out) == (0, f"keisi-build {app} {commit} {tag} {words[4]} {sha}\n"), (status, out)
        assert m.succeed(f"sha256sum <{current(app, m)} | cut -d' ' -f1").strip() == sha

    def statement(target, app, sha, commit, tag, expect, notafter, nonce):
        return f"keisi-approve-v1 {target} {app} {sha} {commit} {tag} {expect} {notafter} {nonce}"

    def assertion(st, key="/root/approval_a", opts="", rp=RP, origin=ORIGIN, m=box):
        out = m.succeed(f"{TS} sign {opts} {key} {shlex.quote(rp)} {shlex.quote(origin)} {shlex.quote(st)}").strip()
        assert len(out.split(" ")) == 4, out
        return out

    def approved(app, sha, commit, tag, expect, notafter=None, nonce=None, signed=None, m=box, target=None, **kw):
        """A request line, with a fresh nonce for app unless one is given;
        `signed` overrides fields of the statement the key signs."""
        na = notafter if notafter is not None else now(m) + 600
        n = nonce if nonce is not None else get_nonce(app, m)
        s = dict(target=target or m.name, app=app, sha=sha, commit=commit, tag=tag, expect=expect, notafter=na, nonce=n)
        s.update(signed or {})
        return f"approved {app} {sha} {commit} {tag} {expect} {na} {n} " + assertion(statement(**s), m=m, **kw)

    def fields_of(line):
        return line.split(" ", 1)[1]

    box.succeed("head -c 300000 /dev/urandom >/root/good.bin")
    good_sha = box.succeed("sha256sum </root/good.bin | cut -d' ' -f1").strip()
    box.succeed("head -c 200000 /dev/urandom >/root/swap.bin")
    swap_sha = box.succeed("sha256sum </root/swap.bin | cut -d' ' -f1").strip()
    box.succeed("cp /root/good.bin /root/bad.bin && printf x >>/root/bad.bin")
    hub_deploy = box.succeed("grep -o '/nix/store/[^ ]*/bin/keisi-hub-deploy' /etc/sudoers").strip().splitlines()[0]
    ship_deploy = box.succeed("grep -o '/nix/store/[^ ]*/bin/keisi-ship-deploy' /etc/sudoers").strip().splitlines()[0]
    receive_hub = box.succeed("grep -o '/nix/store/[^\"]*/bin/keisi-receive-hub' /etc/ssh/authorized_keys.d/shiphub").strip()

    with subtest("sshd forces each user's own command, and the Match blocks are in order"):
        cfg = box.succeed("cat /etc/ssh/sshd_config")
        i_ship, i_hub = cfg.index("Match User ship\n"), cfg.index("Match User shiphub\n")
        assert i_ship < i_hub, cfg
        # Each block runs to its own `Match all`; nothing but Match blocks after them.
        assert cfg.index("Match all\n", i_ship) < i_hub, cfg
        assert "Match all\n" in cfg[i_hub:], cfg
        def effective(user):
            out = box.succeed(f"sshd -T -C user={user},host=localhost,addr=127.0.0.1 -f /etc/ssh/sshd_config")
            # Keywords are printed in mixed case by newer sshd.
            return {k.lower(): v for k, v in ((l.split(" ", 1) + [""])[:2] for l in out.splitlines())}
        ship_cfg, hub_cfg, deploy_cfg = effective("ship"), effective("shiphub"), effective("deploy")
        assert ship_cfg["forcecommand"].endswith("-keisi-receive/bin/keisi-receive"), ship_cfg["forcecommand"]
        assert hub_cfg["forcecommand"] == receive_hub, hub_cfg["forcecommand"]
        assert deploy_cfg.get("forcecommand", "none") == "none", deploy_cfg.get("forcecommand")
        for c in (ship_cfg, hub_cfg):
            assert c["permittty"] == "no" and c["disableforwarding"] == "yes" and c["allowtcpforwarding"] == "no", c
            assert c["authorizedkeysfile"] == "/etc/ssh/authorized_keys.d/%u" and c["permituserrc"] == "no", c
            assert c["authenticationmethods"] == "publickey" and c["x11forwarding"] == "no" and c["permittunnel"] == "no", c
        assert deploy_cfg["permittty"] == "yes", deploy_cfg["permittty"]
        # The keys' own lines force the same commands.
        assert box.succeed("cat /etc/ssh/authorized_keys.d/shiphub").startswith(f'restrict,command="{hub_cfg["forcecommand"]}" ssh-ed25519 ')
        assert box.succeed("cat /etc/ssh/authorized_keys.d/ship").startswith(f'restrict,command="{ship_cfg["forcecommand"]}" ssh-ed25519 ')

    with subtest("sudo: each user reaches only its own root command"):
        for user, prog in [("ship", "keisi-ship-deploy"), ("shiphub", "keisi-hub-deploy")]:
            assert "wheel" not in box.succeed(f"id -nG {user}").split()
            listing = box.succeed(f"sudo -u {user} /run/wrappers/bin/sudo -n -l")
            allowed = [l.strip() for l in listing.splitlines() if "NOPASSWD" in l]
            assert len(allowed) == 1 and allowed[0].startswith("(root) NOPASSWD: /nix/store/") \
                and allowed[0].endswith(f"/bin/{prog}"), (user, listing)
            box.fail(f"sudo -u {user} /run/wrappers/bin/sudo -n /run/current-system/sw/bin/id")
            box.fail(f"sudo -u {user} /run/wrappers/bin/sudo -n -s")
        status, out = box.execute(f"sudo -u shiphub /run/wrappers/bin/sudo -n {ship_deploy} demo {good_sha} </root/good.bin 2>&1")
        assert status != 0 and "keisi-ship" not in out, (status, out)
        status, out = box.execute(f"sudo -u ship /run/wrappers/bin/sudo -n {hub_deploy} demo {good_sha} </root/good.bin 2>&1")
        assert status != 0 and "keisi-hub-deploy" not in out, (status, out)
        # The verifier's user: no groups but its own, no sudo, no login.
        assert box.succeed("id -nG shiphub-verify").split() == ["shiphub-verify"]
        box.fail("sudo -u shiphub-verify /run/wrappers/bin/sudo -n true")
        assert box.succeed("getent passwd shiphub-verify").strip().endswith("/nologin")
        assert not stub_ran()

    with subtest("the nonce and used directories"):
        assert box.succeed("stat -c '%U %G %a' /var/lib/keisi-ship-hub").strip() == "root root 755"
        assert box.succeed(f"stat -c '%U %G %a' {NONCES}").strip() == "shiphub shiphub 700"
        assert box.succeed(f"stat -c '%U %G %a' {USED}").strip() == "root root 700"
        box.fail(f"sudo -u shiphub ls {USED}")
        box.fail("sudo -u shiphub mv /var/lib/keisi-ship-hub/nonces /var/lib/keisi-ship-hub/x")

    with subtest("shiphub gets no shell, no pty, no forwarding"):
        refused(None)
        status, out = ssh(None, extra="-tt")
        assert status != 0 and "PTY allocation request failed" in out, (status, out)
        status, out = ssh("id", extra="-tt")
        assert status != 0 and "uid=" not in out, (status, out)
        for cmd in ["id", "/bin/sh -i", "bash", "sudo -n id", "touch /tmp/pwned", "live demo;touch /tmp/pwned",
                    "live $(touch /tmp/pwned)", "approved `touch /tmp/pwned`", "nonce demo;touch /tmp/pwned"]:
            refused(cmd)
        status, out = ssh(None, extra="-W localhost:22")
        assert status != 0 and "SSH-2.0" not in out, (status, out)
        status, out = box.execute(f"sftp {OPTS} -i /root/hub_key -b /dev/null shiphub@localhost 2>&1")
        assert status != 0, out
        status, out = box.execute(f"scp -O {OPTS} -i /root/hub_key /root/good.bin shiphub@localhost:/tmp/x 2>&1")
        assert status != 0 and "keisi-receive-hub: refused" in out, out
        status, out = ssh("live demo", extra="-T -o ExitOnForwardFailure=yes -R 9998:localhost:22")
        assert status == 255 and "forwarding failed" in out, (status, out)
        box.fail("ss -ltn | grep -q ':9998 '")
        box.succeed("test ! -e /tmp/pwned && test ! -e /tmp/x")
        # The hub key is not the ship key, nor an admin key.
        status, out = ssh("live demo", user="ship")
        assert status == 255, (status, out)
        status, out = ssh("true", user="deploy")
        assert status == 255, (status, out)

    with subtest("live as shiphub, the same answer as ship"):
        assert live("demo") == "keisi-live demo none"
        assert live("demo", user="ship", key="/root/ship_key") == "keisi-live demo none"
        for cmd in ["live", "live nope", "live Demo", "live  demo", "live demo ", "live demo\nid", "live ../demo", "LIVE demo"]:
            refused(cmd)

    with subtest("build and backup as shiphub; ship cannot ask them"):
        for cmd, answer in [("build demo", "keisi-build demo none"), ("backup demo", "keisi-backup demo off")]:
            # no sudo, and nothing read (as for live, below)
            out = box.succeed(
                "setsid -w bash -c " + shlex.quote(
                    "exec 3</root/good.bin; "
                    f"SSH_ORIGINAL_COMMAND='{cmd}' setpriv --reuid=shiphub --regid=shiphub --init-groups --no-new-privs {receive_hub} <&3; "
                    "echo rc=$? $(grep ^pos: /proc/$$/fdinfo/3)"))
            assert out == f"{answer}\nrc=0 pos: 0\n", out
            refused(cmd, prog="keisi-receive", user="ship", key="/root/ship_key")
            word = cmd.split()[0]
            for bad in [word, f"{word} nope", f"{word} demo x", f"{word}  demo", f"{word} demo\nid", f"{word} ../demo", cmd.upper()]:
                refused(bad)

    with subtest("nonce: as shiphub, no sudo, no stdin; a fresh one each time"):
        n1, n2 = get_nonce("demo"), get_nonce("demo")
        assert n1 != n2
        for n in (n1, n2):
            assert box.succeed(f"stat -c '%U %a %s %F' {NONCES}/demo.{n}").strip() == "shiphub 600 0 regular empty file"
        for cmd in ["nonce", "nonce nope", "nonce Demo", "nonce demo x", "nonce  demo", "nonce demo ", "nonce ../demo", "NONCE demo"]:
            refused(cmd)
        # Run as shiphub with no new privileges (so sudo cannot work), from
        # a file it shares its offset with: works, and reads nothing.
        out = box.succeed(
            "setsid -w bash -c " + shlex.quote(
                "exec 3</root/good.bin; "
                f"SSH_ORIGINAL_COMMAND='nonce demo' setpriv --reuid=shiphub --regid=shiphub --init-groups --no-new-privs {receive_hub} <&3; "
                "echo rc=$? $(grep ^pos: /proc/$$/fdinfo/3)"))
        assert re.fullmatch(r"keisi-nonce demo [0-9a-f]{32}\nrc=0 pos: 0\n", out), out
        out = box.succeed(
            "setsid -w bash -c " + shlex.quote(
                "exec 3</root/good.bin; "
                f"SSH_ORIGINAL_COMMAND='live demo' setpriv --reuid=shiphub --regid=shiphub --init-groups --no-new-privs {receive_hub} <&3; "
                "echo rc=$? $(grep ^pos: /proc/$$/fdinfo/3)"))
        assert out == "keisi-live demo none\nrc=0 pos: 0\n", out
        clear_nonces()

    with subtest("the first release goes through the terminal (ship, expect none)"):
        reset_stub()
        status, out = ssh(f"demo {good_sha} {COMMIT_A} v2026.12.09 none", stdin="/root/good.bin", user="ship", key="/root/ship_key")
        assert status == 0 and "keisi-ship: recorded" in out, (status, out)
        assert_live("demo", COMMIT_A, "v2026.12.09", good_sha)

    with subtest("expect none or unknown is refused in hub mode"):
        reset_stub()
        for expect in ["none", "unknown"]:
            # Signed as such, so only the expect rule refuses it.
            out = refused(approved("other", good_sha, COMMIT_A, "v2026.12.09", expect), stdin="/root/good.bin")
            assert "terminal" in out, out
            # keisi-hub-deploy refuses it too, if it got there.
            status, out = box.execute(f"sudo -u shiphub /run/wrappers/bin/sudo -n {hub_deploy} " +
                                      fields_of(approved("other", good_sha, COMMIT_A, "v2026.12.09", expect)) + " </root/good.bin 2>&1")
            assert status == 2 and "keisi-hub-deploy: refused: bad expect" in out, (status, out)
        assert not stub_ran()
        clear_nonces()

    with subtest("a valid approval deploys and records commit, tag and sha256"):
        reset_stub()
        first = approved("demo", good_sha, COMMIT_B, "v2026.12.10", COMMIT_A)
        first_nonce = first.split(" ")[7]
        status, out = ssh(first, stdin="/root/good.bin")
        assert status == 0, (status, out)
        assert "keisi-ship: upload verified; deploying" in out and "keisi-deploy: stub deployed demo" in out, out
        assert f"keisi-ship: recorded {COMMIT_B} v2026.12.10 as live for demo" in out, out
        last = dict(l.split("=", 1) for l in box.succeed("cat /var/lib/keisi-stub/last").splitlines())
        assert last["uid"] == "0" and last["sha"] == good_sha, last
        assert_live("demo", COMMIT_B, "v2026.12.10", good_sha)
        box.succeed(f"journalctl -t keisi-hub | grep -q 'demo: approval of {COMMIT_B} v2026.12.10 .* signed by yubikey-a'")
        # The nonce moved to the root-only directory, and stays recorded there.
        box.succeed(f"test ! -e {NONCES}/demo.{first_nonce}")
        assert box.succeed(f"stat -c '%U %s' {USED}/demo.{first_nonce}").strip() == "shiphub 0"
        no_temp_dirs()

    with subtest("the same approval again is refused (77): its nonce is used"):
        reset_stub()
        rec = record("demo")
        status, out = ssh(first, stdin="/root/good.bin")
        assert status == 77 and NONCE_REFUSED in out, (status, out)
        assert not stub_ran() and record("demo") == rec
        # Even if the nonce file reappeared in shiphub's directory.
        box.succeed(f"sudo -u shiphub touch {NONCES}/demo.{first_nonce}")
        status, out = ssh(first, stdin="/root/good.bin")
        assert status == 77 and NONCE_REFUSED in out, (status, out)
        box.succeed(f"journalctl -t keisi-hub | grep -q 'nonce {first_nonce} was already used'")
        assert not stub_ran()
        clear_nonces()

    with subtest("second key: deploys"):
        reset_stub()
        status, out = ssh(approved("demo", good_sha, COMMIT_C, "v2026.12.11.1", COMMIT_B, key="/root/approval_b"),
                          stdin="/root/good.bin")
        assert status == 0, (status, out)
        assert_live("demo", COMMIT_C, "v2026.12.11.1", good_sha)
        box.succeed(f"journalctl -t keisi-hub | grep -q 'demo: approval of {COMMIT_C} .* signed by yubikey-b'")

    # An unenrolled key, made here.
    box.succeed(f"{TS} keygen /root/approval_x yubikey-x >/root/approval_x.line")
    cred_a = "${(toKey approvalA.line).credentialId}"
    assert box.succeed(f"{TS} pubkey /root/approval_a yubikey-a").strip() == "${approvalA.line}"

    with subtest("invalid approvals are refused (77) before the binary is read, and keep their nonce"):
        rec, cur = record("demo"), current("demo")
        n = now()
        base = dict(app="demo", sha=good_sha, commit=COMMIT_D, tag="v2026.12.12", expect=COMMIT_C)
        cases = [
            ("another target", dict(signed=dict(target="keisi-home")), "challenge does not match"),
            ("another app", dict(signed=dict(app="other")), "challenge does not match"),
            ("another sha256", dict(signed=dict(sha=swap_sha)), "challenge does not match"),
            ("another commit", dict(signed=dict(commit=COMMIT_E)), "challenge does not match"),
            ("another tag", dict(signed=dict(tag="v2026.12.13")), "challenge does not match"),
            ("another expect", dict(signed=dict(expect=COMMIT_B)), "challenge does not match"),
            ("another notafter", dict(notafter=n + 600, signed=dict(notafter=n + 601)), "challenge does not match"),
            ("another nonce", dict(signed=dict(nonce="0" * 32)), "challenge does not match"),
            ("expired", dict(notafter=n - 5), "approval expired"),
            ("notafter too far ahead", dict(notafter=n + 2000), "more than 900 seconds ahead"),
            ("unknown credential", dict(opts="-credid " + "A" * 43), "not an enrolled key"),
            ("credential id like an option", dict(opts="-credid --help"), "not an enrolled key"),
            ("unenrolled key", dict(key="/root/approval_x"), "not an enrolled key"),
            ("unenrolled key, enrolled credential id", dict(key="/root/approval_x", opts=f"-credid {cred_a}"), "signature does not verify"),
            ("wrong origin", dict(origin="https://evil.test.ts.net"), "origin does not match"),
            ("origin with a trailing slash", dict(origin=ORIGIN + "/"), "origin does not match"),
            ("wrong rpId", dict(rp="evil.test.ts.net"), "rpId hash does not match"),
            ("UP clear", dict(opts="-flags 4"), "user presence flag not set"),
            ("UV clear (required by default)", dict(opts="-flags 1"), "user verification flag not set"),
            ("no flags", dict(opts="-flags 0"), "user presence flag not set"),
            ("BE set (a synced passkey)", dict(opts="-flags 0x0d"), "backup flag set"),
            ("BS set", dict(opts="-flags 0x15"), "backup flag set"),
            ("AT set", dict(opts="-flags 0x45"), "attested credential data"),
            ("ED set without extensions", dict(opts="-flags 0x85"), "does not match its extension flag"),
            ("webauthn.create", dict(opts="-type webauthn.create"), "type is not webauthn.get"),
            ("crossOrigin true", dict(opts="-cross-origin true"), "crossOrigin is not false"),
            ("duplicate challenge", dict(opts="-dup-challenge"), "duplicate member"),
            ("trailing data", dict(opts="-trailing x"), "not a single JSON object"),
            ("authData 36 bytes", dict(opts="-authdata-len 36"), "shorter than 37 bytes"),
            ("signed other authData", dict(opts="-sign-flags 1"), "signature does not verify"),
            ("garbage signature", dict(opts="-garbage-sig"), "signature does not verify"),
            ("truncated signature", dict(opts="-truncate-sig"), "signature does not verify"),
            ("high S still verifies, but for another app", dict(opts="-s high", signed=dict(app="other")), "challenge does not match"),
        ]
        for name, kw, reason in cases:
            reset_stub()
            req = approved(**base, **kw)
            nonce = req.split(" ")[7]
            # A damaged upload: had it been read, this would be 97.
            status, out = ssh(req, stdin="/root/bad.bin")
            assert status == 77, (name, status, out)
            assert out.startswith("keisi-approve-verify: ") and reason in out and out.count("\n") == 1, (name, out)
            assert not stub_ran(), name
            assert record("demo") == rec and current("demo") == cur, name
            # The nonce was not consumed: only a verified approval uses one.
            box.succeed(f"test -f {NONCES}/demo.{nonce} && test ! -e {USED}/demo.{nonce}")
            clear_nonces()
        no_temp_dirs()
        box.succeed("journalctl -t keisi-hub | grep -q 'demo: refused an invalid approval'")

    with subtest("nonces: unknown, for another app, expired, not shiphub's, not a file"):
        rec = record("demo")
        reset_stub()
        status, out = ssh(approved("demo", good_sha, COMMIT_D, "v2026.12.12", COMMIT_C, nonce="0123456789abcdef" * 2), stdin="/root/good.bin")
        assert status == 77 and NONCE_REFUSED in out, (status, out)
        # A nonce issued for `other`, in an approval for `demo`.
        n_other = get_nonce("other")
        status, out = ssh(approved("demo", good_sha, COMMIT_D, "v2026.12.12", COMMIT_C, nonce=n_other), stdin="/root/good.bin")
        assert status == 77 and NONCE_REFUSED in out, (status, out)
        box.succeed(f"test -f {NONCES}/other.{n_other}")
        # Expired: issued more than 900 seconds ago.
        n_old = get_nonce("demo")
        box.succeed(f"touch -d @{now() - 901} {NONCES}/demo.{n_old}")
        status, out = ssh(approved("demo", good_sha, COMMIT_D, "v2026.12.12", COMMIT_C, nonce=n_old), stdin="/root/good.bin")
        assert status == 77 and NONCE_REFUSED in out, (status, out)
        box.succeed(f"journalctl -t keisi-hub | grep -q 'nonce {n_old} expired'")
        # Issued in the future.
        n_future = get_nonce("demo")
        box.succeed(f"touch -d @{now() + 120} {NONCES}/demo.{n_future}")
        status, out = ssh(approved("demo", good_sha, COMMIT_D, "v2026.12.12", COMMIT_C, nonce=n_future), stdin="/root/good.bin")
        assert status == 77 and NONCE_REFUSED in out, (status, out)
        # A file root made there, and a symlink: moved away, not followed.
        n_root = "1" * 32
        box.succeed(f"touch {NONCES}/demo.{n_root}")
        status, out = ssh(approved("demo", good_sha, COMMIT_D, "v2026.12.12", COMMIT_C, nonce=n_root), stdin="/root/good.bin")
        assert status == 77 and NONCE_REFUSED in out, (status, out)
        box.succeed(f"journalctl -t keisi-hub | grep -q 'nonce {n_root} is not shiphub'")
        n_link = "2" * 32
        box.succeed("cp /etc/hostname /root/hostname.before")
        box.succeed(f"ln -s /etc/hostname {NONCES}/demo.{n_link}")
        status, out = ssh(approved("demo", good_sha, COMMIT_D, "v2026.12.12", COMMIT_C, nonce=n_link), stdin="/root/good.bin")
        assert status == 77 and NONCE_REFUSED in out, (status, out)
        box.succeed(f"test -L {USED}/demo.{n_link} && cmp /etc/hostname /root/hostname.before")
        n_dir = "3" * 32
        box.succeed(f"sudo -u shiphub mkdir {NONCES}/demo.{n_dir}")
        status, out = ssh(approved("demo", good_sha, COMMIT_D, "v2026.12.12", COMMIT_C, nonce=n_dir), stdin="/root/good.bin")
        assert status == 77 and NONCE_REFUSED in out, (status, out)
        assert not stub_ran() and record("demo") == rec
        clear_nonces()

    with subtest("stdin is not read before the approval verifies and its nonce is consumed"):
        # The same open file as stdin of keisi-hub-deploy (through sudo, no
        # tty): its offset afterwards is how much was read.
        def offset_after(fields):
            out = box.succeed(
                "setsid -w bash -c " + shlex.quote(
                    "exec 3</root/good.bin; "
                    f"runuser -u shiphub -- /run/wrappers/bin/sudo -n {hub_deploy} {fields} <&3 >/dev/null 2>&1; "
                    "echo rc=$? $(grep ^pos: /proc/$$/fdinfo/3)"))
            mt = re.fullmatch(r"rc=(\d+) pos: (\d+)\n", out)
            assert mt, out
            return int(mt.group(1)), int(mt.group(2))
        reset_stub()
        assert offset_after(fields_of(approved("demo", good_sha, COMMIT_D, "v2026.12.12", COMMIT_C, opts="-flags 4"))) == (77, 0)
        assert offset_after(fields_of(approved("demo", good_sha, COMMIT_D, "v2026.12.12", COMMIT_C, notafter=now() - 1))) == (77, 0)
        assert offset_after(fields_of(approved("demo", good_sha, COMMIT_D, "v2026.12.12", COMMIT_C, nonce="f" * 32))) == (77, 0)
        # Valid, but a stale expect: the nonce is consumed, keisi-ship-deploy refuses.
        stale = fields_of(approved("demo", good_sha, COMMIT_D, "v2026.12.12", COMMIT_A))
        assert offset_after(stale) == (76, 0)
        assert offset_after(stale) == (77, 0)
        assert offset_after(fields_of(approved("demo", good_sha, COMMIT_D, "v2026.12.12", "-" + COMMIT_C[1:]))) == (2, 0)
        assert not stub_ran()
        # The method sees a read: a valid approval reads the whole binary.
        assert offset_after(fields_of(approved("demo", good_sha, COMMIT_D, "v2026.12.12", COMMIT_C))) == (0, 300000)
        assert_live("demo", COMMIT_D, "v2026.12.12", good_sha)
        clear_nonces()

    with subtest("a valid approval with a swapped binary is not deployed (97)"):
        reset_stub()
        rec = record("demo")
        status, out = ssh(approved("demo", good_sha, COMMIT_E, "v2026.12.13", COMMIT_D), stdin="/root/swap.bin")
        assert status == 97 and f"the upload does not match SHA-256 {good_sha}" in out, (status, out)
        assert not stub_ran() and record("demo") == rec
        no_temp_dirs()

    with subtest("a valid approval with a stale expect is refused (76)"):
        reset_stub()
        status, out = ssh(approved("demo", good_sha, COMMIT_E, "v2026.12.13", COMMIT_C), stdin="/root/good.bin")
        assert status == 76 and f"expected {COMMIT_C}, it is {COMMIT_D}; nothing deployed" in out, (status, out)
        assert not stub_ran()

    with subtest("an approval for another box is refused there (77)"):
        status, out = ssh(approved("demo", good_sha, COMMIT_E, "v2026.12.13", COMMIT_D, target="hubonly"), stdin="/root/good.bin")
        assert status == 77 and "challenge does not match" in out, (status, out)
        clear_nonces()

    with subtest("replay after a rollback through the ship user: refused (77)"):
        reset_stub()
        x = approved("demo", good_sha, COMMIT_E, "v2026.12.13", COMMIT_D)
        status, out = ssh(x, stdin="/root/good.bin")
        assert status == 0, (status, out)
        assert_live("demo", COMMIT_E, "v2026.12.13", good_sha)
        # The operator rolls back to D from the terminal.
        status, out = ssh(f"demo {good_sha} {COMMIT_D} v2026.12.12 {COMMIT_E}", stdin="/root/good.bin", user="ship", key="/root/ship_key")
        assert status == 0, (status, out)
        assert_live("demo", COMMIT_D, "v2026.12.12", good_sha)
        # The live commit is the approval's <expect> again; the nonce is not.
        reset_stub()
        status, out = ssh(x, stdin="/root/good.bin")
        assert status == 77 and NONCE_REFUSED in out, (status, out)
        assert not stub_ran()
        assert_live("demo", COMMIT_D, "v2026.12.12", good_sha)

    with subtest("replay after a failed deploy: refused (77)"):
        reset_stub()
        box.succeed("echo 3 >/var/lib/keisi-stub/rc")
        y = approved("demo", good_sha, COMMIT_E, "v2026.12.13", COMMIT_D)
        status, out = ssh(y, stdin="/root/good.bin")
        assert status == 3 and "keisi-deploy: stub deployed demo" in out and "recorded" not in out, (status, out)
        assert_live("demo", COMMIT_D, "v2026.12.12", good_sha)
        box.succeed("rm /var/lib/keisi-stub/rc")
        for _ in range(2):
            status, out = ssh(y, stdin="/root/good.bin")
            assert status == 77 and NONCE_REFUSED in out, (status, out)
        assert stub_runs() == 1
        assert_live("demo", COMMIT_D, "v2026.12.12", good_sha)

    with subtest("one approval sent twice at once: exactly one reaches the deploy"):
        reset_stub()
        box.succeed("echo 3 >/var/lib/keisi-stub/sleep")
        z = approved("demo", good_sha, COMMIT_E, "v2026.12.13", COMMIT_D)
        box.succeed("rm -f /root/cc1.rc /root/cc2.rc")
        # Both started by one shell, in the background (the driver's shell
        # does not wait for them), then waited for.
        box.succeed(
            "for i in 1 2; do "
            f"(set +e; ssh {OPTS} -T -i /root/hub_key -- shiphub@localhost {shlex.quote(z)} </root/good.bin >/root/cc$i.out 2>&1; echo $? >/root/cc$i.rc) >/dev/null 2>&1 & "
            "done")
        box.wait_until_succeeds("test -s /root/cc1.rc && test -s /root/cc2.rc", timeout=120)
        rcs = sorted(int(box.succeed(f"cat /root/cc{i}.rc").strip()) for i in (1, 2))
        outs = box.succeed("cat /root/cc1.out /root/cc2.out")
        assert rcs == [0, 77] and NONCE_REFUSED in outs, (rcs, outs)
        assert stub_runs() == 1
        box.succeed("rm /var/lib/keisi-stub/sleep")
        assert_live("demo", COMMIT_E, "v2026.12.13", good_sha)

    with subtest("at most 64 unexpired nonces; expired ones are pruned"):
        clear_nonces()
        box.succeed(f"for i in $(seq 64); do runuser -u shiphub -- env SSH_ORIGINAL_COMMAND='nonce demo' {receive_hub} </dev/null >/dev/null; done")
        assert int(box.succeed(f"ls {NONCES} | wc -l").strip()) == 64
        status, out = ssh("nonce other")
        assert status == 75 and "64 unexpired nonces exist already" in out and "no nonce issued" in out, (status, out)
        assert int(box.succeed(f"ls {NONCES} | wc -l").strip()) == 64
        # Ten of them expire: the next request prunes them and gets one.
        box.succeed(f"ls {NONCES} | head -n 10 | while read -r f; do touch -d @$(( $(date +%s) - 901 )) {NONCES}/$f; done")
        get_nonce("other")
        assert int(box.succeed(f"ls {NONCES} | wc -l").strip()) == 55
        clear_nonces()

    with subtest("malformed requests are refused (2), nothing read or run"):
        reset_stub()
        good = approved("demo", good_sha, COMMIT_A, "v2026.12.15", COMMIT_E)
        w = good.split(" ")
        def with_(i, v):
            x = list(w)
            x[i] = v
            return " ".join(x)
        malformed = [
            good.replace(" ", "  ", 1),
            " " + good,
            good + " ",
            good.replace(" ", "\t", 1),
            good + "\nid",
            good + " extra",
            " ".join(w[:-1]),
            " ".join(w[:7] + w[8:]),          # no nonce
            with_(7, w[7][:31]),             # nonce
            with_(7, w[7].upper()),
            with_(7, w[7] + "0"),
            with_(8, w[8] + "="),            # padding
            with_(11, w[11] + "=="),
            with_(10, w[10].replace("-", "+").replace("_", "/") + "+"),
            with_(8, "A" * 1025),            # over-long fields
            with_(9, "A" * 1025),
            with_(10, "A" * 2049),
            with_(11, "A" * 257),
            with_(1, "demo;id"),             # shell metacharacters
            with_(1, "$(id)"),
            with_(11, "`id`"),
            with_(11, w[11] + ";touch /tmp/pwned"),
            with_(1, "-demo"),               # leading "-"
            with_(2, "-" + good_sha[1:]),
            with_(4, "-v2026.12.15"),
            with_(5, "-" + COMMIT_E[1:]),
            with_(6, "-" + w[6][1:]),
            with_(7, "-" + w[7][1:]),
            with_(1, "nope"),
            with_(1, "Demo"),
            with_(2, good_sha.upper()),
            with_(3, COMMIT_A[:39]),
            with_(4, "v2026.12.15-rc1"),
            with_(6, "0" + w[6][1:]),        # notafter with a leading zero
            with_(6, w[6] + "0"),
            with_(0, "Approved"),
            with_(0, "approve"),
            # The ship user's requests, sent as shiphub.
            f"demo {good_sha}",
            f"demo {good_sha} {COMMIT_A} v2026.12.15 {COMMIT_E}",
            f"live demo {good_sha}",
            # A deploy without an approval: not on a box without
            # keisi.shipHub.automatic.
            f"auto demo {good_sha} {COMMIT_A} v2026.12.15 {COMMIT_E}",
            f"auto demo {good_sha} {COMMIT_A} v2026.12.15.101 {COMMIT_E}",
            f"auto demo {good_sha} {COMMIT_A} v2026.12.15 none",
        ]
        for cmd in malformed:
            refused(cmd, stdin="/root/good.bin")
        # 4097 bytes: too long; 4096 bytes passes keisi-receive-hub (and is
        # then refused by the verifier).
        def long_line(k):
            return " ".join(w[:8] + ["A" * 1024, "A" * 1024, "A" * k, w[11]])
        k = 4096 - len(long_line(0))
        assert 0 < k <= 2048, k
        out = refused(long_line(k + 1), stdin="/root/good.bin")
        assert "command too long" in out, out
        status, out = ssh(long_line(k), stdin="/root/good.bin")
        assert status in (2, 77) and "keisi-approve-verify: " in out and "keisi-receive-hub" not in out, (status, out)
        # keisi-hub-deploy checks its arguments itself.
        for args in ["", "demo", " ".join(w[1:-1]), " ".join(w[1:]) + " extra", fields_of(with_(1, "'demo;id'")),
                     fields_of(with_(5, "none")), fields_of(with_(8, "A=")), fields_of(with_(1, "nope")),
                     fields_of(with_(7, "nonce")), fields_of(with_(8, "A" * 1025)), fields_of(with_(10, "A" * 2049)),
                     " ".join(w[1:7] + w[8:])]:
            status, out = box.execute(f"sudo -u shiphub /run/wrappers/bin/sudo -n {hub_deploy} {args} </root/good.bin 2>&1")
            assert status == 2 and "keisi-hub-deploy: refused" in out, (args, status, out)
        box.succeed("test ! -e /tmp/pwned")
        assert not stub_ran()
        no_temp_dirs()
        clear_nonces()
        # There is no trace of automatic deploys in what this box runs.
        box.fail(f"grep -il 'auto' {receive_hub} {hub_deploy} {ship_deploy}")
        box.fail("grep keisi-hub-auto-deploy /etc/sudoers")

    with subtest("the ship user cannot send an approval or ask for a nonce"):
        reset_stub()
        refused(approved("demo", good_sha, COMMIT_A, "v2026.12.15", COMMIT_E), prog="keisi-receive",
                user="ship", key="/root/ship_key", stdin="/root/good.bin")
        refused("nonce demo", prog="keisi-receive", user="ship", key="/root/ship_key")
        assert not stub_ran()
        clear_nonces()

    with subtest("the ship path still works after the hub deploys"):
        reset_stub()
        status, out = ssh(f"demo {good_sha} {COMMIT_A} v2026.12.14 {COMMIT_E}", stdin="/root/good.bin",
                          user="ship", key="/root/ship_key")
        assert status == 0 and f"keisi-ship: recorded {COMMIT_A} v2026.12.14 as live for demo" in out, (status, out)
        assert_live("demo", COMMIT_A, "v2026.12.14", good_sha)
        # ... and the hub builds on the ship user's record.
        reset_stub()
        status, out = ssh(approved("demo", good_sha, COMMIT_B, "v2026.12.15", COMMIT_A), stdin="/root/good.bin")
        assert status == 0, (status, out)
        assert_live("demo", COMMIT_B, "v2026.12.15", good_sha)
        # The legacy two-word request still works for ship (no record: unknown).
        status, out = ssh(f"other {good_sha}", stdin="/root/good.bin", user="ship", key="/root/ship_key")
        assert status == 0 and "recorded" not in out, (status, out)
        assert live("other") == "keisi-live other unknown"
        assert ssh("build other") == (0, "keisi-build other unknown\n"), ssh("build other")

    with subtest("hub only, user verification not required: no ship user, the hub deploys on a record"):
        hubonly.fail("id ship")
        hubonly.succeed("id shiphub && id shiphub-verify")
        assert "ship" not in hubonly.succeed("ls /etc/ssh/authorized_keys.d").split()
        assert "Match User ship\n" not in hubonly.succeed("cat /etc/ssh/sshd_config")
        hubonly.succeed("test -d /var/lib/keisi-ship && test -d /var/lib/keisi-ship-live && test -d /var/lib/keisi-ship-hub/used")
        hubonly.succeed("head -c 1000 /dev/urandom >/root/solo.bin")
        solo_sha = hubonly.succeed("sha256sum </root/solo.bin | cut -d' ' -f1").strip()
        assert live("solo", m=hubonly) == "keisi-live solo none"
        refused(approved("solo", solo_sha, COMMIT_A, "v2026.12.09", "none", m=hubonly), stdin="/root/solo.bin", m=hubonly)
        # A release and its record, put there by root (as an operator would
        # after a manual first deploy).
        rel = "/opt/apps/solo/releases/20260101-000000/solo"
        hubonly.succeed(
            f"install -D -m0755 /root/solo.bin {rel} && ln -s {rel} /opt/apps/solo/current",
            f"printf '%s v2026.12.09 2026-01-01T00:00:00Z {rel} {solo_sha}\\n' {COMMIT_A} >{LIVE_DIR}/solo",
        )
        assert live("solo", m=hubonly).startswith(f"keisi-live solo {COMMIT_A} v2026.12.09 ")
        # Signed for `box`: refused here.
        status, out = ssh(approved("solo", solo_sha, COMMIT_B, "v2026.12.10", COMMIT_A, m=hubonly, target="box"),
                          stdin="/root/solo.bin", m=hubonly)
        assert status == 77 and "challenge does not match" in out, (status, out)
        # A synced passkey is refused here too.
        status, out = ssh(approved("solo", solo_sha, COMMIT_B, "v2026.12.10", COMMIT_A, m=hubonly, opts="-flags 0x0d"),
                          stdin="/root/solo.bin", m=hubonly)
        assert status == 77 and "backup flag set" in out, (status, out)
        # UV clear: accepted on this box.
        status, out = ssh(approved("solo", solo_sha, COMMIT_B, "v2026.12.10", COMMIT_A, m=hubonly, opts="-flags 1"),
                          stdin="/root/solo.bin", m=hubonly)
        assert status == 0 and f"keisi-ship: recorded {COMMIT_B} v2026.12.10 as live for solo" in out, (status, out)
        assert_live("solo", COMMIT_B, "v2026.12.10", solo_sha, m=hubonly)
        # UV set (the PIN was asked for too): accepted as well, so the boxes
        # can stop requiring it before the hub stops asking.
        status, out = ssh(approved("solo", solo_sha, COMMIT_C, "v2026.12.11", COMMIT_B, m=hubonly, opts="-flags 5"),
                          stdin="/root/solo.bin", m=hubonly)
        assert status == 0, (status, out)
        assert_live("solo", COMMIT_C, "v2026.12.11", solo_sha, m=hubonly)
        # No touch, with or without the PIN: refused.
        for flags in ("0", "4"):
            status, out = ssh(approved("solo", solo_sha, COMMIT_D, "v2026.12.12", COMMIT_C, m=hubonly, opts=f"-flags {flags}"),
                              stdin="/root/solo.bin", m=hubonly)
            assert status == 77 and "user presence flag not set" in out, (flags, status, out)
        # No approval at all: refused (no keisi.shipHub.automatic here either).
        refused(f"auto solo {solo_sha} {COMMIT_D} v2026.12.12 {COMMIT_C}", stdin="/root/solo.bin", m=hubonly)
        assert_live("solo", COMMIT_C, "v2026.12.11", solo_sha, m=hubonly)
        listing = hubonly.succeed("sudo -u shiphub /run/wrappers/bin/sudo -n -l")
        assert [l for l in listing.splitlines() if "NOPASSWD" in l][0].strip().endswith("/bin/keisi-hub-deploy"), listing

    with subtest("an approval that cannot be checked is refused (78), its nonce kept"):
        # Without its user, keisi-approve-verify cannot run.
        hubonly.succeed("userdel shiphub-verify")
        req = approved("solo", solo_sha, COMMIT_D, "v2026.12.12", COMMIT_C, m=hubonly)
        status, out = ssh(req, stdin="/root/solo.bin", m=hubonly)
        assert status == 78 and "keisi-hub-deploy: the approval could not be checked; nothing deployed" in out, (status, out)
        hubonly.succeed(f"test -f {NONCES}/solo.{req.split(' ')[7]}")
        assert_live("solo", COMMIT_C, "v2026.12.11", solo_sha, m=hubonly)

    with subtest("the Match block forces keisi-receive-hub even for a key without restrict"):
        box.succeed(
            "cp -rL /etc/ssh/authorized_keys.d /root/akd && chmod 755 /root/akd && chmod 644 /root/akd/*",
            "rm -rf /etc/ssh/authorized_keys.d && mv /root/akd /etc/ssh/authorized_keys.d",
            "echo '${keys.snakeOilPublicKey}' >>/etc/ssh/authorized_keys.d/shiphub",
        )
        refused("id", key="/root/admin_key")
        status, out = ssh("id", key="/root/admin_key", extra="-tt")
        assert status != 0 and "uid=" not in out, (status, out)
        assert live("demo", key="/root/admin_key").startswith(f"keisi-live demo {COMMIT_B} ")
  '';
}
