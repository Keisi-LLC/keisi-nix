{ pkgs, self, sops-nix }:

# NixOS VM test of keisi.shipHub.automatic (modules/ship.nix): on a
# tailnet-only staging box with the option, keisi-hub's key deploys a binary
# without an approval (`auto <app> <sha256> <commit> <tag> <expect>`), on top
# of the live commit it names and only that; never while a copy of a
# production database is, or may be, on the box; and by no other way.
#
#   nix build .#checks.x86_64-linux.keisi-ship-hub-auto -L
#
# A box without the option is tests/keisi-ship-hub.nix (it refuses `auto`, and
# has no sudo rule for it); what the option refuses to evaluate with is
# tests/keisi-ship-hub-guard.nix. keisi-deploy is a stub, as there.

let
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
in
pkgs.testers.runNixOSTest {
  name = "keisi-ship-hub-auto";

  nodes.home = { lib, ... }: {
    imports = [ self.nixosModules.base self.nixosModules.apps sops-nix.nixosModules.sops ];
    keisi.caddyEmail = "test@example.invalid";
    keisi.adminKeys = [ keys.snakeOilPublicKey ];
    keisi.tailnetOnly.enable = true;
    services.tailscale.enable = lib.mkForce false; # no tailnet in a VM test
    keisi.shipKeys = [ keys.snakeOilEd25519PublicKey ];
    keisi.shipHub = {
      keys = [ hubKey.public ];
      approvalKeys = [{ inherit (approval) name credentialId publicKey; }];
      inherit rpId origin;
      requireUserVerification = false;
      automatic = true;
    };
    services.keisi = {
      enable = true;
      apps = [ "demo" "other" ];
      package = stubDeploy;
    };
    services.caddy.enable = true;
  };

  testScript = ''
    import re, shlex

    home.start()
    home.wait_for_unit("multi-user.target")
    home.wait_for_unit("sshd.service")
    home.succeed(
        "install -m600 ${hubKey.private} /root/hub_key",
        "install -m600 ${approval.private} /root/approval_a",
        "install -m600 ${keys.snakeOilEd25519PrivateKey} /root/ship_key",
    )
    OPTS = "-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o IdentitiesOnly=yes -o BatchMode=yes -o LogLevel=ERROR"
    LIVE_DIR = "/var/lib/keisi-ship-live"
    MARKERS = "/var/lib/keisi-staging"
    LOADS = "/var/lib/keisi-stage"
    COMMIT_A, COMMIT_B, COMMIT_C, COMMIT_D, COMMIT_E, COMMIT_F = (c * 40 for c in "abcdef")

    def ssh(cmd, stdin="/dev/null", key="/root/hub_key", user="shiphub", extra="-T"):
        return home.execute(f"ssh {OPTS} {extra} -i {key} -- {user}@localhost {shlex.quote(cmd)} <{stdin} 2>&1")

    def auto(app, sha, commit, tag, expect):
        return f"auto {app} {sha} {commit} {tag} {expect}"

    def refused(cmd, prog="keisi-receive-hub", **kw):
        status, out = ssh(cmd, **kw)
        assert status == 2 and f"{prog}: refused" in out, f"{cmd!r}: status {status}, output {out!r}"
        return out

    def reset_stub():
        home.succeed("rm -rf /var/lib/keisi-stub && mkdir -p /var/lib/keisi-stub && touch /var/lib/keisi-stub/runs")

    def stub_runs():
        return int(home.succeed("wc -l </var/lib/keisi-stub/runs").strip())

    def no_temp_dirs():
        home.succeed("! ls -d /var/lib/keisi-ship/upload.* 2>/dev/null")

    def live(app):
        status, out = ssh(f"live {app}")
        assert status == 0, (status, out)
        return out.rstrip("\n").split(" ")

    def assert_live(app, commit, tag, sha):
        words = live(app)
        assert words[:4] == ["keisi-live", app, commit, tag] and len(words) == 5, words
        current = home.succeed(f"readlink /opt/apps/{app}/current").strip()
        rec = home.succeed(f"cat {LIVE_DIR}/{app}")
        assert rec == f"{commit} {tag} {words[4]} {current} {sha}\n", rec
        assert home.succeed(f"sha256sum <{current} | cut -d' ' -f1").strip() == sha

    home.succeed("head -c 300000 /dev/urandom >/root/good.bin && head -c 200000 /dev/urandom >/root/next.bin")
    good_sha = home.succeed("sha256sum </root/good.bin | cut -d' ' -f1").strip()
    next_sha = home.succeed("sha256sum </root/next.bin | cut -d' ' -f1").strip()
    sudoers = home.succeed("cat /etc/sudoers")
    def rule(prog):
        found = sorted(set(re.findall(f"/nix/store/[^ ]*/bin/{prog}(?= |$)", sudoers, re.M)))
        assert len(found) == 1, (prog, found)
        return found[0]
    hub_deploy, auto_deploy, ship_deploy = rule("keisi-hub-deploy"), rule("keisi-hub-auto-deploy"), rule("keisi-ship-deploy")
    receive_hub = home.succeed("grep -o '/nix/store/[^\"]*/bin/keisi-receive-hub' /etc/ssh/authorized_keys.d/shiphub").strip()
    # The keisi-ship-deploy automatic deploys run: not the ship user's.
    auto_ship_deploy = home.succeed(f"grep -o '/nix/store/[^ ]*/bin/keisi-ship-deploy' {auto_deploy} | sort -u").strip()
    assert "\n" not in auto_ship_deploy and auto_ship_deploy != ship_deploy, (auto_ship_deploy, ship_deploy)
    assert home.succeed(f"grep -o '/nix/store/[^ ]*/bin/keisi-ship-deploy' {hub_deploy} | sort -u").strip() == ship_deploy

    def offset_after(prog, args, as_user="shiphub"):
        """Runs prog with /root/good.bin as stdin: its status, and how much
        of the file it read (the offset of the open file afterwards)."""
        run = f"{prog} {args}" if as_user == "root" else f"runuser -u {as_user} -- /run/wrappers/bin/sudo -n {prog} {args}"
        out = home.succeed("setsid -w bash -c " + shlex.quote(
            f"exec 3</root/good.bin; {run} <&3 >/root/offset.out 2>&1; "
            "echo rc=$? $(grep ^pos: /proc/$$/fdinfo/3)"))
        mt = re.fullmatch(r"rc=(\d+) pos: (\d+)\n", out)
        assert mt, out
        return int(mt.group(1)), int(mt.group(2))

    with subtest("sudo: shiphub has its two commands, and nobody else has the new one"):
        def allowed(user):
            listing = home.succeed(f"sudo -u {user} /run/wrappers/bin/sudo -n -l")
            return sorted(l.strip() for l in listing.splitlines() if "NOPASSWD" in l)
        assert allowed("shiphub") == sorted(f"(root) NOPASSWD: {p}" for p in (hub_deploy, auto_deploy)), allowed("shiphub")
        assert allowed("ship") == [f"(root) NOPASSWD: {ship_deploy}"], allowed("ship")
        args = f"demo {good_sha} {COMMIT_A} v2026.12.11.101 {COMMIT_B}"
        for user, prog in [("ship", auto_deploy), ("ship", auto_ship_deploy), ("shiphub", auto_ship_deploy),
                           ("shiphub", ship_deploy), ("shiphub-verify", auto_deploy)]:
            status, out = home.execute(f"sudo -u {user} /run/wrappers/bin/sudo -n {prog} {args} </root/good.bin 2>&1")
            assert status == 1 and "keisi-" not in out.replace(prog, ""), (user, prog, status, out)
        # Run without root (sudo skipped), it can do nothing.
        status, out = home.execute(f"runuser -u shiphub -- {auto_deploy} {args} </root/good.bin 2>&1")
        assert status not in (0, 255), (status, out)

    with subtest("a first release, or an unknown state, is not for automatic deploys"):
        reset_stub()
        for expect in ("none", "unknown"):
            out = refused(auto("demo", good_sha, COMMIT_A, "v2026.12.11.101", expect), stdin="/root/good.bin")
            assert "shipped from the terminal" in out, out
            assert offset_after(auto_deploy, f"demo {good_sha} {COMMIT_A} v2026.12.11.101 {expect}") == (2, 0)
        # Naming a commit does not help: nothing is live.
        status, out = ssh(auto("demo", good_sha, COMMIT_A, "v2026.12.11.101", COMMIT_B), stdin="/root/good.bin")
        assert status == 76 and f"expected {COMMIT_B}, it is none; nothing deployed" in out, (status, out)
        assert stub_runs() == 0
        status, out = ssh(f"demo {good_sha} {COMMIT_A} v2026.12.10 none", stdin="/root/good.bin", user="ship", key="/root/ship_key")
        assert status == 0, (status, out)
        assert_live("demo", COMMIT_A, "v2026.12.10", good_sha)

    with subtest("an automatic deploy: live and recorded, with no approval"):
        reset_stub()
        home.succeed(f"test ! -e {MARKERS} && test ! -e {LOADS}")  # missing directories hold no copy
        status, out = ssh(auto("demo", next_sha, COMMIT_B, "v2026.12.11.101", COMMIT_A), stdin="/root/next.bin")
        assert status == 0, (status, out)
        assert "keisi-ship: upload verified; deploying" in out and "keisi-deploy: stub deployed demo" in out, out
        assert f"keisi-ship: recorded {COMMIT_B} v2026.12.11.101 as live for demo" in out, out
        last = dict(l.split("=", 1) for l in home.succeed("cat /var/lib/keisi-stub/last").splitlines())
        assert last["uid"] == "0" and last["sha"] == next_sha and last["args"].startswith("demo /var/lib/keisi-ship/upload."), last
        assert_live("demo", COMMIT_B, "v2026.12.11.101", next_sha)
        home.succeed(f"journalctl -t keisi-hub -o cat | grep -qF 'demo: automatic deploy of {COMMIT_B} v2026.12.11.101 (sha256 {next_sha}, expect {COMMIT_A})'")
        assert stub_runs() == 1
        no_temp_dirs()
        # Sent again: the live commit is no longer the one it expects.
        status, out = ssh(auto("demo", next_sha, COMMIT_B, "v2026.12.11.101", COMMIT_A), stdin="/root/next.bin")
        assert status == 76 and stub_runs() == 1, (status, out)

    with subtest("a stale expect is refused (76) before the binary is read"):
        reset_stub()
        args = f"demo {good_sha} {COMMIT_C} v2026.12.11.102 {COMMIT_A}"
        status, out = ssh("auto " + args, stdin="/root/good.bin")
        assert status == 76 and f"expected {COMMIT_A}, it is {COMMIT_B}; nothing deployed" in out, (status, out)
        assert offset_after(auto_deploy, args) == (76, 0)
        assert stub_runs() == 0

    with subtest("a binary that is not the named one is refused (97)"):
        reset_stub()
        for stdin in ("/root/next.bin", "/dev/null"):
            status, out = ssh(auto("demo", good_sha, COMMIT_C, "v2026.12.11.102", COMMIT_B), stdin=stdin)
            assert status == 97 and "nothing deployed" in out, (status, out)
        assert stub_runs() == 0
        assert_live("demo", COMMIT_B, "v2026.12.11.101", next_sha)
        no_temp_dirs()

    with subtest("a failed deploy is reported, its record unchanged; its own 79 is not taken for a refusal"):
        for rc, want in (("3", 3), ("79", 1), ("76", 1)):
            reset_stub()
            home.succeed(f"echo {rc} >/var/lib/keisi-stub/rc")
            status, out = ssh(auto("demo", good_sha, COMMIT_C, "v2026.12.11.102", COMMIT_B), stdin="/root/good.bin")
            assert status == want and "recorded" not in out and stub_runs() == 1, (rc, status, out)
            assert_live("demo", COMMIT_B, "v2026.12.11.101", next_sha)
        reset_stub()

    with subtest("malformed requests are refused (2), nothing read or run"):
        good = auto("demo", good_sha, COMMIT_C, "v2026.12.11.102", COMMIT_B)
        w = good.split(" ")
        def with_(i, v):
            return " ".join(w[:i] + [v] + w[i + 1:])
        malformed = [
            "auto", "auto demo", f"auto demo {good_sha}",
            " " + good, good + " ", good.replace(" ", "  ", 1), good.replace(" ", "\t", 1),
            good + "\n", good + "\nid", "id\n" + good, good + " extra", good + " " + w[5],
            " ".join(w[:-1]), " ".join(w[1:]),
            with_(0, "AUTO"), with_(0, "automatic"), with_(0, "-auto"), with_(0, "--"),
            with_(1, "nope"), with_(1, "Demo"), with_(1, "-demo"), with_(1, "../demo"), with_(1, "demo;id"), with_(1, "$(id)"), with_(1, "demo/../other"),
            with_(2, good_sha.upper()), with_(2, good_sha[1:]), with_(2, good_sha + "0"), with_(2, "-" + good_sha[1:]),
            with_(3, COMMIT_C[1:]), with_(3, COMMIT_C.upper()), with_(3, "-" + COMMIT_C[1:]), with_(3, "none"), with_(3, "main"),
            with_(4, "2026.12.11"), with_(4, "v2026.12.11.1000"), with_(4, "v2026.12.11."), with_(4, "v2026.12.11-rc1"), with_(4, "main"), with_(4, "-v2026.12.11"),
            with_(5, "none"), with_(5, "unknown"), with_(5, ""), with_(5, COMMIT_B[1:]), with_(5, "-" + COMMIT_B[1:]), with_(5, "*"),
            with_(5, COMMIT_B + ";touch /tmp/pwned"), with_(5, COMMIT_B + " && touch /tmp/pwned"), with_(5, "`touch /tmp/pwned`"),
            good + " " * 4096,
            # No approval, or half of one, in the approved request's clothes.
            "approved " + " ".join(w[1:]), "approved " + " ".join(w[1:]) + " 1790000000 " + "0" * 32,
            # The ship user's requests, and the programs by name.
            " ".join(w[1:]), f"demo {good_sha}",
            f"{auto_deploy} " + " ".join(w[1:]), f"sudo -n {auto_deploy} " + " ".join(w[1:]), f"{auto_ship_deploy} demo {good_sha}",
            "id", "bash -i",
        ]
        for cmd in malformed:
            refused(cmd, stdin="/root/good.bin")
        status, out = ssh(good, stdin="/root/good.bin", user="ship", key="/root/ship_key")
        assert status == 2 and "keisi-receive: refused" in out, (status, out)
        status, out = ssh(good, stdin="/root/good.bin", extra="-T -o SetEnv=SSH_ORIGINAL_COMMAND=id")
        assert status == 0, (status, out)  # the request is what sshd says it is
        assert_live("demo", COMMIT_C, "v2026.12.11.102", good_sha)
        # The root script checks everything itself.
        reset_stub()
        a = [x for x in auto("demo", good_sha, COMMIT_D, "v2026.12.11.103", COMMIT_C).split(" ")][1:]
        def args_with(i, v):
            return shlex.join(a[:i] + [v] + a[i + 1:])
        for args in ["", "demo", shlex.join(a[:2]), shlex.join(a[:4]), shlex.join(a + ["x"]), shlex.join(["--"] + a), "--help",
                     args_with(0, "nope"), args_with(0, "demo\nother"), args_with(0, "demo "), args_with(0, "../demo"), args_with(0, ""),
                     args_with(1, "x" * 64), args_with(1, good_sha + "\n"), args_with(2, "HEAD"), args_with(2, COMMIT_D + "\n"),
                     args_with(3, "v1"), args_with(3, "v2026.12.11 x"), args_with(4, "none"), args_with(4, "unknown"), args_with(4, "")]:
            assert offset_after(auto_deploy, args) == (2, 0), args
            assert "keisi-hub-auto-deploy: refused" in home.succeed("cat /root/offset.out"), args
        home.succeed("test ! -e /tmp/pwned")
        assert stub_runs() == 0
        no_temp_dirs()

    # demo is at C from here on; `args` is always a deploy that would work.
    args = f"demo {good_sha} {COMMIT_D} v2026.12.11.103 {COMMIT_C}"

    def copy_refused(why):
        """The automatic deploy of `args` is refused (79), nothing read, by
        both the script shiphub reaches and the keisi-ship-deploy under it."""
        reset_stub()
        status, out = ssh("auto " + args, stdin="/root/good.bin")
        assert status == 79 and "keisi-hub: " in out and why in out and "nothing deployed" in out, (why, status, out)
        assert offset_after(auto_deploy, args) == (79, 0), why
        assert offset_after(auto_ship_deploy, args, as_user="root") == (79, 0), why
        assert stub_runs() == 0, why
        assert_live("demo", COMMIT_C, "v2026.12.11.102", good_sha)
        no_temp_dirs()

    with subtest("no automatic deploy while a production copy is loaded (79), of any app, whatever the marker is"):
        home.succeed(f"mkdir -m 0755 {MARKERS}")
        for what, make in [
            ("this app's", f"touch {MARKERS}/prodcopy-demo"),
            ("another app's", f"printf 'loaded=x\\nexpires=y\\n' >{MARKERS}/prodcopy-other"),
            ("an app this box no longer has", f"touch {MARKERS}/prodcopy-gone"),
            ("a dangling symlink", f"ln -s /nonexistent {MARKERS}/prodcopy-other"),
            ("a symlink to itself", f"ln -s prodcopy-other {MARKERS}/prodcopy-other"),
            ("a directory", f"mkdir {MARKERS}/prodcopy-other"),
            ("a fifo", f"mkfifo {MARKERS}/prodcopy-other"),
            ("unreadable", f"install -m 0000 /dev/null {MARKERS}/prodcopy-other"),
            ("no app", f"touch {MARKERS}/prodcopy-"),
            ("an odd name", f"touch {MARKERS}/$'prodcopy-\\n*'"),
            ("among others", f"touch {MARKERS}/a {MARKERS}/mailpit-tainted {MARKERS}/prodcopy-other {MARKERS}/z"),
        ]:
            home.succeed(make)
            copy_refused("a production copy is loaded on this box")
            home.succeed(f"find {MARKERS} -mindepth 1 -delete")
        home.succeed(f"journalctl -t keisi-hub -o cat | grep -qF 'demo: refused an automatic deploy of {COMMIT_D} v2026.12.11.103: a production copy is loaded'")

    with subtest("no automatic deploy when that cannot be told (79)"):
        for make in (f"touch {MARKERS}", f"ln -s /nonexistent {MARKERS}", f"mkdir /root/empty && ln -s /root/empty {MARKERS}"):
            home.succeed(f"rm -rf {MARKERS}", make)
            copy_refused("cannot tell whether a production copy is loaded")
        home.succeed(f"rm -rf {MARKERS} && mkdir -m 0755 {MARKERS}")
        home.succeed(f"ln -s /root/empty {LOADS}")
        copy_refused("cannot tell whether a production copy is being loaded")
        home.succeed(f"rm {LOADS}")

    with subtest("no automatic deploy while a copy is still loading (79): keisi-stage-load holds its lock, the marker is to come"):
        home.succeed(f"mkdir -m 0700 {LOADS} && touch {LOADS}/demo.lock {LOADS}/other.lock")
        home.succeed(f"systemd-run --unit=fake-load /run/current-system/sw/bin/flock {LOADS}/other.lock /run/current-system/sw/bin/sleep 600")
        home.wait_until_fails(f"flock -n {LOADS}/other.lock true", timeout=30)
        copy_refused("a production copy is being loaded or reset (other)")
        home.succeed("systemctl stop fake-load.service")
        # Its lock file stays, held by no one: no reason to refuse (below).

    with subtest("a copy that appears during the upload stops the deploy (79)"):
        reset_stub()
        home.succeed("mkfifo /root/slow && rm -f /root/slow.rc")
        home.succeed(
            f"(set +e; ssh {OPTS} -T -i /root/hub_key -- shiphub@localhost {shlex.quote('auto ' + args)} </root/slow >/root/slow.out 2>&1; echo $? >/root/slow.rc) >/dev/null 2>&1 &")
        home.succeed("(exec 4>/root/slow; head -c 100000 /root/good.bin >&4; while ! test -e /root/go; do sleep 0.2; done; tail -c +100001 /root/good.bin >&4) >/dev/null 2>&1 &")
        home.wait_until_succeeds("test -s /var/lib/keisi-ship/upload.*/demo.bin", timeout=60)
        # Meanwhile the app's lock is held: a second one is refused (75).
        status, out = ssh("auto " + args, stdin="/root/good.bin")
        assert status == 75 and "already under way" in out, (status, out)
        home.succeed(f"touch {MARKERS}/prodcopy-other && touch /root/go")
        home.wait_until_succeeds("test -s /root/slow.rc", timeout=60)
        out = home.succeed("cat /root/slow.rc /root/slow.out")
        assert out.startswith("79\n") and "a production copy is loaded on this box" in out and "upload verified" not in out, out
        assert stub_runs() == 0
        assert_live("demo", COMMIT_C, "v2026.12.11.102", good_sha)
        no_temp_dirs()

    with subtest("deploys somebody approved are not affected by a copy"):
        reset_stub()
        status, out = ssh("nonce demo")
        mt = re.fullmatch(r"keisi-nonce demo ([0-9a-f]{32})\n", out)
        assert status == 0 and mt, (status, out)
        notafter = int(home.succeed("date +%s").strip()) + 600
        fields = f"demo {next_sha} {COMMIT_E} v2026.12.12 {COMMIT_C} {notafter} {mt.group(1)}"
        def sign(opts):
            return home.succeed(f"${testsign}/bin/keisi-approve-testsign sign {opts} /root/approval_a {shlex.quote('${rpId}')} {shlex.quote('${origin}')} "
                                + shlex.quote(f"keisi-approve-v1 home {fields}")).strip()
        # A box that takes automatic deploys still checks approvals.
        status, out = ssh(f"approved {fields} {sign('-flags 0')}", stdin="/root/next.bin")
        assert status == 77 and stub_runs() == 0, (status, out)
        status, out = ssh(f"approved {fields} {sign('-flags 1')}", stdin="/root/next.bin")
        assert status == 0, (status, out)
        assert_live("demo", COMMIT_E, "v2026.12.12", next_sha)
        status, out = ssh(f"demo {good_sha} {COMMIT_C} v2026.12.11.102 {COMMIT_E}", stdin="/root/good.bin", user="ship", key="/root/ship_key")
        assert status == 0, (status, out)
        assert_live("demo", COMMIT_C, "v2026.12.11.102", good_sha)
        copy_refused("a production copy is loaded on this box")

    with subtest("the copy gone, they go through again; of two at once, one deploys"):
        # What keisi-stage and Mailpit leave behind is no copy.
        home.succeed(f"rm {MARKERS}/prodcopy-other && touch {MARKERS}/mailpit-tainted {MARKERS}/.prodcopy-other.new {MARKERS}/xprodcopy-other")
        reset_stub()
        home.succeed("echo 3 >/var/lib/keisi-stub/sleep")
        home.succeed(
            "for i in 1 2; do "
            f"(set +e; ssh {OPTS} -T -i /root/hub_key -- shiphub@localhost {shlex.quote('auto ' + args)} </root/good.bin >/root/cc$i.out 2>&1; echo $? >/root/cc$i.rc) >/dev/null 2>&1 & "
            "done")
        home.wait_until_succeeds("test -s /root/cc1.rc && test -s /root/cc2.rc", timeout=120)
        rcs = sorted(int(home.succeed(f"cat /root/cc{i}.rc").strip()) for i in (1, 2))
        assert rcs in ([0, 75], [0, 76]), (rcs, home.succeed("cat /root/cc1.out /root/cc2.out"))
        assert stub_runs() == 1
        assert_live("demo", COMMIT_D, "v2026.12.11.103", good_sha)

    with subtest("a manual deploy makes the state unknown, and automatic deploys stop"):
        reset_stub()
        status, out = ssh(f"demo {next_sha}", stdin="/root/next.bin", user="ship", key="/root/ship_key")
        assert status == 0 and live("demo") == ["keisi-live", "demo", "unknown"], (status, out)
        status, out = ssh(auto("demo", good_sha, COMMIT_F, "v2026.12.11.104", COMMIT_D), stdin="/root/good.bin")
        assert status == 76 and "it is unknown; nothing deployed" in out, (status, out)
        assert stub_runs() == 1
        no_temp_dirs()
  '';
}
