{ pkgs, self, sops-nix }:

# NixOS VM test of the `ship` user (modules/ship.nix): the ship key reaches
# keisi-deploy for a good upload and can do nothing else.
#
#   nix build .#checks.x86_64-linux.keisi-ship -L
#
# keisi-deploy is a stub that records how it was run. The real keisi-ship
# client is tested separately, in keisi-infra (tools/tests/keisi-ship-test.sh).

let
  # Fixed test keys from nixpkgs (published; never used outside tests).
  keys = import "${pkgs.path}/nixos/tests/ssh-keys.nix" pkgs;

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
    rm -f "$2"
    exit "$(cat "$out/rc" 2>/dev/null || echo 0)"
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
      apps = [ "demo" "other" ];
      package = stubDeploy;
    };
    # apps.nix puts the caddy user in the apps group, which needs Caddy on
    # (real boxes always have it, through domains or wildcardDomain).
    services.caddy.enable = true;
  };

  testScript = ''
    import hashlib, shlex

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
        box.succeed("! ls -d /tmp/keisi-ship.* 2>/dev/null")

    box.succeed("head -c 300000 /dev/urandom >/root/good.bin")
    good_sha = box.succeed("sha256sum </root/good.bin | cut -d' ' -f1").strip()
    assert len(good_sha) == 64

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
        status, out = box.execute(f"scp {OPTS} -i /root/ship_key /root/good.bin ship@localhost:/tmp/x 2>&1")
        assert status != 0, out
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
        assert app == "demo" and path.startswith("/tmp/keisi-ship.") and path.endswith("/demo.bin"), last
        assert "keisi-deploy-demo.service" in last["cgroup"], last
        no_temp_dirs()

    with subtest("keisi-deploy's status comes back"):
        reset_stub()
        box.succeed("echo 3 >/var/lib/keisi-stub/rc")
        status, out = ssh(f"other {good_sha}", stdin="/root/good.bin")
        assert status == 3 and "keisi-deploy: stub deployed other" in out, (status, out)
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
        ]:
            status, out = box.execute(f"sudo -u ship /run/wrappers/bin/sudo -n {deploy} {args} </root/good.bin 2>&1")
            assert status == 2 and "keisi-ship-deploy: refused" in out, (args, status, out)
        assert not stub_ran()
        no_temp_dirs()
  '';
}
