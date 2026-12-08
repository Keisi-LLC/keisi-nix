{ pkgs, self, sops-nix }:

# NixOS VM test of services.keisi.rustfs and services.keisi.listeners on a
# keisi-home-shaped box:
#
#   rustfs     RustFS on 127.0.0.1 only, root keys made on the box and kept
#              across restarts, each app's bucket and env file (default and
#              custom variable names), app@<app> loading it; S3 and STS
#              (AssumeRole, then the temporary key) through Caddy at
#              https://s3.<domain>, from the laptop and from Forge
#   listeners  https://demo-admin.<domain> reaches the app's second socket,
#              APP_ADMIN_ADDR names it in app@demo, Forge is refused it, and
#              an app without either option keeps the plain template
#
#   nix build .#checks.x86_64-linux.rustfs -L
#
# As in staging-access: no real tailnet (the box's second NIC is named
# tailscale0), Caddy's internal CA, and socat stubs for the apps.

let
  domain = "keisi.test";

  # One HTTP/1.0 answer.
  answer = what: pkgs.writeShellScript "answer" ''
    read -r _ || true
    printf 'HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n${what}\n'
  '';

  # The demo app's two sockets: app.sock and the second listener.
  demoStub = {
    description = "stub demo (app.sock and demo-admin.sock)";
    wantedBy = [ "multi-user.target" ];
    serviceConfig = {
      User = "apps";
      Group = "apps";
      RuntimeDirectory = "apps/demo";
      RuntimeDirectoryMode = "0750";
      UMask = "0007";
      ExecStart = pkgs.writeShellScript "stub-demo" ''
        ${pkgs.socat}/bin/socat UNIX-LISTEN:/run/apps/demo/app.sock,fork EXEC:${answer "app=demo"} &
        ${pkgs.socat}/bin/socat UNIX-LISTEN:/run/apps/demo/demo-admin.sock,fork EXEC:${answer "admin=demo"} &
        wait
      '';
    };
  };

  client = { pkgs, ... }: {
    virtualisation.vlans = [ 2 ];
    environment.systemPackages = [ pkgs.curl pkgs.libxml2 ];
  };
in
pkgs.testers.runNixOSTest {
  name = "rustfs";

  nodes = {
    box = { lib, pkgs, ... }: {
      imports = [
        self.nixosModules.base
        self.nixosModules.apps
        sops-nix.nixosModules.sops
      ];
      virtualisation.memorySize = 2048;
      virtualisation.interfaces.tailscale0 = { vlan = 2; assignIP = true; };

      keisi.caddyEmail = "test@example.invalid";
      keisi.tailnetOnly.enable = true;
      services.tailscale.enable = lib.mkForce false;

      services.keisi = {
        enable = true;
        env = "prod";
        wildcardDomain = domain;
        wildcardTls = "issuer internal";
        apps = [ "demo" "other" "plain" ];
        restrictedClients = {
          # forge: box 1, forge 2, laptop 3
          addresses = [ "192.168.2.2/32" "2001:db8:2::2/128" ];
          apps = [ "demo" "other" "plain" ];
        };
        listeners.demo-admin = { app = "demo"; envVar = "APP_ADMIN_ADDR"; };
        rustfs = {
          enable = true;
          apps.demo = { };
          apps.other = {
            bucket = "other-files";
            envNames = {
              endpoint = "R2_ENDPOINT";
              region = null;
              bucket = "R2_BUCKET";
              accessKey = "R2_ACCESS_KEY_ID";
              secretKey = "R2_SECRET_ACCESS_KEY";
            };
          };
        };
      };

      systemd.services.stub-demo = demoStub;
      environment.systemPackages = [ pkgs.curl ];
    };

    forge = client; # 192.168.2.2
    laptop = client; # 192.168.2.3
  };

  testScript = ''
    import shlex

    D = "${domain}"
    BOX = "192.168.2.1"

    def curl(node, args):
        out = node.succeed(f"curl -sk -o /tmp/body -w '%{{http_code}}' --max-time 20 {args}; echo; cat /tmp/body")
        code, _, body = out.partition("\n")
        return int(code), body

    def https(name, path="/"):
        return f"--connect-to ::{BOX}:443 https://{name}.{D}{path}"

    def s3(node, method, path, access, secret, token=None, data=None, service="s3"):
        extra = f"-H {shlex.quote('x-amz-security-token: ' + token)} " if token else ""
        body = f"--data-binary {shlex.quote(data)} " if data is not None else ""
        return curl(node, f"-X {method} --aws-sigv4 aws:amz:us-east-1:{service} --user {shlex.quote(access + ':' + secret)} "
                          f"{extra}{body}{https('s3', path)}")

    start_all()
    box.wait_for_unit("keisi-rustfs.service")
    box.wait_for_unit("keisi-rustfs-apps.service")
    box.wait_for_unit("caddy.service")
    box.wait_for_unit("stub-demo.service")
    box.wait_for_open_port(443)
    for n in [forge, laptop]:
        n.wait_for_unit("multi-user.target")

    access = box.succeed("cat /var/lib/keisi-rustfs/root-access-key").strip()
    secret = box.succeed("cat /var/lib/keisi-rustfs/root-secret-key").strip()

    with subtest("RustFS: loopback only, keys made on the box and private"):
        box.succeed("ss -ltn | grep -q '127.0.0.1:9000 '")
        box.fail("ss -ltn | grep ':9000 ' | grep -v 127.0.0.1")
        box.fail("ss -ltn | grep -q ':9001 '")  # no console
        assert box.succeed("stat -c '%U %a' /var/lib/keisi-rustfs").strip() == "keisi-rustfs 700"
        for f in ["root-access-key", "root-secret-key"]:
            assert box.succeed(f"stat -c '%U %a' /var/lib/keisi-rustfs/{f}").strip() == "keisi-rustfs 600"
        assert len(access) == 20 and len(secret) == 40, (len(access), len(secret))
        box.fail("sudo -u apps cat /var/lib/keisi-rustfs/root-secret-key")

    with subtest("each app's env file, and only these apps load one"):
        assert box.succeed("stat -c '%U %a' /run/keisi-rustfs/demo.env").strip() == "root 400"
        demo = box.succeed("cat /run/keisi-rustfs/demo.env")
        for line in [f"S3_ENDPOINT=https://s3.{D}", "S3_REGION=us-east-1", "S3_BUCKET=demo",
                     f"S3_ACCESS_KEY_ID={access}", f"S3_SECRET_ACCESS_KEY={secret}"]:
            assert line in demo.splitlines(), (line, demo)
        other = box.succeed("cat /run/keisi-rustfs/other.env")
        assert other.splitlines() == [f"R2_ENDPOINT=https://s3.{D}", "R2_BUCKET=other-files",
                                      f"R2_ACCESS_KEY_ID={access}", f"R2_SECRET_ACCESS_KEY={secret}"], other
        box.fail("test -e /run/keisi-rustfs/plain.env")

        show = lambda app, prop: box.succeed(f"systemctl show app@{app} -p {prop} --value")
        assert "/run/keisi-rustfs/demo.env" in show("demo", "EnvironmentFiles")
        assert "/run/keisi-rustfs/other.env" in show("other", "EnvironmentFiles")
        assert "keisi-rustfs" not in show("plain", "EnvironmentFiles")
        assert "APP_ADMIN_ADDR=/run/apps/demo/demo-admin.sock" in show("demo", "Environment")
        assert "APP_ADMIN_ADDR" not in show("other", "Environment")
        # The template alone for an app that uses neither option.
        box.fail("systemctl cat app@plain | grep -q overrides.conf")
        box.succeed("systemctl cat app@demo | grep -q 'app@demo.service.d/overrides.conf'")

    with subtest("S3 through Caddy at https://s3.<domain>, from the laptop and from Forge"):
        code, body = s3(laptop, "PUT", "/demo/hello.txt", access, secret, data="hello from the laptop")
        assert code == 200, (code, body)
        code, body = s3(forge, "GET", "/demo/hello.txt", access, secret)
        assert code == 200 and "hello from the laptop" in body, (code, body)
        code, body = s3(laptop, "GET", "/other-files/", access, secret)
        assert code == 200, ("the second app's bucket exists", code, body)
        code, body = s3(laptop, "GET", "/demo/hello.txt", access, "wrong" + secret[5:])
        assert code == 403, ("a wrong key is refused", code, body)

    with subtest("STS: AssumeRole hands out a temporary key that works"):
        code, body = s3(laptop, "POST", "/", access, secret, service="sts",
                        data="Action=AssumeRole&Version=2011-06-15&DurationSeconds=900")
        assert code == 200, (code, body)
        laptop.succeed(f"cat > /tmp/sts.xml <<'EOF'\n{body}\nEOF")
        get = lambda tag: laptop.succeed(f"xmllint --xpath \"string(//*[local-name()='{tag}'])\" /tmp/sts.xml").strip()
        tmp_access, tmp_secret, token = get("AccessKeyId"), get("SecretAccessKey"), get("SessionToken")
        assert tmp_access and tmp_access != access and token, body
        code, body = s3(laptop, "GET", "/demo/hello.txt", tmp_access, tmp_secret, token=token)
        assert code == 200 and "hello from the laptop" in body, (code, body)

    with subtest("the second listener: its own name, refused to Forge"):
        code, body = curl(laptop, https("demo-admin"))
        assert code == 200 and "admin=demo" in body, (code, body)
        code, body = curl(forge, https("demo-admin"))
        assert code == 403, (code, body)
        code, body = curl(forge, https("demo"))
        assert code == 200 and "app=demo" in body, (code, body)

    with subtest("restarts keep the keys and the data"):
        box.succeed("systemctl restart keisi-rustfs.service keisi-rustfs-apps.service")
        box.wait_for_unit("keisi-rustfs-apps.service")
        assert box.succeed("cat /var/lib/keisi-rustfs/root-secret-key").strip() == secret
        code, body = s3(laptop, "GET", "/demo/hello.txt", access, secret)
        assert code == 200 and "hello from the laptop" in body, (code, body)
  '';
}
