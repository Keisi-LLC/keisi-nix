{ pkgs, self, sops-nix, perAppUsers ? false }:

# NixOS VM test of services.keisi.rustfs and services.keisi.listeners on a
# keisi-home-shaped box:
#
#   rustfs     RustFS on 127.0.0.1 only, root keys made on the box, kept
#              across restarts and given to no app; each app's bucket, its
#              own RustFS user (that bucket only: not another bucket, a new
#              bucket or the admin API) and env file (default and custom
#              variable names); a real app@ start reading it; S3 and STS
#              through Caddy at https://s3.<domain>, from the laptop and
#              from Forge, with the session policy and the user's policy
#              both enforced; no anonymous access, and an app's key cannot
#              set a bucket policy or delete its bucket (multipart and
#              listing still work); a bucket's CORS rule answers only its
#              app's origin; a dropped app's env file
#              removed and user disabled; RustFS down makes the env step
#              fail after its minute instead of hanging app starts; after a
#              reboot the env files are made before the apps start; each
#              env file out of every app's reach, and (with
#              services.keisi.perAppUsers, every app its own user) the
#              environment of the app that loads it out of the others'
#   listeners  https://demo-admin.<domain> reaches the app's second socket,
#              APP_ADMIN_ADDR names it in app@demo, Forge is refused it
#              (IPv4, IPv6, an uppercase Host), and an app without either
#              option keeps the plain template
#
#   nix build .#checks.x86_64-linux.rustfs -L
#   nix build .#checks.x86_64-linux.rustfs-per-app-users -L
#
# The second is the same test with services.keisi.perAppUsers, as on
# keisi-home: every app its own user. Without it the apps share `apps`, and
# the test shows that each can read the others' keys from their process.
#
# As in staging-access: no real tailnet (the box's second NIC is named
# tailscale0), Caddy's internal CA, and socat stubs for the apps.

let
  domain = "keisi.test";
  # The user the demo stub runs as, as app@demo would.
  demoUser = if perAppUsers then "app-demo" else "apps";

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
      User = demoUser;
      Group = demoUser;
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

  # A real app for app@other (/opt/apps/other/current): it lists its bucket
  # with the key pair from its env file, notes what it saw, and answers
  # /healthz on its socket so the health gate passes.
  otherApp = pkgs.writeShellScript "other-app" ''
    PATH=${pkgs.lib.makeBinPath [ pkgs.coreutils pkgs.curl pkgs.socat ]}
    code="$(printf 'user = "%s:%s"\n' "$R2_ACCESS_KEY_ID" "$R2_SECRET_ACCESS_KEY" |
      curl -s -K - -o /dev/null -w '%{http_code}' --aws-sigv4 aws:amz:us-east-1:s3 \
        "http://127.0.0.1:9000/$R2_BUCKET/")"
    printf 'endpoint=%s bucket=%s key=%s list=%s\n' "$R2_ENDPOINT" "$R2_BUCKET" "$R2_ACCESS_KEY_ID" "$code" > seen.new
    mv seen.new seen
    exec socat UNIX-LISTEN:/run/apps/other/app.sock,fork EXEC:${answer "app=other"}
  '';

  client = { pkgs, ... }: {
    virtualisation.vlans = [ 2 ];
    environment.systemPackages = [ pkgs.curl pkgs.libxml2 pkgs.openssl ];
  };
in
pkgs.testers.runNixOSTest {
  name = if perAppUsers then "rustfs-per-app-users" else "rustfs";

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
        inherit perAppUsers;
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
          apps.demo.corsOrigins = [ "https://demo.${domain}" ];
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
      systemd.tmpfiles.rules = [ "L+ /opt/apps/other/current - - - - ${otherApp}" ];
      environment.systemPackages = [ pkgs.curl pkgs.rustfs-cli pkgs.libxml2 ];
    };

    forge = client; # 192.168.2.2
    laptop = client; # 192.168.2.3
  };

  testScript = ''
    import json
    import shlex, time, urllib.parse

    D = "${domain}"
    PER_APP = ${if perAppUsers then "True" else "False"}
    # The user each app runs as, and the distinct users the apps run as.
    USER = {a: (f"app-{a}" if PER_APP else "apps") for a in ["demo", "other", "plain"]}
    APP_USERS = sorted(set(USER.values()))
    BOX = "192.168.2.1"
    BOX6 = "[2001:db8:2::1]"

    def curl(node, args):
        out = node.succeed(f"curl -sk -o /tmp/body -w '%{{http_code}}' --max-time 20 {args}; echo; cat /tmp/body")
        code, _, body = out.partition("\n")
        return int(code), body

    def https(name, path="/", addr=BOX):
        return f"--connect-to ::{addr}:443 {shlex.quote(f'https://{name}.{D}{path}')}"

    def s3(node, method, path, key=None, token=None, data=None, service="s3"):
        auth = f"--aws-sigv4 aws:amz:us-east-1:{service} --user {shlex.quote(key[0] + ':' + key[1])} " if key else ""
        extra = f"-H {shlex.quote('x-amz-security-token: ' + token)} " if token else ""
        body = f"--data-binary {shlex.quote(data)} " if data is not None else ""
        return curl(node, f"-X {method} {auth}{extra}{body}{https('s3', path)}")

    def assume(node, key, policy=None):
        form = "Action=AssumeRole&Version=2011-06-15&DurationSeconds=900"
        if policy:
            form += "&Policy=" + urllib.parse.quote(policy, safe="")
        code, body = s3(node, "POST", "/", key, data=form, service="sts")
        assert code == 200, ("AssumeRole", code, body)
        node.succeed(f"cat > /tmp/sts.xml <<'EOF'\n{body}\nEOF")
        get = lambda tag: node.succeed(f"xmllint --xpath \"string(//*[local-name()='{tag}'])\" /tmp/sts.xml").strip()
        tmp = (get("AccessKeyId"), get("SecretAccessKey"))
        token = get("SessionToken")
        assert tmp[0] and token, body
        return tmp, token

    def expect(want, got, what):
        code, body = got
        assert code == want, f"{what}: got {code}, want {want}: {body[:300]!r}"
        return body

    start_all()
    box.wait_for_unit("keisi-rustfs.service")
    box.wait_for_unit("keisi-rustfs-apps.service")
    box.wait_for_unit("caddy.service")
    box.wait_for_unit("stub-demo.service")
    box.wait_for_unit("app@other.service")
    box.wait_for_open_port(443)
    for n in [forge, laptop]:
        n.wait_for_unit("multi-user.target")

    root = (box.succeed("cat /var/lib/keisi-rustfs/root-access-key").strip(),
            box.succeed("cat /var/lib/keisi-rustfs/root-secret-key").strip())
    demo_key = ("keisi-app-demo", box.succeed("cat /var/lib/keisi-rustfs-apps/demo.secret").strip())
    other_key = ("keisi-app-other", box.succeed("cat /var/lib/keisi-rustfs-apps/other.secret").strip())
    RC = f"RC_CONFIG_DIR=/tmp/rc RC_HOST_local=http://{root[0]}:{root[1]}@127.0.0.1:9000 rc"

    with subtest("RustFS: loopback only, keys made on the box and private"):
        box.succeed("ss -ltn | grep -q '127.0.0.1:9000 '")
        box.fail("ss -ltn | grep ':9000 ' | grep -v 127.0.0.1")
        box.fail("ss -ltn | grep -q ':9001 '")  # no console
        assert box.succeed("stat -c '%U %a' /var/lib/keisi-rustfs").strip() == "keisi-rustfs 700"
        for f in ["root-access-key", "root-secret-key"]:
            assert box.succeed(f"stat -c '%U %a' /var/lib/keisi-rustfs/{f}").strip() == "keisi-rustfs 600"
        assert len(root[0]) == 20 and len(root[1]) == 40, (len(root[0]), len(root[1]))
        for u in APP_USERS:
            box.fail(f"sudo -u {u} cat /var/lib/keisi-rustfs/root-secret-key")
        assert box.succeed("stat -c '%U %a' /var/lib/keisi-rustfs-apps").strip() == "root 700"
        for app in ["demo", "other"]:
            assert box.succeed(f"stat -c '%U %a' /var/lib/keisi-rustfs-apps/{app}.secret").strip() == "root 600"
        assert len(demo_key[1]) == 40 and demo_key[1] != other_key[1] and root[1] not in (demo_key[1], other_key[1])
        box.fail(f"sudo -u {USER['demo']} cat /var/lib/keisi-rustfs-apps/demo.secret")

    with subtest("each app's env file has its own user's key, never the root pair"):
        assert box.succeed("stat -c '%U %a' /run/keisi-rustfs/demo.env").strip() == "root 400"
        demo = box.succeed("cat /run/keisi-rustfs/demo.env")
        assert demo.splitlines() == [f"S3_ENDPOINT=https://s3.{D}", "S3_REGION=us-east-1", "S3_BUCKET=demo",
                                     "S3_ACCESS_KEY_ID=keisi-app-demo", f"S3_SECRET_ACCESS_KEY={demo_key[1]}"], demo
        other = box.succeed("cat /run/keisi-rustfs/other.env")
        assert other.splitlines() == [f"R2_ENDPOINT=https://s3.{D}", "R2_BUCKET=other-files",
                                      "R2_ACCESS_KEY_ID=keisi-app-other", f"R2_SECRET_ACCESS_KEY={other_key[1]}"], other
        box.fail("test -e /run/keisi-rustfs/plain.env")
        box.fail(f"grep -rq {shlex.quote(root[1])} /run/keisi-rustfs")

        show = lambda app, prop: box.succeed(f"systemctl show app@{app} -p {prop} --value")
        assert "/run/keisi-rustfs/demo.env" in show("demo", "EnvironmentFiles")
        assert "/run/keisi-rustfs/other.env" in show("other", "EnvironmentFiles")
        assert "keisi-rustfs" not in show("plain", "EnvironmentFiles")
        assert "APP_ADMIN_ADDR=/run/apps/demo/demo-admin.sock" in show("demo", "Environment")
        assert "APP_ADMIN_ADDR" not in show("other", "Environment")
        # The template alone for an app that uses neither option.
        box.fail("systemctl cat app@plain | grep -q overrides.conf")
        box.succeed("systemctl cat app@demo | grep -q 'app@demo.service.d/overrides.conf'")

    with subtest("a real app@ start reads its env file and reaches its bucket"):
        seen = box.succeed("cat /var/lib/apps/other/seen").strip()
        assert seen == f"endpoint=https://s3.{D} bucket=other-files key=keisi-app-other list=200", seen
        assert box.succeed("systemctl show app@other -p NRestarts --value").strip() == "0"

    with subtest("one app cannot read another's env file, nor the keys in its process"):
        # The env files are root's 0400, in a root 0700 directory; systemd
        # reads them, as root, when the app starts.
        assert box.succeed("stat -c '%U %a' /run/keisi-rustfs").strip() == "root 700"
        for u in APP_USERS:
            box.fail(f"sudo -u {u} cat /run/keisi-rustfs/demo.env")
            box.fail(f"sudo -u {u} cat /run/keisi-rustfs/other.env")
            box.fail(f"sudo -u {u} ls /run/keisi-rustfs")
        # app@other holds its secret key in its environment, which only its
        # user (and root) can read. With perAppUsers that is app-other alone,
        # not app-demo, whatever app-demo runs; without it, every app is
        # `apps` and reads it (what perAppUsers closes).
        pid = box.succeed("systemctl show -p MainPID --value app@other").strip()
        box.succeed(f"grep -qa R2_SECRET_ACCESS_KEY={other_key[1]} /proc/{pid}/environ")
        assert box.succeed("stat -c %U /proc/" + pid).strip() == USER["other"]
        box.succeed(f"setpriv --reuid={USER['other']} --regid={USER['other']} --clear-groups grep -qa R2_SECRET_ACCESS_KEY /proc/{pid}/environ")
        if PER_APP:
            box.fail(f"setpriv --reuid=app-demo --regid=app-demo --clear-groups cat /proc/{pid}/environ")
        else:
            box.succeed(f"setpriv --reuid=apps --regid=apps --clear-groups grep -qa R2_SECRET_ACCESS_KEY={other_key[1]} /proc/{pid}/environ")

    with subtest("S3 through Caddy: each app's user reaches its bucket and nothing else"):
        expect(200, s3(laptop, "PUT", "/demo/hello.txt", demo_key, data="hello from the laptop"), "demo PUT")
        body = expect(200, s3(forge, "GET", "/demo/hello.txt", demo_key), "Forge GET with demo's key")
        assert "hello from the laptop" in body
        expect(200, s3(laptop, "PUT", "/other-files/o.txt", other_key, data="other's file"), "other PUT")
        expect(403, s3(laptop, "GET", "/other-files/o.txt", demo_key), "demo's key on other's object")
        expect(403, s3(laptop, "GET", "/other-files/", demo_key), "demo's key listing other's bucket")
        expect(403, s3(laptop, "PUT", "/other-files/x.txt", demo_key, data="x"), "demo's key writing to other's bucket")
        expect(403, s3(laptop, "PUT", "/newbucket", demo_key), "demo's key making a bucket")
        for path in ["/rustfs/admin/v3/list-users", "/minio/admin/v3/list-users", "/minio/admin/v3/info"]:
            expect(403, s3(laptop, "GET", path, demo_key), f"demo's key on the admin API {path}")
        expect(200, s3(box, "GET", "/rustfs/admin/v3/list-users", root), "the root pair on the admin API (the path is real)")
        expect(403, s3(laptop, "GET", "/demo/hello.txt"), "anonymous GET")
        expect(403, s3(forge, "GET", "/demo/"), "anonymous listing from Forge")
        expect(403, s3(laptop, "PUT", "/demo/anon.txt", data="x"), "anonymous PUT")
        expect(403, s3(laptop, "GET", "/demo/hello.txt", (demo_key[0], "wrong" + demo_key[1][5:])), "a wrong secret")

    with subtest("an app's key cannot open its bucket to anyone, or delete it; multipart still works"):
        public = '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":["*"]},"Action":["s3:GetObject","s3:PutObject","s3:ListBucket"],"Resource":["arn:aws:s3:::demo","arn:aws:s3:::demo/*"]}]}'
        expect(403, s3(laptop, "PUT", "/demo?policy", demo_key, data=public), "demo's key setting a bucket policy")
        expect(403, s3(laptop, "DELETE", "/demo?policy", demo_key), "demo's key deleting the bucket policy")
        expect(403, s3(laptop, "DELETE", "/demo", demo_key), "demo's key deleting its bucket")
        expect(403, s3(laptop, "GET", "/demo/hello.txt"), "anonymous GET, after")
        expect(403, s3(laptop, "PUT", "/demo/anon.txt", data="x"), "anonymous PUT, after")
        tmp, token = assume(laptop, demo_key)
        expect(403, s3(laptop, "PUT", "/demo?policy", tmp, token=token, data=public), "demo's STS key setting a bucket policy")
        expect(403, s3(laptop, "GET", "/demo/hello.txt"), "anonymous GET, after the STS try")
        # What the apps use: list, multipart, head, delete and batch delete.
        expect(200, s3(laptop, "GET", "/demo?list-type=2&prefix=hello", demo_key), "demo ListObjectsV2")
        body = expect(200, s3(laptop, "POST", "/demo/mp.bin?uploads", demo_key), "demo starting a multipart upload")
        laptop.succeed(f"cat > /tmp/mp.xml <<'EOF'\n{body}\nEOF")
        upload = laptop.succeed("xmllint --xpath \"string(//*[local-name()='UploadId'])\" /tmp/mp.xml").strip()
        assert upload, body
        q = urllib.parse.quote(upload, safe="")
        expect(200, s3(laptop, "PUT", f"/demo/mp.bin?partNumber=1&uploadId={q}", demo_key, data="part one"), "demo uploading a part")
        expect(200, s3(laptop, "GET", f"/demo/mp.bin?uploadId={q}", demo_key), "demo listing its parts")
        expect(200, s3(laptop, "GET", "/demo?uploads", demo_key), "demo listing multipart uploads")
        expect(204, s3(laptop, "DELETE", f"/demo/mp.bin?uploadId={q}", demo_key), "demo aborting the upload")
        # A multipart upload completed, then read back.
        body = expect(200, s3(laptop, "POST", "/demo/mp2.bin?uploads", demo_key), "demo starting a second upload")
        laptop.succeed(f"cat > /tmp/mp.xml <<'EOF'\n{body}\nEOF")
        upload = laptop.succeed("xmllint --xpath \"string(//*[local-name()='UploadId'])\" /tmp/mp.xml").strip()
        q = urllib.parse.quote(upload, safe="")
        laptop.succeed(f"curl -sk -o /dev/null -D /tmp/part.hdr --max-time 20 -X PUT --aws-sigv4 aws:amz:us-east-1:s3 "
                       f"--user {shlex.quote(demo_key[0] + ':' + demo_key[1])} --data-binary 'one part' "
                       f"{https('s3', f'/demo/mp2.bin?partNumber=1&uploadId={q}')}")
        etag = laptop.succeed("grep -i '^etag:' /tmp/part.hdr | cut -d' ' -f2 | tr -d '\\r'").strip()
        done = f"<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{etag}</ETag></Part></CompleteMultipartUpload>"
        expect(200, s3(laptop, "POST", f"/demo/mp2.bin?uploadId={q}", demo_key, data=done), "demo completing the upload")
        assert expect(200, s3(laptop, "GET", "/demo/mp2.bin", demo_key), "demo reading it back") == "one part"
        # HEAD on an object and on the bucket (-I: no body to wait for).
        for path in ["/demo/mp2.bin", "/demo"]:
            out = laptop.succeed(f"curl -sk -I -o /dev/null -w '%{{http_code}}' --max-time 20 --aws-sigv4 aws:amz:us-east-1:s3 "
                                 f"--user {shlex.quote(demo_key[0] + ':' + demo_key[1])} {https('s3', path)}")
            assert out.strip() == "200", (path, out)
        # Batch delete (DeleteObjects is s3:DeleteObject).
        batch = "<Delete><Object><Key>mp2.bin</Key></Object></Delete>"
        md5 = laptop.succeed(f"printf %s {shlex.quote(batch)} | openssl dgst -md5 -binary | base64").strip()
        expect(200, curl(laptop, f"-X POST --aws-sigv4 aws:amz:us-east-1:s3 --user {shlex.quote(demo_key[0] + ':' + demo_key[1])} "
                                 f"-H {shlex.quote('Content-MD5: ' + md5)} --data-binary {shlex.quote(batch)} {https('s3', '/demo?delete')}"), "demo batch delete")
        expect(404, s3(laptop, "GET", "/demo/mp2.bin", demo_key), "the batch-deleted object")
        expect(200, s3(laptop, "PUT", "/demo/gone.txt", demo_key, data="x"), "demo PUT before delete")
        expect(204, s3(laptop, "DELETE", "/demo/gone.txt", demo_key), "demo DELETE")

    with subtest("CORS: an app's own pages may upload to its bucket from the browser, nobody else's"):
        def headers(args):
            out = laptop.succeed(f"curl -sk -o /dev/null -D - --max-time 20 {args}").lower()
            return int(out.split()[1]), out
        def preflight(path, origin):
            return headers(f"-X OPTIONS -H {shlex.quote('Origin: ' + origin)} -H 'Access-Control-Request-Method: PUT' "
                           f"-H 'Access-Control-Request-Headers: content-type' {https('s3', path)}")
        allow = f"access-control-allow-origin: https://demo.{D}"
        code, out = preflight("/demo/up.bin", f"https://demo.{D}")
        assert code == 200 and allow in out, (code, out)
        code, out = preflight("/demo/up.bin", "https://evil.example")
        assert "access-control-allow-origin" not in out, ("another origin", code, out)
        code, out = preflight("/other-files/up.bin", f"https://demo.{D}")
        assert "access-control-allow-origin" not in out, ("a bucket without CORS", code, out)
        # The app's own key may not change the rule.
        rule = "<CORSConfiguration><CORSRule><AllowedOrigin>*</AllowedOrigin><AllowedMethod>PUT</AllowedMethod></CORSRule></CORSConfiguration>"
        expect(403, s3(laptop, "PUT", "/demo?cors", demo_key, data=rule), "demo's key setting CORS")
        expect(403, s3(laptop, "DELETE", "/demo?cors", demo_key), "demo's key deleting CORS")
        code, out = preflight("/demo/up.bin", "https://evil.example")
        assert "access-control-allow-origin" not in out, ("after the app key's tries", code, out)
        # The PUT itself names the origin too, or the browser drops the answer.
        code, out = headers(f"-X PUT --aws-sigv4 aws:amz:us-east-1:s3 --user {shlex.quote(demo_key[0] + ':' + demo_key[1])} "
                            f"-H {shlex.quote('Origin: https://demo.' + D)} --data-binary x {https('s3', '/demo/up.bin')}")
        assert code == 200 and allow in out, (code, out)

    with subtest("STS: temporary keys are the app user's policy, narrowed by the session policy"):
        tmp, token = assume(laptop, demo_key)
        assert tmp[0] not in (root[0], demo_key[0])
        body = expect(200, s3(laptop, "GET", "/demo/hello.txt", tmp, token=token), "no session policy: own bucket")
        assert "hello from the laptop" in body
        expect(403, s3(laptop, "GET", "/other-files/o.txt", tmp, token=token), "no session policy: other's bucket")
        expect(403, s3(laptop, "PUT", "/newbucket2", tmp, token=token), "no session policy: new bucket")
        expect(403, s3(laptop, "GET", "/rustfs/admin/v3/list-users", tmp, token=token), "no session policy: admin API")

        narrow = '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject","s3:PutObject"],"Resource":["arn:aws:s3:::demo/acct1/*"]}]}'
        tmp, token = assume(forge, demo_key, narrow)
        expect(200, s3(forge, "PUT", "/demo/acct1/a.txt", tmp, token=token, data="acct1"), "session policy: inside")
        expect(403, s3(forge, "GET", "/demo/hello.txt", tmp, token=token), "session policy: outside its prefix")
        expect(403, s3(forge, "PUT", "/demo/acct2/a.txt", tmp, token=token, data="x"), "session policy: another prefix")
        expect(403, s3(forge, "GET", "/other-files/o.txt", tmp, token=token), "session policy: other's bucket")

        wide = '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:*"],"Resource":["arn:aws:s3:::*"]}]}'
        tmp, token = assume(laptop, demo_key, wide)
        expect(403, s3(laptop, "GET", "/other-files/o.txt", tmp, token=token), "a wide session policy cannot widen the user's")

    with subtest("the second listener: its own name, refused to Forge"):
        body = expect(200, curl(laptop, https("demo-admin")), "laptop to demo-admin")
        assert "admin=demo" in body
        expect(403, curl(forge, https("demo-admin")), "Forge to demo-admin")
        expect(403, curl(forge, https("demo-admin", addr=BOX6)), "Forge to demo-admin over IPv6")
        upper = f"-H {shlex.quote('Host: DEMO-ADMIN.' + D.upper())} "
        body = expect(200, curl(laptop, upper + https("demo-admin")), "laptop to demo-admin, uppercase Host")
        assert "admin=demo" in body
        expect(403, curl(forge, upper + https("demo-admin")), "Forge to demo-admin, uppercase Host")
        expect(403, curl(forge, upper + https("demo-admin", addr=BOX6)), "Forge to demo-admin, uppercase Host, IPv6")
        body = expect(200, curl(forge, https("demo")), "Forge to demo")
        assert "app=demo" in body

    with subtest("an app dropped from the list: env file removed, user disabled"):
        box.succeed(f"{RC} -q admin user add local keisi-app-stale stalesecret0000000000000000000000000000x")
        box.succeed(f"{RC} -q admin policy attach local keisi-app-demo --user keisi-app-stale")
        box.succeed("install -m 0400 /dev/null /run/keisi-rustfs/stale.env")
        stale = ("keisi-app-stale", "stalesecret0000000000000000000000000000x")
        expect(200, s3(laptop, "GET", "/demo/hello.txt", stale), "the stale user, before")
        box.succeed("systemctl restart keisi-rustfs-apps.service")
        box.fail("test -e /run/keisi-rustfs/stale.env")
        box.succeed("test -e /run/keisi-rustfs/demo.env -a -e /run/keisi-rustfs/other.env")
        assert json.loads(box.succeed(f"{RC} admin user info local keisi-app-stale --json"))["status"] == "disabled"
        assert json.loads(box.succeed(f"{RC} admin user info local keisi-app-demo --json"))["status"] == "enabled"
        expect(403, s3(laptop, "GET", "/demo/hello.txt", stale), "the stale user, after")

    with subtest("restarts keep the keys, the app secrets and the data"):
        box.succeed("systemctl restart keisi-rustfs.service keisi-rustfs-apps.service")
        box.wait_for_unit("keisi-rustfs-apps.service")
        assert box.succeed("cat /var/lib/keisi-rustfs/root-secret-key").strip() == root[1]
        assert box.succeed("cat /var/lib/keisi-rustfs-apps/demo.secret").strip() == demo_key[1]
        body = expect(200, s3(laptop, "GET", "/demo/hello.txt", demo_key), "demo GET after restarts")
        assert "hello from the laptop" in body

    with subtest("RustFS down: the env step fails after its minute; app starts do not hang"):
        box.succeed(
            "mkdir -p /run/systemd/system/keisi-rustfs.service.d && "
            "printf '[Service]\\nExecStart=\\nExecStart=/run/current-system/sw/bin/false\\n' "
            "> /run/systemd/system/keisi-rustfs.service.d/broken.conf && systemctl daemon-reload && "
            "systemctl restart --no-block keisi-rustfs.service"
        )
        box.wait_until_succeeds("systemctl show keisi-rustfs -p NRestarts --value | grep -qv '^0$'", timeout=60)

        t0 = time.monotonic()
        rc, _ = box.execute("timeout 150 systemctl restart keisi-rustfs-apps.service")
        took = time.monotonic() - t0
        assert rc not in (0, 124), f"keisi-rustfs-apps should fail, not succeed or hang: rc={rc} after {took:.0f}s"
        assert 55 < took < 120, took
        box.succeed("journalctl -u keisi-rustfs-apps -b | grep -q 'did not answer for 60 seconds'")

        # Its env file is still there from before: the app starts (and its
        # S3 calls would fail), but the start finishes.
        rc, _ = box.execute("timeout 150 systemctl restart app@other.service")
        assert rc == 0, rc
        # Without it (as after a reboot with RustFS down), the start fails.
        box.succeed("rm /run/keisi-rustfs/other.env")
        rc, _ = box.execute("timeout 150 systemctl restart app@other.service")
        assert rc not in (0, 124), rc

        box.succeed("rm -r /run/systemd/system/keisi-rustfs.service.d && systemctl daemon-reload")
        box.succeed("systemctl restart keisi-rustfs.service keisi-rustfs-apps.service")
        box.succeed("systemctl reset-failed app@other.service; systemctl restart app@other.service")
        box.succeed("grep -q 'list=200' /var/lib/apps/other/seen")

    with subtest("after a reboot the env files are made before the apps start"):
        box.succeed("rm /var/lib/apps/other/seen")
        box.shutdown()
        box.start()
        box.wait_for_unit("keisi-rustfs-apps.service")
        box.wait_for_unit("app@other.service")
        assert box.succeed("systemctl show app@other -p NRestarts --value").strip() == "0"
        seen = box.succeed("cat /var/lib/apps/other/seen").strip()
        assert seen.endswith("key=keisi-app-other list=200"), seen
        apps_done = int(box.succeed("systemctl show keisi-rustfs-apps -p ExecMainExitTimestampMonotonic --value"))
        app_start = int(box.succeed("systemctl show app@other -p ExecMainStartTimestampMonotonic --value"))
        assert 0 < apps_done < app_start, (apps_done, app_start)
        assert box.succeed("cat /var/lib/keisi-rustfs-apps/demo.secret").strip() == demo_key[1]
        box.wait_for_open_port(443)
        body = expect(200, s3(laptop, "GET", "/demo/hello.txt", demo_key), "demo GET after a reboot")
        assert "hello from the laptop" in body
  '';
}
