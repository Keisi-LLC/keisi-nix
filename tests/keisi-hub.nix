{ pkgs, self, sops-nix }:

# NixOS VM test of keisi-hub (services.keisi-hub, modules/hub.nix) end to
# end: a browser (curl on the hub node, with keisi-approve-testsign as its
# security key) signs in, reviews a release, marks every file, approves, and
# the hub's ssh reaches the box's real `shiphub` user (keisi.shipHub), whose
# keisi-hub-deploy verifies the approval and deploys; the box's record then
# says the release is live.
#
#   nix build .#checks.x86_64-linux.keisi-hub -L
#
# Nodes:
#   github  a fake GitHub API (keisi-hub-fakegithub, TEST ONLY) over https,
#           with a certificate from a test CA made below
#   box     keisi.shipHub with the hub's key and approval key A; keisi-deploy
#           is a stub, as in tests/keisi-ship-hub.nix
#   hub     services.keisi-hub behind Caddy; trusts the test CA; Caddy uses
#           a test certificate (internal.testTLSCertificate) because a VM
#           has no tailnet, and GitHub is the fake
#           (internal.testGitHubBaseURL). Both are TEST ONLY options.
#
# Not covered here (a VM has no tailnet): Caddy's `get_certificate
# tailscale`, and services.tailscale.permitCertUid.

let
  inherit (pkgs) lib;
  keys = import "${pkgs.path}/nixos/tests/ssh-keys.nix" pkgs;
  testsign = pkgs.callPackage ../pkgs/keisi-approve-testsign.nix { };

  fakegithub = pkgs.buildGoModule {
    pname = "keisi-hub-fakegithub";
    version = "1";
    src = lib.fileset.toSource {
      root = ../go;
      fileset = lib.fileset.unions [ ../go/go.mod ../go/github ../go/review ../go/internal/fakegithub ../go/cmd/keisi-hub-fakegithub ];
    };
    vendorHash = null;
    env.CGO_ENABLED = "0";
    subPackages = [ "cmd/keisi-hub-fakegithub" ];
    doCheck = false;
  };

  hubName = "keisi-hub.test.ts.net";
  origin = "https://${hubName}";
  token = "github_pat_KEISIHUBVMTEST0123456789";

  # A test CA and two certificates (TEST ONLY; made at build time).
  pki = pkgs.runCommand "keisi-hub-test-pki" { nativeBuildInputs = [ pkgs.openssl ]; } ''
    mkdir $out && cd $out
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 \
      -subj "/CN=keisi-hub test CA" -keyout ca.key -out ca.pem
    cert() {
      openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$1" -keyout $1.key -out $1.csr
      printf 'subjectAltName=%s\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n' "$2" >$1.ext
      openssl x509 -req -in $1.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 3650 -extfile $1.ext -out $1.pem
    }
    cert github "DNS:api.github.test,DNS:storage.github.test"
    cert hub "DNS:${hubName}"
    rm ca.key *.csr
    chmod 644 *
  '';

  # The hub's ssh key and approval key A: the fixed test keys of
  # tests/keisi-ship-hub.nix (published; never used outside tests).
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
  approvalA = {
    private = pkgs.writeText "approval_a" "keisi-testsign-v1 XTymnkmML0_c4FVJGBh4TdygjZgbYaKfZM2v4Yime74 dyaHLDqVABNTST4nKnwXM6vHJtpmtUXwbiQJgknNOhM\n";
    key = { name = "yubikey-a"; credentialId = "XTymnkmML0_c4FVJGBh4TdygjZgbYaKfZM2v4Yime74"; publicKey = "BAudFiAtv-Mp7sIVn3bCtOL1sWLAwjs9ajtnxSUE-gp5uRk_RKj2PIuFrNIezRkH1sBqDBQYbBS4kglV5_Ng9oU"; };
  };

  stubDeploy = pkgs.writeShellScriptBin "keisi-deploy" ''
    set -eu
    out=/var/lib/keisi-stub
    mkdir -p "$out"
    echo "sha=$(sha256sum <"$2" | cut -d' ' -f1)" >"$out/last"
    base=/opt/apps/$1
    ts=$(date +%Y%m%d-%H%M%S)
    while [ -e "$base/releases/$ts" ]; do sleep 0.2; ts=$(date +%Y%m%d-%H%M%S); done
    install -d "$base/releases/$ts"
    install -m0755 "$2" "$base/releases/$ts/$1"
    ln -sfn "$base/releases/$ts/$1" "$base/current"
    rm -f "$2"
    echo "keisi-deploy: stub deployed $1"
  '';
  # The hub node, with the given approval keys ([ ]: a first install).
  hubNode = enrolled: { nodes, ... }: {
    imports = [ self.nixosModules.hub ];
    services.keisi-hub = {
      enable = true;
      hostName = hubName;
      apps.demo = { repo = "Keisi-LLC/demo"; targets = [ "box" ]; };
      links = [ { name = "AppShelf"; host = "keisi-forge.taila70b3f.ts.net"; port = 4160; } ];
      # Same server, wrong host key: the hub's ssh must refuse it.
      apps.other = { repo = "Keisi-LLC/demo"; targets = [ "imposter" ]; };
      targets.box = { host = "box"; hostKey = keys.snakeOilEd25519PublicKey; };
      targets.imposter = { host = "box"; hostKey = hubKey.public; };
      approvalKeys = enrolled;
      githubTokenFiles."Keisi-LLC" = "/etc/keisi-hub-test/github-token";
      sshKeyFile = "/etc/keisi-hub-test/ssh-key";
      firewallInterface = "eth1";
      internal.testGitHubBaseURL = "https://api.github.test";
      internal.testTLSCertificate = { cert = "${pki}/hub.pem"; key = "${pki}/hub.key"; };
    };
    environment.etc."keisi-hub-test/github-token" = { text = token + "\n"; mode = "0400"; };
    environment.etc."keisi-hub-test/ssh-key" = { source = hubKey.private; mode = "0400"; };
    security.pki.certificateFiles = [ "${pki}/ca.pem" ];
    networking.hosts = {
      "${nodes.github.networking.primaryIPAddress}" = [ "api.github.test" "storage.github.test" ];
      "127.0.0.1" = [ hubName ];
    };
    environment.systemPackages = [ pkgs.curl pkgs.jq ];
  };

in
pkgs.testers.runNixOSTest {
  name = "keisi-hub";

  nodes.github = { ... }: {
    networking.firewall.allowedTCPPorts = [ 443 ];
    systemd.services.keisi-hub-fakegithub = {
      wantedBy = [ "multi-user.target" ];
      serviceConfig = {
        ExecStart = lib.escapeShellArgs [
          "${fakegithub}/bin/keisi-hub-fakegithub"
          "-listen" ":443" "-cert" "${pki}/github.pem" "-key" "${pki}/github.key"
          "-repo" "Keisi-LLC/demo" "-app" "demo"
          "-token-file" "${pkgs.writeText "token" token}"
          "-storage-url" "https://storage.github.test"
        ];
        DynamicUser = true;
        AmbientCapabilities = "CAP_NET_BIND_SERVICE";
      };
    };
  };

  nodes.box = { ... }: {
    imports = [ self.nixosModules.base self.nixosModules.apps sops-nix.nixosModules.sops ];
    keisi.caddyEmail = "test@example.invalid";
    keisi.adminKeys = [ keys.snakeOilPublicKey ];
    keisi.shipHub = {
      keys = [ hubKey.public ];
      approvalKeys = [ approvalA.key ];
      rpId = hubName;
      inherit origin;
    };
    services.keisi = { enable = true; apps = [ "demo" ]; package = stubDeploy; };
    services.caddy.enable = true;
    # A fixed host key, so the hub's known_hosts can name it.
    services.openssh.hostKeys = lib.mkForce [{ type = "ed25519"; path = "/etc/ssh/test_host_ed25519_key"; }];
    environment.etc."ssh/test_host_ed25519_key" = { source = keys.snakeOilEd25519PrivateKey; mode = "0400"; };
  };

  nodes.hub = hubNode [ approvalA.key ];
  # A first install: the same hub with no key enrolled yet.
  nodes.fresh = hubNode [ ];

  testScript = { nodes, ... }: ''
    import base64, hashlib, json, re, shlex

    start_all()
    github.wait_for_unit("keisi-hub-fakegithub.service")
    github.wait_for_open_port(443)
    box.wait_for_unit("sshd.service")
    hub.wait_for_unit("keisi-hub.service")
    fresh.wait_for_unit("keisi-hub.service")
    fresh.wait_for_unit("caddy.service")
    fresh.wait_for_open_port(443)
    hub.wait_for_unit("caddy.service")
    hub.wait_for_open_port(443)
    hub.succeed("install -m600 ${approvalA.private} /root/approval_a")

    TS = "${testsign}/bin/keisi-approve-testsign"
    BASE = "${origin}"
    BASE_C, RELEASE_C, LATER_C = "1" * 40, "2" * 40, "3" * 40
    LIVE_DIR = "/var/lib/keisi-ship-live"
    NONCES = "/var/lib/keisi-ship-hub/nonces"
    def nonces_issued():
        return int(box.succeed(f"ls {NONCES} | grep -c '^demo\\.' || true").strip())
    def fake_sha(commit):
        return hashlib.sha256(b"\x7fELF keisi-hub test binary for demo at " + commit.encode() + b"\n").hexdigest()

    # The box: v2026.12.01 is live, put there by root as after a first ship.
    rel = "/opt/apps/demo/releases/20261201-000000/demo"
    box.succeed(
        "printf 'old\\n' >/root/old.bin",
        f"install -D -m0755 /root/old.bin {rel} && ln -sfn {rel} /opt/apps/demo/current",
        f"printf '%s v2026.12.01 2026-12-01T10:00:00Z {rel} %s\\n' {BASE_C} $(sha256sum </root/old.bin | cut -d' ' -f1) >{LIVE_DIR}/demo",
    )

    def curl(method, path, data=None, json_body=None, csrf=None, origin=BASE, jar="/root/jar", expect=None):
        args = ["curl", "-sS", "-o", "/root/body", "-D", "/root/headers", "-w", "%{http_code}", "-b", jar, "-c", jar, "-X", method]
        if origin:
            args += ["-H", f"Origin: {origin}"]
        if csrf:
            args += ["-H", f"X-CSRF-Token: {csrf}"]
        if json_body is not None:
            args += ["-H", "Content-Type: application/json", "--data-binary", json.dumps(json_body)]
        if data is not None:
            for k, v in data.items():
                args += ["--data-urlencode", f"{k}={v}"]
        args.append(BASE + path)
        code = int(hub.succeed(" ".join(shlex.quote(a) for a in args)))
        body = hub.succeed("cat /root/body")
        headers = hub.succeed("cat /root/headers")
        if expect is not None:
            assert code == expect, f"{method} {path}: {code} (want {expect}): {body[:2000]}"
        return code, body, headers

    def sign(statement, key="/root/approval_a"):
        # -flags 5: user present and verified (the servers and the hub require UV).
        f = hub.succeed(f"{TS} sign -flags 5 {key} ${hubName} {BASE} {shlex.quote(statement)}").split()
        return {"credentialId": f[0], "authenticatorData": f[1], "clientDataJSON": f[2], "signature": f[3]}

    def login(key="/root/approval_a", jar="/root/jar"):
        _, body, _ = curl("POST", "/login/begin", json_body={}, jar=jar, expect=200)
        b = json.loads(body)
        assert b["statement"].startswith("keisi-hub-login-v1 "), b
        assert hashlib.sha256(b["statement"].encode()).digest() == base64.urlsafe_b64decode(b["challenge"] + "=")
        a = sign(b["statement"], key)
        a["id"] = b["id"]
        return curl("POST", "/login/finish", json_body=a, jar=jar)

    def csrf_token():
        _, body, _ = curl("GET", "/", expect=200)
        m = re.search(r'<meta name="csrf" content="([0-9a-f]{64})">', body)
        assert m is not None, body
        return m.group(1)

    def mark_all(rid, csrf):
        _, body, _ = curl("GET", f"/review/{rid}", expect=200)
        items = sorted(set(re.findall(rf'/review/{rid}/(file|sensitive)/(\d+)"', body)))
        assert items, body
        for kind, n in items:
            _, page, _ = curl("GET", f"/review/{rid}/{kind}/{n}", expect=200)
            m = re.search(r'name="digest" value="([0-9a-f]{64})"', page)
            if m:
                curl("POST", f"/review/{rid}/{kind}/{n}/reviewed", data={"csrf": csrf, "digest": m.group(1)}, expect=303)
        return len(items)

    def open_review(tag, csrf, app="demo", target="box"):
        code, body, headers = curl("POST", "/review", data={"csrf": csrf, "app": app, "target": target, "tag": tag})
        assert code == 303, (code, body)
        m = re.search(r"(?mi)^location: /review/([0-9a-f]{32})\r?$", headers)
        assert m is not None, headers
        return m.group(1)

    def control(path, body):
        hub.succeed(f"curl -sS --fail -X POST -H 'Content-Type: application/json' --data-binary {shlex.quote(json.dumps(body))} https://api.github.test/_control/{path}")

    with subtest("first install: no key enrolled, the hub serves /enroll only and polls nothing"):
        def fcurl(method, path):
            out = fresh.succeed(f"curl -sS -o /root/body -w '%{{http_code}}' -X {method} -H 'Origin: {BASE}' "
                                f"-H 'Content-Type: application/json' " + ("--data-binary '{}' " if method == "POST" else "") + f"{BASE}{path}")
            return int(out), fresh.succeed("cat /root/body")
        assert fcurl("GET", "/healthz") == (200, "ok\n")
        code, body = fcurl("GET", "/enroll")
        assert code == 200 and "Enrol a key" in body, body
        code, body = fcurl("GET", "/login")
        assert code == 200 and "No key is enrolled on this hub yet." in body, body
        code, body = fcurl("POST", "/login/begin")
        assert code == 409 and json.loads(body)["code"] == "no-keys" and "challenge" not in body, (code, body)
        code, _ = fcurl("GET", "/")
        assert code == 303, code
        journal = fresh.succeed("journalctl -u keisi-hub --no-pager")
        assert "enrol-only: not polling" in journal, journal
        cfgfile = fresh.succeed("systemctl show -p ExecStart keisi-hub | grep -o '/nix/store/[^ ]*keisi-hub.json'").strip()
        assert json.loads(fresh.succeed(f"cat {cfgfile}"))["enrolledKeysFile"] == ""

    with subtest("TLS, headers and the two kinds of page"):
        assert curl("GET", "/healthz", expect=200)[1] == "ok\n"
        _, _, h = curl("GET", "/login", expect=200)
        assert "script-src 'self'" in h and "frame-ancestors 'none'" in h and "no-store" in h, h
        code, _, h = curl("GET", "/", origin=None)
        assert code == 303 and "location: /login" in h.lower(), h
        # The hub's own socket only; nothing listens on TCP but Caddy.
        hub.succeed("test -S /run/keisi-hub/http.sock && test \"$(stat -c %a /run/keisi-hub)\" = 750")
        hub.fail("ss -ltnp | grep keisi-hub")

    with subtest("sign in: an unenrolled key is refused, the enrolled one works"):
        hub.succeed(f"{TS} keygen /root/approval_x yubikey-x")
        code, body, _ = login(key="/root/approval_x", jar="/root/jar_x")
        assert code == 403, (code, body)
        code, body, h = login()
        assert code == 200, (code, body)
        assert "__Host-keisi-hub=" in h and "HttpOnly" in h and "Secure" in h and "SameSite=Strict" in h, h
        csrf = csrf_token()
        # A POST from another origin, or without the token, is refused.
        curl("POST", "/refresh", data={"csrf": csrf}, origin="https://evil.test.ts.net", expect=403)
        curl("POST", "/refresh", data={}, expect=403)

    with subtest("the dashboard: live from the box over ssh, the build from GitHub over TLS"):
        curl("POST", "/refresh", data={"csrf": csrf}, expect=303)
        _, d, _ = curl("GET", "/", expect=200)
        assert "v2026.12.10 built" in d, d
        assert "live: v2026.12.01" in d and "Review v2026.12.10" in d, d
        # The imposter target is the same box under a host key the hub does
        # not have for it: ssh refuses it.
        assert "cannot reach imposter" in d, d
        journal = hub.succeed("journalctl -u keisi-hub --no-pager")
        assert "testGitHubBaseURL is set" in journal, journal
        # The pages say so too, and the configuration warns at build time.
        assert "This hub talks to a test GitHub" in d, d
        assert '<a href="https://keisi-forge.taila70b3f.ts.net:4160/">AppShelf</a>' in d, d
        with open("${pkgs.writeText "hub-warnings.json" (builtins.toJSON nodes.hub.warnings)}") as f:
            warnings = json.load(f)
        assert any("testGitHubBaseURL is set (TEST ONLY)" in w for w in warnings), warnings
        assert any("testTLSCertificate is set (TEST ONLY)" in w for w in warnings), warnings

    with subtest("review, mark, prepare, approve: the box deploys exactly the reviewed binary"):
        rid = open_review("v2026.12.10", csrf)
        _, page, h = curl("GET", f"/review/{rid}", expect=200)
        assert "script-src" not in h and "&lt;script&gt;alert(1)&lt;/script&gt;" in page and "<script>alert" not in page, page
        code, body, _ = curl("POST", f"/review/{rid}/prepare", json_body={}, csrf=csrf)
        assert code == 409 and json.loads(body)["code"] == "unmarked", body
        assert nonces_issued() == 0
        n = mark_all(rid, csrf)
        assert n >= 4, n
        _, body, _ = curl("POST", f"/review/{rid}/prepare", json_body={}, csrf=csrf, expect=200)
        p = json.loads(body)
        sha = fake_sha(RELEASE_C)
        # The nonce comes from the box (`nonce demo` over ssh), last.
        assert re.fullmatch(r"[0-9a-f]{32}", p["nonce"]), p
        box.succeed(f"test -f {NONCES}/demo.{p['nonce']}")
        want = f"keisi-approve-v1 box demo {sha} {RELEASE_C} v2026.12.10 {BASE_C} {p['notAfter']} {p['nonce']}"
        assert p["statement"] == want and p["sha256"] == sha, p
        _, ap, _ = curl("GET", f"/review/{rid}/approve", expect=200)
        assert want in ap and ("key&#39;s PIN" in ap or "key's PIN" in ap), ap
        first_nonce = p["nonce"]
        # A login's assertion is not an approval; and the approval is then used up.
        _, lb, _ = curl("POST", "/login/begin", json_body={}, jar="/root/jar_l", expect=200)
        code, body, _ = curl("POST", f"/review/{rid}/approve", json_body=sign(json.loads(lb)["statement"]), csrf=csrf)
        assert code == 403, (code, body)
        code, body, _ = curl("POST", f"/review/{rid}/approve", json_body=sign(want), csrf=csrf)
        assert code == 409, (code, body)
        assert box.execute("test -e /var/lib/keisi-stub/last")[0] != 0
        # Again, properly.
        _, body, _ = curl("POST", f"/review/{rid}/prepare", json_body={}, csrf=csrf, expect=200)
        p = json.loads(body)
        assert p["nonce"] != first_nonce, p
        signed = sign(p["statement"])
        _, body, _ = curl("POST", f"/review/{rid}/approve", json_body=signed, csrf=csrf, expect=200)
        job = json.loads(body)["job"]
        for _ in range(120):
            _, jp, h = curl("GET", f"/job/{job}", expect=200)
            if 'http-equiv="refresh"' not in jp:
                break
            hub.sleep(1)
        assert "is live on box" in jp and "script-src" not in h, jp
        assert box.succeed("cat /var/lib/keisi-stub/last").strip() == f"sha={sha}"
        rec = box.succeed(f"cat {LIVE_DIR}/demo").split()
        assert rec[0] == RELEASE_C and rec[1] == "v2026.12.10" and rec[4] == sha, rec
        _, hist, _ = curl("GET", "/history", expect=200)
        assert RELEASE_C in hist and "yubikey-a" in hist, hist
        # The binary is not kept.
        hub.succeed(f"! ls -d /var/lib/keisi-hub/reviews/{rid}/dl-* 2>/dev/null")
        # The nonce is consumed on the box.
        box.succeed(f"! test -e {NONCES}/demo.{p['nonce']}")

    with subtest("the same approval replayed after the deploy: the box refuses it (77)"):
        line = " ".join(["approved", "demo", sha, RELEASE_C, "v2026.12.10", BASE_C, str(p["notAfter"]), p["nonce"],
                         signed["credentialId"], signed["authenticatorData"], signed["clientDataJSON"], signed["signature"]])
        hub.succeed(f"printf '\\177ELF keisi-hub test binary for demo at %s\\n' {RELEASE_C} >/root/rel.bin")
        assert hub.succeed("sha256sum </root/rel.bin | cut -d' ' -f1").strip() == sha
        status, out = hub.execute(
            "ssh -F none -T -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "
            f"-o LogLevel=ERROR -i /etc/keisi-hub-test/ssh-key shiphub@box -- {shlex.quote(line)} </root/rel.bin 2>&1")
        assert status == 77, (status, out)
        rec = box.succeed(f"cat {LIVE_DIR}/demo").split()
        assert rec[0] == RELEASE_C, rec
        box.succeed(f"journalctl -t keisi-hub | grep -q 'nonce {p['nonce']} was already used'")

    with subtest("a moved tag, and a changed live commit, are refused before anything is sent"):
        control("tag", {"tag": "v2026.12.11", "commit": LATER_C, "built": True})
        curl("POST", "/refresh", data={"csrf": csrf}, expect=303)
        rid2 = open_review("v2026.12.11", csrf)
        mark_all(rid2, csrf)
        control("tag", {"tag": "v2026.12.11", "commit": RELEASE_C, "built": True})
        before = nonces_issued()
        code, body, _ = curl("POST", f"/review/{rid2}/prepare", json_body={}, csrf=csrf)
        assert code == 409 and json.loads(body)["code"] == "tag", body
        control("tag", {"tag": "v2026.12.11", "commit": LATER_C, "built": True})
        box.succeed(f"sed -i 's/^{RELEASE_C}/{'4' * 40}/' {LIVE_DIR}/demo")
        code, body, _ = curl("POST", f"/review/{rid2}/prepare", json_body={}, csrf=csrf)
        assert code == 409 and json.loads(body)["code"] == "stale", body
        # Neither refusal asked the box for a nonce.
        assert nonces_issued() == before, (before, nonces_issued())
        box.succeed(f"sed -i 's/^{'4' * 40}/{RELEASE_C}/' {LIVE_DIR}/demo")

    with subtest("restart: the session and the state survive; files are private"):
        hub.succeed("systemctl restart keisi-hub.service")
        hub.wait_for_unit("keisi-hub.service")
        hub.wait_until_succeeds("test -S /run/keisi-hub/http.sock")
        curl("GET", "/", expect=200)
        hub.succeed(
            "test \"$(stat -c %U:%a /var/lib/keisi-hub)\" = keisi-hub:700",
            "test -z \"$(find /var/lib/keisi-hub -type f ! -perm 600)\"",
            "test -z \"$(find /var/lib/keisi-hub -type d ! -perm 700)\"",
        )
        # The token is a credential, not in the store or the config.
        cfgfile = hub.succeed("systemctl show -p ExecStart keisi-hub | grep -o '/nix/store/[^ ]*keisi-hub.json'").strip()
        hub.fail(f"grep -q {shlex.quote('${token}')} {cfgfile}")
        print(hub.succeed("systemd-analyze security keisi-hub.service | tail -1"))
        limits = hub.succeed("systemctl show -p MemoryMax -p TasksMax -p Environment keisi-hub.service")
        assert "MemoryMax=1073741824" in limits and "TasksMax=128" in limits and "GOMEMLIMIT=768MiB" in limits, limits

    # Last: it spends this node's /login/begin budget.
    with subtest("rate limits are per client; a forged X-Forwarded-For gets no fresh budget"):
        def begin(xff=None):
            args = ["curl", "-sS", "-o", "/dev/null", "-w", "%{http_code}", "-X", "POST", "-H", f"Origin: {BASE}",
                    "-H", "Content-Type: application/json", "--data-binary", "{}"]
            if xff:
                args += ["-H", f"X-Forwarded-For: {xff}"]
            return int(hub.succeed(" ".join(shlex.quote(a) for a in args + [BASE + "/login/begin"])))
        codes = [begin() for _ in range(40)]
        assert 429 in codes, codes
        for forged in ["100.64.7.7", "100.64.7.7, 100.64.8.8", "garbage"]:
            code = begin(forged)
            assert code == 429, (forged, code)
        # Another client (the github node, over eth1) still has its budget.
        hub_ip = hub.succeed("ip -4 -o addr show eth1 | awk '{print $4}' | cut -d/ -f1").strip()
        code = github.succeed(
            f"curl -sS -o /dev/null -w '%{{http_code}}' --cacert ${pki}/ca.pem --resolve ${hubName}:443:{hub_ip} "
            f"-X POST -H 'Origin: {BASE}' -H 'Content-Type: application/json' --data-binary '{{}}' {BASE}/login/begin").strip()
        assert code == "200", code
  '';
}
