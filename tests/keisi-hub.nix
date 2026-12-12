{ pkgs, self, sops-nix }:

# NixOS VM test of keisi-hub (services.keisi-hub, modules/hub.nix) end to
# end, both ways an app can ship. The browser is curl on the hub node, with
# keisi-approve-testsign as its security key; the hub's ssh reaches real
# `shiphub` users (keisi.shipHub).
#
# Tags (nodes hub, box): sign in, review a release, approve it with the key's
# PIN; the box's keisi-hub-deploy verifies the approval and deploys, and its
# record then says the release is live. This hub has no `automatic` and no AI
# reviewers, and says that the two it should have are missing.
#
# The default branch (nodes autohub, home, prod): a merge goes to the staging
# box by itself, its review for production is made with the fixed checks and
# two (fake) AI reviewers, the operator approves it with a touch and no PIN,
# and goes back to it later; a failed build, a failed deploy, one refused for
# want of a backup, a production copy on the staging box, and a rollback there
# by hand.
#
#   nix build .#checks.x86_64-linux.keisi-hub -L
#
# Nodes:
#   github  a fake GitHub API (keisi-hub-fakegithub, TEST ONLY) over https,
#           with a certificate from a test CA made below; and, at an address
#           of its own, the fake AI provider of tests/keisi-hub-review.nix
#   box     keisi.shipHub with the hub's key and approval key A; keisi-deploy
#           is a stub, as in tests/keisi-ship-hub.nix
#   prod    the same, taking approvals without the key's PIN
#   home    prod's settings on a tailnet-only box (its "tailnet" is the test's
#           network) with keisi.shipHub.automatic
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

  fakeai = pkgs.buildGoModule {
    pname = "keisi-hub-review-fakeai";
    version = "1";
    src = lib.fileset.toSource {
      root = ../go;
      fileset = lib.fileset.unions [ ../go/go.mod ../go/aireview/fakeai ../go/cmd/keisi-hub-review-fakeai ];
    };
    vendorHash = null;
    env.CGO_ENABLED = "0";
    subPackages = [ "cmd/keisi-hub-review-fakeai" ];
    doCheck = false;
  };
  aiAddress = "192.168.1.200"; # a second one of the github node
  # go/aireview/fakeai's credentials. They are no one's.
  anthropicKey = "fake-anthropic-key-aaaaaaaaaaaaaaaaaaaaaaaa";
  openaiKey = "fake-openai-key-bbbbbbbbbbbbbbbbbbbbbbbbbbb";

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
    cert ai "DNS:ai.test"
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

  # Counts its runs, and fails with the status in rc (and then leaves
  # `current` alone, as a failed health check does).
  stubDeploy = pkgs.writeShellScriptBin "keisi-deploy" ''
    set -eu
    out=/var/lib/keisi-stub
    mkdir -p "$out"
    echo "sha=$(sha256sum <"$2" | cut -d' ' -f1)" >"$out/last"
    echo run >>"$out/runs"
    rc=$(cat "$out/rc" 2>/dev/null || echo 0)
    if [ "$rc" != 0 ]; then
      rm -f "$2"
      echo "keisi-deploy: stub: $1 <b>did not</b> answer; rolled back"
      exit "$rc"
    fi
    base=/opt/apps/$1
    ts=$(date +%Y%m%d-%H%M%S)
    while [ -e "$base/releases/$ts" ]; do sleep 0.2; ts=$(date +%Y%m%d-%H%M%S); done
    install -d "$base/releases/$ts"
    install -m0755 "$2" "$base/releases/$ts/$1"
    ln -sfn "$base/releases/$ts/$1" "$base/current"
    rm -f "$2"
    echo "keisi-deploy: stub deployed $1"
  '';
  # A server with a `shiphub` user.
  boxNode = extra: { ... }: {
    imports = [ self.nixosModules.base self.nixosModules.apps sops-nix.nixosModules.sops extra ];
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

  # The hub node, with the given approval keys ([ ]: a first install).
  hubNode = enrolled: { nodes, ... }: {
    imports = [ self.nixosModules.hub ];
    services.keisi-hub = {
      enable = true;
      hostName = hubName;
      apps.demo = lib.mkDefault { repo = "Keisi-LLC/demo"; targets = [ "box" ]; };
      review.expected = [ "Claude" "GPT" ];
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

  nodes.github = { config, ... }: {
    networking.firewall.allowedTCPPorts = [ 443 ];
    networking.interfaces.eth1.ipv4.addresses = [{ address = aiAddress; prefixLength = 24; }];
    systemd.services.fakeai = {
      wantedBy = [ "multi-user.target" ];
      wants = [ "network-online.target" ];
      after = [ "network-online.target" ];
      serviceConfig = {
        ExecStart = "${fakeai}/bin/keisi-hub-review-fakeai ${aiAddress}:443 ${pki}/ai.pem ${pki}/ai.key";
        DynamicUser = true;
        AmbientCapabilities = "CAP_NET_BIND_SERVICE";
        Restart = "on-failure";
      };
    };
    systemd.services.keisi-hub-fakegithub = {
      wantedBy = [ "multi-user.target" ];
      wants = [ "network-online.target" ];
      after = [ "network-online.target" ];
      serviceConfig = {
        Restart = "on-failure";
        ExecStart = lib.escapeShellArgs [
          "${fakegithub}/bin/keisi-hub-fakegithub"
          "-listen" "${config.networking.primaryIPAddress}:443" "-cert" "${pki}/github.pem" "-key" "${pki}/github.key"
          "-repo" "Keisi-LLC/demo" "-app" "demo"
          "-token-file" "${pkgs.writeText "token" token}"
          "-storage-url" "https://storage.github.test"
        ];
        DynamicUser = true;
        AmbientCapabilities = "CAP_NET_BIND_SERVICE";
      };
    };
  };

  nodes.box = boxNode { };
  nodes.prod = boxNode { keisi.shipHub.requireUserVerification = false; };
  nodes.home = boxNode {
    keisi.shipHub = { requireUserVerification = false; automatic = true; };
    keisi.tailnetOnly.enable = true;
    services.tailscale.enable = lib.mkForce false; # no tailnet in a VM test
    virtualisation.vlans = [ ];
    virtualisation.interfaces.tailscale0 = { vlan = 1; assignIP = true; };
  };

  nodes.hub = hubNode [ approvalA.key ];
  # A first install: the same hub with no key enrolled yet.
  nodes.fresh = hubNode [ ];
  # The hub of an app that ships its default branch.
  nodes.autohub = { ... }: {
    imports = [ (hubNode [ approvalA.key ]) ];
    services.keisi-hub = {
      requireUserVerification = false;
      apps.demo = {
        repo = "Keisi-LLC/demo";
        targets = [ "home" "prod" ];
        automatic = { branch = "main"; target = "home"; };
        checks.paths = [ "^waitlist" ];
      };
      targets.home = { host = "home"; hostKey = keys.snakeOilEd25519PublicKey; };
      targets.prod = { host = "prod"; hostKey = keys.snakeOilEd25519PublicKey; };
      pollSeconds = 30;
      automaticPollSeconds = 30;
      review = {
        reviewers = [
          { id = "claude"; name = "Claude"; kind = "anthropic"; credentialFile = "/etc/keisi-hub-test/anthropic"; }
          { id = "gpt"; name = "GPT"; kind = "openai"; credentialFile = "/etc/keisi-hub-test/openai"; }
        ];
        summarizer = "claude";
        internal.testBaseURL = "https://ai.test";
        internal.testPrivateNetworks = [ "192.168.1.0/24" ];
      };
    };
    environment.etc."keisi-hub-test/anthropic" = { text = anthropicKey + "\n"; mode = "0400"; };
    environment.etc."keisi-hub-test/openai" = { text = openaiKey + "\n"; mode = "0400"; };
    networking.hosts.${aiAddress} = [ "ai.test" ];
  };

  testScript = { nodes, ... }: ''
    import base64, hashlib, json, re, shlex

    # What a subtest's curl, signatures and clicks run on.
    node = hub

    for m in [github, box, hub, fresh]:
        m.start()
    github.wait_for_unit("keisi-hub-fakegithub.service")
    github.wait_for_open_port(443, "${nodes.github.networking.primaryIPAddress}")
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

    def put_live(server, commit, tag, name):
        """commit is live on server, put there by root as after a ship from a Mac."""
        rel = f"/opt/apps/demo/releases/{name}/demo"
        server.succeed(
            "printf 'old\\n' >/root/old.bin",
            f"install -D -m0755 /root/old.bin {rel} && ln -sfn {rel} /opt/apps/demo/current",
            f"printf '%s %s %s {rel} %s\\n' {commit} {tag} $(date -u +%Y-%m-%dT%H:%M:%SZ) $(sha256sum </root/old.bin | cut -d' ' -f1) >{LIVE_DIR}/demo",
        )

    put_live(box, BASE_C, "v2026.12.01", "20261201-000000")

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
        code = int(node.succeed(" ".join(shlex.quote(a) for a in args)))
        body = node.succeed("cat /root/body")
        headers = node.succeed("cat /root/headers")
        if expect is not None:
            assert code == expect, f"{method} {path}: {code} (want {expect}): {body[:2000]}"
        return code, body, headers

    flags = 5  # user present and verified: the first hub and its box require UV

    def sign(statement, key="/root/approval_a"):
        f = node.succeed(f"{TS} sign -flags {flags} {key} ${hubName} {BASE} {shlex.quote(statement)}").split()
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

    def wait_job(job):
        jp, h = "", ""
        for _ in range(120):
            _, jp, h = curl("GET", f"/job/{job}", expect=200)
            if 'http-equiv="refresh"' not in jp:
                break
            node.sleep(1)
        assert "script-src" not in h, h
        return jp

    def open_review(tag, csrf, app="demo", target="box"):
        code, body, headers = curl("POST", "/review", data={"csrf": csrf, "app": app, "target": target, "tag": tag})
        assert code == 303, (code, body)
        m = re.search(r"(?mi)^location: /review/([0-9a-f]{32})\r?$", headers)
        assert m is not None, headers
        return m.group(1)

    def control(path, body):
        return node.succeed(f"curl -sS --fail -X POST -H 'Content-Type: application/json' --data-binary {shlex.quote(json.dumps(body))} https://api.github.test/_control/{path}")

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

    with subtest("review, prepare, approve: the box deploys exactly the reviewed binary"):
        rid = open_review("v2026.12.10", csrf)
        _, page, h = curl("GET", f"/review/{rid}", expect=200)
        assert "script-src" not in h and page.count("Not reviewed: no key set up") == 2 and "without 2 reviews" in page, page
        _, page, h = curl("GET", f"/review/{rid}/diff", expect=200)
        assert "script-src" not in h and "&lt;script&gt;alert(1)&lt;/script&gt;" in page and "<script>alert" not in page, page
        items = sorted(set(re.findall(rf'(/review/{rid}/(?:file|sensitive)/\d+)"', page)))
        assert len(items) >= 4, page
        for item in items:
            curl("GET", item, expect=200)
        assert nonces_issued() == 0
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
        jp = wait_job(job)
        assert "is live on box" in jp, jp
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

    with subtest("without `automatic`: the branch is nobody's business, and no target gets anything by itself"):
        control("branch", {"commit": RELEASE_C, "state": "success"})
        curl("POST", "/refresh", data={"csrf": csrf}, expect=303)
        curl("POST", "/app/demo/retry", data={"csrf": csrf}, expect=404)
        hub.succeed("test -z \"$(ls /var/lib/keisi-hub/automatic)\"")
        assert box.succeed("wc -l </var/lib/keisi-stub/runs").strip() == "1"
        # And the box would not take it.
        status, out = hub.execute(
            "ssh -F none -T -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "
            f"-o LogLevel=ERROR -i /etc/keisi-hub-test/ssh-key shiphub@box -- 'auto demo {sha} {LATER_C} v2026.12.11.101 {RELEASE_C}' </root/rel.bin 2>&1")
        assert status == 2, (status, out)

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

    # ---- an app that ships its default branch --------------------------------------

    # What is live is the branch's head: nothing to do until something merges.
    control("branch", {"commit": BASE_C, "state": ""})
    for m in [hub, box, fresh]:
        m.shutdown()
    for m in [home, prod, autohub]:
        m.start()
    node = autohub
    flags = 1  # a touch, no PIN
    for server in [home, prod]:
        server.wait_for_unit("sshd.service")
        put_live(server, BASE_C, "v2026.12.01", "20261201-000000")
        server.succeed("mkdir -p /var/lib/keisi-stub && touch /var/lib/keisi-stub/runs")
    for unit in ["keisi-hub.service", "keisi-hub-review.service", "caddy.service"]:
        autohub.wait_for_unit(unit)
    autohub.wait_for_open_port(443)
    autohub.succeed("install -m600 ${approvalA.private} /root/approval_a")

    def runs(server):
        return int(server.succeed("wc -l </var/lib/keisi-stub/runs").strip())

    def live(server):
        return server.succeed(f"cat {LIVE_DIR}/demo").split()

    def merge(message, files, state):
        """A commit on the default branch, its release.yml run in `state`."""
        c = control("commit", {"message": message, "files": files}).strip()
        assert re.fullmatch(r"[0-9a-f]{40}", c), c
        control("branch", {"commit": c, "state": state})
        return c

    def refresh():
        curl("POST", "/refresh", data={"csrf": csrf}, expect=303)

    def wait_page(path, want, tries=90):
        body = ""
        for _ in range(tries):
            _, body, _ = curl("GET", path, expect=200)
            if re.search(want, body):
                return body
            node.sleep(1)
        raise Exception(f"{path}: no {want}: {body}")

    def approve(rid):
        """Prepares and signs; returns the statement's words and the job page."""
        _, body, _ = curl("POST", f"/review/{rid}/prepare", json_body={}, csrf=csrf, expect=200)
        st = json.loads(body)["statement"]
        _, body, _ = curl("POST", f"/review/{rid}/approve", json_body=sign(st), csrf=csrf, expect=200)
        return st.split(), wait_job(json.loads(body)["job"])

    def first(rx, text):
        m = re.search(rx, text)
        assert m is not None, (rx, text)
        return m.group(1)

    def ready():
        """Waits for production's review on the dashboard, done, and returns its id."""
        return first(r'href="/review/([0-9a-f]{32})">Ready', wait_page("/", r">Ready: "))

    with subtest("merge: the build goes to home by itself, and only there"):
        code, body, _ = login()
        assert code == 200, (code, body)
        csrf = csrf_token()
        c1 = merge("Waitlist", {
            "a.go": "package main\n\n// FAKE-MODE: findings\n",
            "migrations/0001_waitlist.sql": "CREATE TABLE waitlist (email TEXT);\n",
            # Text that hides from a terminal: a flag of the fixed checks.
            "waitlist.html": "<p>Join</p>\n<script>alert('repo text')</script>\n\x1b]8;;https://evil.example\x07click\x1b]8;;\x07\n",
        }, "running")
        refresh()
        wait_page("/", "Building a new version")
        assert runs(home) == 0
        control("run", {"ref": "main", "commit": c1, "state": "success"})
        refresh()
        home.wait_until_succeeds(f"grep -q '^{c1} ' {LIVE_DIR}/demo", timeout=90)
        rec = live(home)
        assert re.fullmatch(r"v2026\.12\.11\.[1-9][0-9]{2}", rec[1]) and rec[4] == fake_sha(c1), rec
        assert home.succeed("cat /var/lib/keisi-stub/last").strip() == f"sha={fake_sha(c1)}"
        assert runs(home) == 1 and runs(prod) == 0 and live(prod)[0] == BASE_C

    with subtest("its review for production: the fixed checks and the AI reviewers, as text"):
        rid = ready()
        _, page, h = curl("GET", f"/review/{rid}", expect=200)
        assert "script-src" not in h and "<script" not in page, page
        for want in ["Ship demo to production?", "The start page shows tomorrow&#39;s bookings.", "Every visitor can open the admin page.",
                     "Raised by Claude", "Raised by GPT", "2 concerns", "Fixed check", "0001_waitlist.sql", "waitlist.html", "On home", "Passed"]:
            assert want in page, (want, page)
        nflags = int(first(r"<h2>(\d+) flags</h2>", page))
        assert f"Ship with {nflags} flags" in page, page
        # Told once, with fixed words, the app's name and a number.
        journal = autohub.succeed("journalctl -u keisi-hub --no-pager")
        assert journal.count("demo is ready for production") == 1 and f"demo is ready for production: {nflags} flags | Tap to look at it. | /review/{rid}" in journal, journal
        assert "admin page" not in journal and "bookings" not in journal, journal
        # What a model said is on no page with a script.
        for p in ["/", f"/review/{rid}/approve"]:
            _, page, h = curl("GET", p, expect=200)
            assert "script-src 'self'" in h and "admin page" not in page and "bookings" not in page, page
        # The provider got the change, and nothing of who made it.
        seen = json.loads(autohub.succeed("curl -sS --fail https://ai.test/fake/log"))
        assert not seen["refused"] and len(seen["requests"]) == 3, seen["refused"]
        assert "${token}" not in json.dumps(seen["requests"]) and "Waitlist" not in json.dumps([r["User"] for r in seen["requests"]])

    with subtest("one touch, no PIN: production gets exactly what runs on home"):
        _, ap, _ = curl("GET", f"/review/{rid}/approve", expect=200)
        assert "PIN" not in ap and f">{nflags}</span>" in ap, ap
        words, jp = approve(rid)
        assert words[1:8] == ["prod", "demo", live(home)[4], c1, live(home)[1], BASE_C, words[7]], words
        assert "is live on prod" in jp, jp
        assert live(prod)[0] == c1 and live(prod)[4] == live(home)[4] and runs(prod) == 1
        wait_page("/", "up to date")
        _, hist, _ = curl("GET", "/history", expect=200)
        assert "automatically" in hist and "by yubikey-a" in hist, hist

    with subtest("a failed build: said once, nothing moves"):
        c2 = merge("Broken build", {"b.go": "package main\n// x\n"}, "failure")
        refresh()
        wait_page("/", "The newest build failed")
        refresh()
        node.sleep(3)
        assert autohub.succeed("journalctl -u keisi-hub --no-pager").count("demo: build failed") == 1
        assert runs(home) == 1 and live(home)[0] == c1

    with subtest("a failed deploy is final until somebody says so, also over a restart"):
        home.succeed("echo 1 >/var/lib/keisi-stub/rc")
        # 0.go: the fake provider takes the first mode it finds. It declines.
        c3 = merge("Next", {"0.go": "package main\n\n// FAKE-MODE: refusal\n", "b.go": "package main\n// y\n"}, "success")
        refresh()
        page = wait_page("/", "The new version failed and was undone")
        job = first(r"/job/([0-9a-f]{32})\">See it", page)
        _, jp, h = curl("GET", f"/job/{job}", expect=200)
        assert "&lt;b&gt;did not&lt;/b&gt; answer" in jp and "nobody: automatic" in jp and "script-src" not in h, jp
        home.succeed("rm /var/lib/keisi-stub/rc")
        autohub.succeed("systemctl restart keisi-hub.service")
        autohub.wait_until_succeeds("test -S /run/keisi-hub/http.sock")
        refresh()
        node.sleep(35)
        assert runs(home) == 2 and live(home)[0] == c1, live(home)
        assert autohub.succeed("journalctl -u keisi-hub --no-pager").count("demo: deploy failed") == 1

    with subtest("no good backup on home: nothing is deployed, what to do is said, and it does not go round"):
        home.succeed("echo 74 >/var/lib/keisi-stub/rc")
        curl("POST", "/app/demo/retry", data={"csrf": csrf}, expect=303)
        page = wait_page("/", "Not deployed: there is no good backup")
        _, jp, _ = curl("GET", "/job/" + first(r"/job/([0-9a-f]{32})\">See it", page), expect=200)
        assert "(exit 74)" in jp and "There was no good backup of demo on home" in jp and "sudo keisi-deploy-without-backup demo" in jp, jp
        home.succeed("rm /var/lib/keisi-stub/rc")
        refresh()
        node.sleep(3)
        assert runs(home) == 3 and live(home)[0] == c1, live(home)
        # These servers check no off-site backups: nothing is said about any.
        assert "Backups" not in page, page

    with subtest("a production copy on home: paused, not failed"):
        home.succeed("mkdir -m 0755 -p /var/lib/keisi-staging && touch /var/lib/keisi-staging/prodcopy-demo")
        curl("POST", "/app/demo/retry", data={"csrf": csrf}, expect=303)
        wait_page("/", "Paused: a production copy is here")
        assert runs(home) == 3
        home.succeed("rm /var/lib/keisi-staging/prodcopy-demo")
        curl("POST", "/app/demo/retry", data={"csrf": csrf}, expect=303)
        home.wait_until_succeeds(f"grep -q '^{c3} ' {LIVE_DIR}/demo", timeout=90)
        assert autohub.succeed("journalctl -u keisi-hub --no-pager").count("demo: deploy failed") == 2

    with subtest("reviewers that decline are missing, not content; and nobody is stopped"):
        rid3 = ready()
        assert rid3 != rid
        _, page, _ = curl("GET", f"/review/{rid3}", expect=200)
        assert page.count("Not reviewed: it declined") == 2 and "No summary: it declined" in page, page
        # Only the fixed checks passed.
        assert re.findall(r"<span>([^<]*)</span><span class=\"good\">No concerns", page) == ["Fixed checks"], page
        assert "without 2 reviews" in page, page
        words, jp = approve(rid3)
        assert "is live on prod" in jp and words[6] == c1 and live(prod)[0] == c3, (words, jp)

    with subtest("going back to what was live in production before"):
        wait_page("/", "up to date")
        _, hist, _ = curl("GET", "/history", expect=200)
        back = re.findall(r'name="job" value="([0-9a-f]{32})"', hist)
        assert len(back) == 1 and "Go back to this" in hist, hist
        _, _, h = curl("POST", "/back", data={"csrf": csrf, "job": back[0]}, expect=303)
        rid4 = first(r"(?mi)^location: /review/([0-9a-f]{32})\r?$", h)
        page = wait_page(f"/review/{rid4}", "Go back( with .*)?</a>")
        assert "Go back to demo" in page and "not needed to go back" in page, page
        words, jp = approve(rid4)
        assert words[4] == c1 and words[3] == fake_sha(c1) and words[6] == c3, words
        assert "is live on prod" in jp and live(prod)[0] == c1 and live(home)[0] == c3, jp

    with subtest("a rollback on home by hand sticks"):
        put_live(home, c1, "v2026.12.11", "20261211-000000")
        n = runs(home)
        refresh()
        node.sleep(65)
        assert runs(home) == n and live(home)[0] == c1

    with subtest("state on disk: private, and no token or key in the configuration"):
        autohub.succeed(
            "test -z \"$(find /var/lib/keisi-hub -type f ! -perm 600)\"",
            "test -z \"$(find /var/lib/keisi-hub -type d ! -perm 700)\"",
            "! ls -d /var/lib/keisi-hub/automatic/demo/dl-* 2>/dev/null",
        )
        assert "problem:" not in autohub.succeed("journalctl -u keisi-hub --no-pager")
  '';
}
