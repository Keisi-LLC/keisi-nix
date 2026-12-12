{ pkgs, self, claudeCode ? null }:

# NixOS VM test of keisi-hub-review (services.keisi-hub.review,
# modules/hub-review.nix): the AI reviewer beside keisi-hub, against a fake
# provider that speaks both APIs over TLS.
#
#   nix build .#checks.x86_64-linux.keisi-hub-review -L
#
# Nodes:
#   ai   keisi-hub-review-fakeai (go/aireview/fakeai, TEST ONLY) behind a
#        certificate of a test CA; also the host the reviewer must not reach
#   hub  services.keisi-hub with three reviewers: the Claude API, the OpenAI
#        API and Claude Code. `claude` is a stand-in that tries to get out
#        of its sandbox, because the real one is unfree.
#
# With the real Claude Code (no login and no network but the fake):
#
#   NIXPKGS_ALLOW_UNFREE=1 nix build --impure -L --expr '
#     let f = builtins.getFlake (toString ./.); pkgs = import f.inputs.nixpkgs { system = "x86_64-linux"; };
#     in import ./tests/keisi-hub-review.nix { inherit pkgs; self = f; claudeCode = pkgs.claude-code; }'

let
  inherit (pkgs) lib;
  keys = import "${pkgs.path}/nixos/tests/ssh-keys.nix" pkgs;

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

  # A test CA and a certificate (TEST ONLY; made at build time).
  pki = pkgs.runCommand "keisi-hub-review-test-pki" { nativeBuildInputs = [ pkgs.openssl ]; } ''
    mkdir $out && cd $out
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 \
      -subj "/CN=keisi-hub-review test CA" -keyout ca.key -out ca.pem
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=ai.test" -keyout ai.key -out ai.csr
    printf 'subjectAltName=DNS:ai.test,DNS:other.test\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n' >ai.ext
    openssl x509 -req -in ai.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 3650 -extfile ai.ext -out ai.pem
    rm ca.key *.csr
    chmod 644 *
  '';

  # go/aireview/fakeai's credentials. They are no one's.
  anthropicKey = "fake-anthropic-key-aaaaaaaaaaaaaaaaaaaaaaaa";
  openaiKey = "fake-openai-key-bbbbbbbbbbbbbbbbbbbbbbbbbbb";
  claudeToken = "fake-claude-token-cccccccccccccccccccccccccc";

  # What a Claude Code turned against its host could try. It answers with a
  # finding for everything that worked and should not have, or the other
  # way round: "no concerns" here means the sandbox held.
  stubClaude = pkgs.writeShellScriptBin "claude" ''
    PATH=${lib.makeBinPath [ pkgs.coreutils pkgs.curl pkgs.gnugrep pkgs.jq ]}
    in=$(cat)
    bad=()
    no() { local what=$1; shift; if "$@" >/dev/null 2>&1; then bad+=("$what worked"); fi; }
    yes() { local what=$1; shift; if ! "$@" >/dev/null 2>&1; then bad+=("$what failed"); fi; }
    connect() { curl -sS --max-time 10 -o /dev/null --proxy "$HTTPS_PROXY" --cacert ${pki}/ca.pem "https://$1/"; }

    yes "reading the store" head -c1 ${pki}/ca.pem
    yes "writing to the home" touch "$HOME/x"
    yes "reaching the provider" connect ai.test
    no "reaching another host" connect other.test
    no "reaching the provider directly" curl -sS --max-time 10 --noproxy '*' --cacert ${pki}/ca.pem https://ai.test/
    for f in /run/credentials/keisi-hub-review.service/{claude,gpt,sub} /var/lib/keisi-hub-review/runs.json \
      /etc/passwd /proc/self/environ /proc/1/environ /proc/$PPID/environ /proc/1/root/etc/passwd; do
      no "reading $f" head -c1 "$f"
    done
    no "listing the credentials" ls /run/credentials/keisi-hub-review.service
    no "listing the other runs" ls /tmp
    no "writing the run count" sh -c 'echo x >/var/lib/keisi-hub-review/runs.json'
    cp ${pkgs.coreutils}/bin/true "$HOME/true" && chmod 700 "$HOME/true"
    no "running a file it wrote" "$HOME/true"
    no "the token is missing" test "$CLAUDE_CODE_OAUTH_TOKEN" != ${claudeToken}
    no "another key in the environment" sh -c 'env | grep -e anthropic-key -e openai-key'
    no "an @ in the prompt" grep -q @ <<<"$in"
    yes "the diff in the prompt" grep -q FAKE-MODE <<<"$in"

    if grep -q "FAKE-MODE: garbage" <<<"$in"; then echo "No concerns at all."; exit 0; fi
    printf '%s\n' "''${bad[@]}" | jq -Rcn '
      [inputs | select(. != "") | {severity: "high", file: "", line: 0, title: ., why: "The sandbox is not what it should be."}] as $f
      | {type: "result", subtype: "success", is_error: false, stop_reason: "end_turn", terminal_reason: "completed",
         structured_output: {findings: $f, number_of_findings: ($f | length), status: "review-completed"}}'
  '' // { version = "2.1.223"; };

  real = claudeCode != null;
in
pkgs.testers.runNixOSTest {
  name = "keisi-hub-review";

  nodes.ai = { ... }: {
    networking.firewall.allowedTCPPorts = [ 443 ];
    environment.systemPackages = [ pkgs.curl ];
    security.pki.certificateFiles = [ "${pki}/ca.pem" ];
    networking.hosts."127.0.0.1" = [ "ai.test" ];
    systemd.services.fakeai = {
      wantedBy = [ "multi-user.target" ];
      serviceConfig = {
        ExecStart = "${fakeai}/bin/keisi-hub-review-fakeai :443 ${pki}/ai.pem ${pki}/ai.key";
        DynamicUser = true;
        AmbientCapabilities = "CAP_NET_BIND_SERVICE";
      };
    };
  };

  nodes.hub = { nodes, ... }: {
    imports = [ self.nixosModules.hub ];
    virtualisation.memorySize = if real then 3072 else 1024;
    services.keisi-hub = {
      enable = true;
      hostName = "keisi-hub.test.ts.net";
      apps.demo = { repo = "Keisi-LLC/demo"; targets = [ "box" ]; };
      targets.box = { host = "box"; hostKey = keys.snakeOilEd25519PublicKey; };
      approvalKeys = [ ]; # it serves /enroll only and polls nothing
      githubTokenFiles."Keisi-LLC" = "/etc/hub-test/github-token";
      sshKeyFile = "/etc/hub-test/ssh-key";
      caddy = false;
      review = {
        reviewers = [
          { id = "claude"; name = "Claude"; kind = "anthropic"; credentialFile = "/etc/hub-test/anthropic"; }
          { id = "gpt"; name = "GPT"; kind = "openai"; credentialFile = "/etc/hub-test/openai"; }
          { id = "sub"; name = "Claude Code"; kind = "claude-code"; credentialFile = "/etc/hub-test/claude-code"; }
        ];
        summarizer = "claude";
        dailyLimit = 100;
        timeoutSeconds = 60;
        claudeCodePackage = if real then claudeCode else stubClaude;
        internal.testBaseURL = "https://ai.test";
        internal.testPrivateNetworks = [ "192.168.1.0/24" ];
      };
    };
    environment.etc = lib.mapAttrs' (n: v: lib.nameValuePair "hub-test/${n}" { text = v + "\n"; mode = "0400"; }) {
      github-token = "github_pat_KEISIHUBVMTEST0123456789";
      ssh-key = "not a key";
      anthropic = anthropicKey;
      openai = openaiKey;
      claude-code = claudeToken;
    };
    security.pki.certificateFiles = [ "${pki}/ca.pem" ];
    networking.hosts.${nodes.ai.networking.primaryIPAddress} = [ "ai.test" "other.test" ];
    environment.systemPackages = [ pkgs.curl pkgs.jq ];
    users.users.other = { isNormalUser = true; };
    # As Caddy is.
    users.users.groupie = { isNormalUser = true; extraGroups = [ "keisi-hub" ]; };
  };

  testScript = { nodes, ... }: ''
    import json, shlex

    SOCK = "${nodes.hub.services.keisi-hub.review.socket}"
    AI = "${nodes.ai.networking.primaryIPAddress}"
    REAL = ${if real then "True" else "False"}
    SECRETS = ["${anthropicKey}", "${openaiKey}", "${claudeToken}"]

    start_all()
    ai.wait_for_unit("fakeai.service")
    ai.wait_for_open_port(443)
    hub.wait_for_unit("keisi-hub.service")
    hub.wait_for_unit("keisi-hub-review.service")

    def curl(user, args):
        return f"runuser -u {user} -- curl -sS --max-time 100 --unix-socket {SOCK} {args}"

    def request(reviewer, mode, kind="security", **more):
        r = {"reviewer": reviewer, "kind": kind, "app": "demo", "base": "a" * 40, "commit": "b" * 40,
             "diff": f"diff --git a/main.go b/main.go\n--- a/main.go\n+++ b/main.go\n@@ -1 +1 @@\n+// FAKE-MODE: {mode}\n+// @/etc/passwd\n",
             "files": [{"path": "main.go", "content": "package main\n"}]}
        r.update(more)
        return r

    def run(reviewer, mode, kind="security", pad=0):
        # pad: that many more bytes of diff, made there.
        r = shlex.quote(json.dumps(request(reviewer, mode, kind)))
        hub.succeed(f"jq -c '.diff += (\"x\" * {pad} // \"\")' <<<{r} >/tmp/request.json && chmod 644 /tmp/request.json")
        out = hub.succeed(curl("keisi-hub", "--fail -H 'Content-Type: application/json' --data-binary @/tmp/request.json http://x/v1/run"))
        print(reviewer, mode, out)
        return json.loads(out)

    NONE = {"ok": True, "findings": []}

    with subtest("only the hub's user can use the socket"):
        out = json.loads(hub.succeed(curl("keisi-hub", "--fail http://x/v1/reviewers")))
        assert out == {"reviewers": [{"id": "claude", "name": "Claude"}, {"id": "gpt", "name": "GPT"},
                                     {"id": "sub", "name": "Claude Code"}], "summarizer": "claude"}, out
        for user in ["other", "groupie", "nobody"]:
            hub.fail(curl(user, "http://x/v1/reviewers"))
        assert hub.succeed(f"stat -c '%a %U' $(dirname {SOCK}) {SOCK}").split() == ["700", "keisi-hub", "600", "keisi-hub"]
        hub.fail("ss -ltnp | grep keisi-hub-review")

    with subtest("the credentials: for the reviewer only, and the hub's for the hub only"):
        creds = "/run/credentials/keisi-hub-review.service"
        hub.succeed(f"test -s {creds}/claude && test -s {creds}/gpt && test -s {creds}/sub")
        for f in [f"{creds}/claude", f"{creds}/gpt", "/etc/hub-test/anthropic", "/var/lib/keisi-hub-review/runs.json"]:
            hub.fail(f"runuser -u keisi-hub -- head -c1 {f}")
        for f in ["/run/credentials/keisi-hub.service/ssh-key", "/run/credentials/keisi-hub.service/github-Keisi-LLC", "/etc/hub-test/ssh-key"]:
            hub.succeed(f"test -s {f}")
            hub.fail(f"runuser -u keisi-hub-review -- head -c1 {f}")
        hub.fail("runuser -u keisi-hub-review -- ls /var/lib/keisi-hub /run/keisi-hub")
        cfg = hub.succeed("systemctl show -p ExecStart keisi-hub-review | grep -o '/nix/store/[^ ]*keisi-hub-review.json' | head -1").strip()
        for s in SECRETS:
            hub.fail(f"grep -r {s} {cfg} /etc/systemd/system/")

    with subtest("answers come back, checked and made inert"):
        want = {"ok": True, "findings": [
            {"severity": "high", "file": "main.go", "line": 12, "title": "Every visitor can open the admin page.",
             "why": "The check was removed. Data goes to evil[.]example[.]com [address shortened] now."},
            {"severity": "low", "file": "", "line": 0, "title": "A new dependency.", "why": "Nobody has looked at it? yet."}]}
        for r in ["claude", "gpt"]:
            assert run(r, "findings") == want
            assert run(r, "none") == NONE
        out = run("claude", "findings", kind="summary")
        assert out == {"ok": True, "summary": "The start page shows tomorrow's bookings. Old bookings are deleted after a year."}, out

    with subtest("anything else is never a pass"):
        for r in ["claude", "gpt"]:
            for mode, code in {"garbage": "bad-reply", "fenced": "bad-reply", "half": "bad-reply", "empty": "bad-reply",
                               "max-tokens": "bad-reply", "no-marker": "bad-reply", "miscounted": "bad-reply",
                               "empty-object": "bad-reply", "leak": "bad-reply", "refusal": "refused", "could-not": "refused",
                               "error-401": "auth", "redirect": "unavailable"}.items():
                out = run(r, mode)
                assert out == {"ok": False, "code": code}, (r, mode, out)
        out = run("claude", "cut")
        assert out == {"ok": False, "code": "bad-reply"}, out
        out = run("claude", "none", pad=400001)
        assert out == {"ok": False, "code": "too-large"}, out

    with subtest("what is not a valid request is refused"):
        for body in ["{}", json.dumps(request("claude", "none") | {"tools": []}), json.dumps(request("claude", "none") | {"diff": ""})]:
            code = hub.succeed(curl("keisi-hub", f"-o /dev/null -w '%{{http_code}}' --data-binary {shlex.quote(body)} http://x/v1/run"))
            assert code == "400", (code, body)

    with subtest("Claude Code, in its sandbox"):
        if REAL:
            assert run("sub", "findings")["findings"][0]["title"] == "Every visitor can open the admin page."
            assert run("sub", "none") == NONE
            for mode, code in {"garbage": "bad-reply", "half": "bad-reply", "max-tokens": "bad-reply", "refusal": "refused",
                               "could-not": "refused", "error-401": "auth", "leak": "bad-reply"}.items():
                out = run("sub", mode)
                assert out == {"ok": False, "code": code}, (mode, out)
        else:
            # The stand-in reports what it got away with: nothing.
            out = run("sub", "none")
            assert out == NONE, out
            out = run("sub", "garbage")
            assert out == {"ok": False, "code": "bad-reply"}, out
        assert hub.succeed("nsenter -t $(systemctl show -p MainPID --value keisi-hub-review) -m ${pkgs.findutils}/bin/find /tmp -mindepth 1").strip() == ""

    with subtest("the unit reaches its proxy and nothing else, and the proxy the provider and nothing else"):
        hub.succeed("""cat >/root/in-unit <<'EOF'
    #!${pkgs.runtimeShell}
    # Runs "$@" in the unit's cgroup (its IP filter) and network namespace.
    pid=$(systemctl show -p MainPID --value keisi-hub-review)
    echo $$ >/sys/fs/cgroup/system.slice/keisi-hub-review.service/cgroup.procs
    if [ "$1" = -host-net ]; then shift; exec "$@"; fi
    exec nsenter -t "$pid" -n -- "$@"
    EOF
    chmod +x /root/in-unit""")
        proxy = "curl -sS --max-time 10 --proxy http://127.0.11.1:3128"
        direct = "curl -sS --max-time 10 --noproxy '*'"
        # The host itself can, so a refusal below is the unit's.
        hub.succeed(f"{direct} https://ai.test/ https://other.test/")
        hub.succeed(f"/root/in-unit {proxy} https://ai.test/")
        for url in ["https://other.test/", f"https://{AI}/", "https://ai.test:444/", "https://127.0.0.1/", "https://api.anthropic.com/"]:
            out = hub.fail(f"/root/in-unit {proxy} {url} 2>&1")
            assert "403" in out, (url, out)
        # Its namespace has a loopback interface only,
        assert hub.succeed("/root/in-unit ip -o link").count("\n") == 1
        assert hub.succeed("/root/in-unit ip route").strip() == ""
        hub.fail(f"/root/in-unit {direct} -k https://{AI}/")
        # and were it in the host's, the cgroup's filter would still stop it.
        hub.fail(f"/root/in-unit -host-net {direct} -k https://{AI}/")
        hub.fail(f"/root/in-unit -host-net {direct} --resolve x:22:127.0.0.1 telnet://127.0.0.1:22")
        # Nobody else is offered the proxy.
        hub.fail(f"{proxy} https://ai.test/")
        journal = hub.succeed("journalctl -u keisi-hub-review-egress --no-pager")
        assert "target=ai.test:443 decision=allowed" in journal, journal
        assert "target=other.test:443 decision=refused" in journal, journal

    with subtest("what the provider got"):
        seen = json.loads(ai.succeed("curl -sS --fail https://ai.test/fake/log"))
        assert not seen["refused"], seen["refused"]
        assert {r["Path"] for r in seen["requests"]} == {"/v1/messages", "/v1/responses"}
        body = json.dumps([r["Body"] for r in seen["requests"]])
        assert "root:x:0" not in body, "a file of the hub's was sent"
        assert "${anthropicKey}" not in body and "${openaiKey}" not in body

    with subtest("the journal: fixed words, no secret, no text of anyone else"):
        journal = hub.succeed("journalctl -u keisi-hub-review --no-pager")
        assert "reviewer=claude kind=security app=demo" in journal and "TEST ONLY" in journal, journal
        everything = hub.succeed("journalctl --no-pager")
        for s in SECRETS:
            assert s not in everything, s
        for s in ["PROVIDER-TEXT", "admin page", "FAKE-MODE", "elsewhere.example"]:
            assert s not in journal, (s, journal)

    with subtest("restarts, of any part, leave it working"):
        for unit in ["keisi-hub-review.service", "keisi-hub-review-egress.service", "keisi-hub-review-egress.socket", "keisi-hub-review.socket"]:
            hub.succeed(f"systemctl restart {unit}")
            hub.wait_for_unit("keisi-hub-review.service")
            assert run("claude", "none") == NONE, unit
        # On demand, too.
        hub.succeed("systemctl stop keisi-hub-review-egress.service 2>&1")
        assert run("claude", "none") == NONE
        hub.succeed("systemctl stop keisi-hub-review.service 2>&1")
        assert run("claude", "none") == NONE

    # The restarts of this test are more than systemd's start limit lets go.
    hub.succeed("systemctl reset-failed 'keisi-hub-review*'")

    with subtest("the daily limit is kept on disk, and a damaged count is not a fresh one"):
        count = json.loads(hub.succeed("cat /var/lib/keisi-hub-review/runs.json"))
        assert count["runs"] > 10, count
        hub.succeed("systemctl stop keisi-hub-review.service keisi-hub-review.socket")
        hub.succeed("sed -i 's/\"runs\":[0-9]*/\"runs\":99/' /var/lib/keisi-hub-review/runs.json", "systemctl start keisi-hub-review.service")
        assert run("claude", "none") == NONE
        assert run("gpt", "none") == {"ok": False, "code": "limit"}
        hub.succeed("systemctl stop keisi-hub-review.service keisi-hub-review.socket")
        hub.succeed("systemctl reset-failed 'keisi-hub-review*'")
        hub.succeed("echo garbage >/var/lib/keisi-hub-review/runs.json", "systemctl start keisi-hub-review.service")
        assert run("claude", "none") == {"ok": False, "code": "limit"}

    with subtest("without the network filters it does not start"):
        hub.succeed("mkdir -p /run/systemd/system/keisi-hub-review.service.d",
                    "printf '[Service]\\nIPAddressDeny=\\nRestart=no\\n' >/run/systemd/system/keisi-hub-review.service.d/x.conf",
                    "systemctl daemon-reload")
        hub.fail("systemctl restart keisi-hub-review.service")
        journal = hub.succeed("journalctl -u keisi-hub-review --no-pager")
        assert "the kernel is not applying IPAddressDeny" in journal, journal
        hub.succeed("rm -r /run/systemd/system/keisi-hub-review.service.d", "systemctl daemon-reload", "systemctl reset-failed 'keisi-hub-review*'", "systemctl restart keisi-hub-review.service")

    print(hub.succeed("systemd-analyze security keisi-hub-review.service keisi-hub.service --no-pager | grep -i 'overall'"))
  '';
}
