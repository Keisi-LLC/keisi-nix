{ pkgs, self, nixpkgs }:

# services.keisi-hub.review refuses bad configurations at evaluation time
# (modules/hub-review.nix), reaches only the hosts of the kinds it has, and
# a hub without reviewers has nothing of it. Evaluation only; no VM:
#
#   nix build .#checks.x86_64-linux.keisi-hub-review-guard

let
  inherit (pkgs) lib;
  keys = import "${pkgs.path}/nixos/tests/ssh-keys.nix" pkgs;

  configOf = extra: (nixpkgs.lib.nixosSystem {
    inherit (pkgs.stdenv.hostPlatform) system;
    modules = [
      self.nixosModules.hub
      {
        services.keisi-hub = {
          enable = true;
          hostName = "keisi-hub.test.ts.net";
          apps.demo = { repo = "Keisi-LLC/demo"; targets = [ "box" ]; };
          targets.box = { host = "box"; hostKey = keys.snakeOilEd25519PublicKey; };
          githubTokenFiles."Keisi-LLC" = "/run/secrets/github";
          sshKeyFile = "/run/secrets/ssh";
        };
        services.tailscale.enable = true;
        boot.loader.grub.enable = false;
        fileSystems."/" = { device = "nodev"; fsType = "tmpfs"; };
        system.stateVersion = "26.05";
      }
      { services.keisi-hub.review = extra; }
    ];
  }).config;

  claude = { id = "claude"; name = "Claude"; kind = "anthropic"; credentialFile = "/run/secrets/anthropic"; };
  gpt = { id = "gpt"; name = "GPT"; kind = "openai"; credentialFile = "/run/secrets/openai"; };
  sub = { id = "sub"; name = "Claude Code"; kind = "claude-code"; credentialFile = "/run/secrets/claude-code"; };
  fakeClaude = version: pkgs.writeShellScriptBin "claude" "" // { inherit version; };

  # Everything a build would look at: assertions, and the options' types.
  refuses = extra:
    let r = builtins.tryEval (let c = configOf extra; in
      builtins.deepSeq (c.systemd.services.keisi-hub-review.serviceConfig.ExecStart)
        (lib.all (a: a.assertion) c.assertions));
    in !r.success || !r.value;

  refused = {
    "the same id twice" = { reviewers = [ claude (gpt // { id = "claude"; }) ]; };
    "the same name twice" = { reviewers = [ claude (gpt // { name = "Claude"; }) ]; };
    "a bad id" = { reviewers = [ (claude // { id = "../claude"; }) ]; };
    "an unknown kind" = { reviewers = [ (claude // { kind = "gemini"; }) ]; };
    "a model that is a flag" = { reviewers = [ (claude // { model = "--x"; }) ]; };
    "a [1m] model for the API" = { reviewers = [ (claude // { model = "claude-opus-5-5[1m]"; }) ]; };
    "a credential in the store" = { reviewers = [ (claude // { credentialFile = "${pkgs.writeText "key" "x"}"; }) ]; };
    "a relative credential" = { reviewers = [ (claude // { credentialFile = "key"; }) ]; };
    "an unknown summarizer" = { reviewers = [ claude ]; summarizer = "gpt"; };
    "the same expected name twice" = { reviewers = [ claude ]; expected = [ "Claude" "Claude" ]; };
    "a bad expected name" = { reviewers = [ claude ]; expected = [ "Claude" "<b>" ]; };
    "a daily limit of 0" = { reviewers = [ claude ]; dailyLimit = 0; };
    "an input limit over the service's" = { reviewers = [ claude ]; inputLimit = 3000001; };
    "a test URL without TLS" = { reviewers = [ claude ]; internal.testBaseURL = "http://ai.test"; };
    "an old Claude Code" = { reviewers = [ sub ]; claudeCodePackage = fakeClaude "2.1.100"; };
  };
  notRefused = lib.filter (n: !refuses refused.${n}) (builtins.attrNames refused);

  # Read back from the rendered configuration.
  allowOf = c:
    let file = lib.last (lib.splitString " " c.systemd.services.keisi-hub-review-egress.serviceConfig.ExecStart);
    in (lib.head (builtins.fromJSON (builtins.readFile file)).apps).allow;

  # `expected` only lists names: it turns nothing on.
  none = configOf { expected = [ "Claude" "GPT" ]; };
  one = configOf { reviewers = [ claude ]; };
  both = configOf { reviewers = [ claude gpt ]; summarizer = "claude"; };
  code = configOf { reviewers = [ sub ]; claudeCodePackage = fakeClaude "2.1.223"; };
  review = c: c.systemd.services.keisi-hub-review.serviceConfig;
in
assert lib.assertMsg (notRefused == [ ])
  "keisi-hub-review-guard: not refused: ${lib.concatStringsSep "; " notRefused}";
assert lib.all (c: lib.all (a: a.assertion) c.assertions) [ none one both code ];
# Off by default: no unit, user, socket or option value for the hub.
assert !lib.any (n: lib.hasInfix "review" n)
  (builtins.attrNames none.systemd.services ++ builtins.attrNames none.systemd.sockets ++ builtins.attrNames none.users.users);
assert none.services.keisi-hub.review.socket == null;
assert one.services.keisi-hub.review.socket == "/run/keisi-hub-review/http.sock";
# The way out: the configured kinds' hosts, no more.
assert allowOf one == [ "api.anthropic.com" ];
assert allowOf both == [ "api.anthropic.com" "api.openai.com" ];
assert allowOf code == [ "api.anthropic.com" ];
# W^X but for Claude Code, whose JavaScript engine needs it.
assert (review both).MemoryDenyWriteExecute && !(review code).MemoryDenyWriteExecute;
assert (review both).PrivateNetwork && (review both).IPAddressDeny == "any" && (review both).IPAddressAllow == "127.0.11.1/32";
# The hub is not given a credential of the reviewer's, nor the other way.
assert both.systemd.services.keisi-hub.serviceConfig.LoadCredential
  == none.systemd.services.keisi-hub.serviceConfig.LoadCredential;
assert (review both).LoadCredential == [ "claude:/run/secrets/anthropic" "gpt:/run/secrets/openai" ];
pkgs.runCommand "keisi-hub-review-guard" { } ''
  echo "services.keisi-hub.review refuses: ${lib.concatStringsSep "; " (builtins.attrNames refused)}" >$out
''
