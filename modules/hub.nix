{ config, lib, pkgs, ... }:

# keisi-hub (services.keisi-hub): the web app the operator uses from a
# phone to look at a new build and approve its deploy with a security key.
# It runs as its own user behind Caddy, on the tailnet only:
#
#   phone ──https (tailnet)──▶ Caddy (Tailscale certificate)
#         ──unix socket──▶ keisi-hub ──ssh──▶ shiphub@<server> (keisi.shipHub)
#                                     └─https─▶ api.github.com (read-only token)
#
# With `apps.<name>.automatic`, every commit on the app's default branch goes
# to one staging server by itself once its build has succeeded, and the hub
# then prepares a review of shipping that same build to the app's other
# servers: what fixed checks and the AI reviewers (services.keisi-hub.review)
# say about it. The operator reads that, taps Ship and touches the key.
# Without `automatic` an app ships git tags, each approved for each server.
#
# The hub holds no power to deploy to production on its own: each server's
# keisi-hub-deploy verifies the security key's signature over the exact
# binary before anything is deployed (modules/ship.nix). Only a server that
# says so itself (keisi.shipHub.automatic, staging servers only) takes a build
# without one. What the hub holds is an ssh key that reaches `shiphub` (read
# live state, hand over deploys), read-only GitHub tokens, and its sessions.
#
# Import it on the hub host only (it does not need the apps baseline):
#
#   imports = [ keisi-nix.nixosModules.hub ];
#   services.keisi-hub = {
#     enable = true;
#     hostName = "keisi-hub.taila70b3f.ts.net";
#     apps.waitlist = {
#       repo = "Keisi-LLC/waitlist";
#       targets = [ "keisi-home" "lcbuild" ];
#       automatic = { branch = "main"; target = "keisi-home"; };
#     };
#     targets.keisi-home = { host = "keisi-home"; hostKey = "ssh-ed25519 AAAA..."; };
#     targets.lcbuild = { host = "lcbuild"; hostKey = "ssh-ed25519 AAAA..."; };
#     approvalKeys = [ { name = "yubikey-a"; credentialId = "..."; publicKey = "B..."; } ];
#     githubTokenFiles."Keisi-LLC" = config.sops.secrets."keisi-hub/github".path;
#     sshKeyFile = config.sops.secrets."keisi-hub/ssh".path;
#   };
#
# Each server then needs keisi.shipHub with the hub's public ssh key, the
# same approvalKeys, rpId = hostName and origin = "https://${hostName}"; and
# the automatic one keisi.shipHub.automatic = true.
#
# First install (no key exists yet; a key can only be enrolled on a page at
# the hub's own origin): install with approvalKeys = [ ]; open
# https://<hostName>/enroll and enrol each key; add the printed entries to
# approvalKeys here and on the servers; rebuild. Until then the hub serves
# only /enroll.

let
  inherit (lib) mkOption mkEnableOption mkIf types mapAttrsToList concatStringsSep;
  cfg = config.services.keisi-hub;
  test = cfg.internal;

  package = cfg.package;
  verify = pkgs.callPackage ../pkgs/keisi-approve-verify.nix { };

  socket = "/run/keisi-hub/http.sock";
  stateDir = "/var/lib/keisi-hub";
  credDir = "/run/credentials/keisi-hub.service";

  # The enrolled keys, in go/approve's file format, checked at build time
  # with the servers' own verifier. Only built when there is a key:
  # check-keys (rightly) refuses an empty file.
  keysText = lib.concatMapStrings (k: "${k.name} ${k.credentialId} ${k.publicKey}\n") cfg.approvalKeys;
  keysFile = pkgs.runCommand "keisi-hub-approval-keys" { } ''
    cp ${pkgs.writeText "keisi-hub-approval-keys-unchecked" keysText} $out
    ${verify}/bin/keisi-approve-verify check-keys $out
  '';

  knownHosts = name: t: pkgs.writeText "keisi-hub-known-hosts-${name}" "${t.host} ${t.hostKey}\n";

  # Checked when the system is built, by the program that will read it: a bad
  # pattern in `checks`, say, fails the build and not the hub.
  configFile = pkgs.runCommand "keisi-hub.json" { } ''
    cp ${configUnchecked} $out
    ${package}/bin/keisi-hub check-config $out
  '';

  configUnchecked = pkgs.writeText "keisi-hub-unchecked.json" (builtins.toJSON {
    listen = "unix:${socket}";
    origin = "https://${cfg.hostName}";
    rpId = cfg.hostName;
    inherit (cfg) requireUserVerification allowLarge pollSeconds;
    githubPollSeconds = cfg.gitHubPollSeconds;
    inherit (cfg) automaticPollSeconds;
    inherit stateDir;
    apps = lib.mapAttrs (_: a: { inherit (a) repo targets goModGuards automatic checks; }) cfg.apps;
    # "" without reviewers: every page then says that none are set up.
    reviewSocket = if cfg.review.socket == null then "" else cfg.review.socket;
    reviewInputLimit = if cfg.review.socket == null then 0 else cfg.review.inputLimit;
    reviewExpected = cfg.review.expected;
    targets = lib.mapAttrs (n: t: { inherit (t) host; knownHostsFile = "${knownHosts n t}"; }) cfg.targets;
    ssh = "${pkgs.openssh}/bin/ssh";
    sshKeyFile = "${credDir}/ssh-key";
    githubTokenFiles = lib.mapAttrs (owner: _: "${credDir}/github-${owner}") cfg.githubTokenFiles;
    # "" with no keys: the enrol-only state (go/hub, Config.EnrolledKeysFile).
    enrolledKeysFile = if cfg.approvalKeys == [ ] then "" else "${keysFile}";
    testGitHubBaseURL = if test.testGitHubBaseURL == null then "" else test.testGitHubBaseURL;
    links = map (l: { inherit (l) name host; port = if l.port == null then 0 else l.port; }) cfg.links;
  });

  nameRe = "[a-z][a-z0-9-]{0,31}";
  hostRe = "[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*";
  owners = lib.unique (map (a: builtins.head (lib.splitString "/" a.repo)) (lib.attrValues cfg.apps));
in
{
  # services.keisi-hub.review: AI models' second opinion, off by default.
  # (Its `expected` is the hub's own: it counts without any reviewer too.)
  imports = [ ./hub-review.nix ];

  options.services.keisi-hub = {
    enable = mkEnableOption "keisi-hub, the phone web app that reviews and approves ships";

    package = mkOption {
      type = types.package;
      default = pkgs.callPackage ../pkgs/keisi-hub.nix { };
      defaultText = lib.literalExpression "keisi-nix's pkgs/keisi-hub.nix";
      description = "The keisi-hub package.";
    };

    hostName = mkOption {
      type = types.str;
      example = "keisi-hub.taila70b3f.ts.net";
      description = ''
        The hub's name on the tailnet (its MagicDNS name, so Caddy can get
        its certificate from Tailscale). It is also the WebAuthn relying
        party id: security keys are enrolled for it, and every server's
        keisi.shipHub.rpId must be this, and keisi.shipHub.origin
        "https://<hostName>". Changing it means enrolling every key again.
      '';
    };

    apps = mkOption {
      type = types.attrsOf (types.submodule {
        options = {
          repo = mkOption {
            type = types.str;
            example = "Keisi-LLC/waitlist";
            description = "The GitHub repository, Owner/Name.";
          };
          targets = mkOption {
            type = types.listOf types.str;
            description = "The servers (names in services.keisi-hub.targets) this app ships to.";
          };
          goModGuards = mkOption {
            type = types.listOf (types.submodule {
              options = {
                target = mkOption { type = types.str; description = "The server the guard applies to."; };
                contains = mkOption { type = types.str; description = "A text the release's go.mod must not contain."; };
                reason = mkOption { type = types.str; description = "Why; shown when a review is refused."; };
              };
            });
            default = [ ];
            description = "keisi-ship's go.mod guards for this app (keisi-ship's targets.yml goModGuards).";
          };
          automatic = mkOption {
            type = types.nullOr (types.submodule {
              options = {
                branch = mkOption {
                  type = types.str;
                  default = "main";
                  description = "The repository's default branch, which release.yml builds on every push.";
                };
                target = mkOption {
                  type = types.str;
                  example = "keisi-home";
                  description = "The staging server: one of the app's targets, with keisi.shipHub.automatic = true.";
                };
              };
            });
            default = null;
            example = { branch = "main"; target = "keisi-home"; };
            description = ''
              Deploy every commit that becomes the branch's head to the target
              once its build has succeeded, without an approval. Each commit
              is deployed once: after a rollback by hand, or a failed deploy,
              the target is left alone until the next merge (or "Try again" on
              the dashboard). The app's other targets are then offered exactly
              what is live on that one, for an approval with the key, and
              going back to what was live on them before; tags play no part.

              The target refuses while it holds a copy of production data
              (keisi-stage); the hub waits. The first release of an app on a
              server is shipped with keisi-ship.

              null: the app ships git tags, each approved for each target.
            '';
          };
          checks = mkOption {
            type = types.submodule {
              options = {
                paths = mkOption {
                  type = types.listOf types.str;
                  default = [ ];
                  example = [ "^internal/session/" ];
                  description = "Regular expressions (Go's) for paths whose change is worth a look.";
                };
                words = mkOption {
                  type = types.listOf types.str;
                  default = [ ];
                  example = [ "IsOwner" ];
                  description = "Regular expressions (Go's) for changed lines that are worth a look.";
                };
              };
            };
            default = { };
            description = ''
              What in this app decides who may do what (sign-in, sessions,
              permissions), on top of what the fixed checks look for in every
              app. They only add flags to the review page. Checked when the
              system is built.
            '';
          };
        };
      });
      default = { };
      description = "The apps the hub reviews, by name (the name each server's services.keisi.apps uses).";
    };

    targets = mkOption {
      type = types.attrsOf (types.submodule {
        options = {
          host = mkOption {
            type = types.str;
            example = "lcbuild";
            description = "The ssh host name of the server (its tailnet name).";
          };
          hostKey = mkOption {
            type = types.str;
            example = "ssh-ed25519 AAAAC3Nza...";
            description = ''
              The server's ssh host public key. The hub's ssh trusts exactly
              this key (StrictHostKeyChecking, no other known_hosts).
            '';
          };
        };
      });
      default = { };
      description = "The servers the hub reaches, by the name each server's networking.hostName is (the statement's target).";
    };

    approvalKeys = mkOption {
      type = types.listOf (types.submodule {
        options = {
          name = mkOption { type = types.str; description = "[a-z0-9-]{1,32}."; };
          credentialId = mkOption { type = types.str; description = "The WebAuthn credential id, base64url without padding."; };
          publicKey = mkOption { type = types.str; description = "The P-256 point (0x04 || X || Y), base64url without padding."; };
        };
      });
      default = [ ];
      description = ''
        The enrolled security keys: the only keys that can sign in to the
        hub. The same list as each server's keisi.shipHub.approvalKeys
        (which is what decides whether a deploy is approved). The hub's
        /enroll page prints an entry for a new key.

        Empty is the first-install state: a WebAuthn credential can only be
        made on a page at the hub's own origin, so install the hub with no
        keys, enrol each key at https://<hostName>/enroll, add the printed
        entries here (and to each server's keisi.shipHub.approvalKeys), and
        rebuild. Until then the hub serves only /enroll (and a /login page
        that says so); nobody can sign in and nothing is polled.
      '';
    };

    requireUserVerification = mkOption {
      type = types.bool;
      default = true;
      description = ''
        Ask for and require user verification (the key's PIN), not only a
        touch, at sign-in, at enrolment and for approvals. Must match
        keisi.shipHub.requireUserVerification (also true by default); the
        enrol page then refuses a key that did not verify a PIN.
      '';
    };

    githubTokenFiles = mkOption {
      type = types.attrsOf types.str;
      example = lib.literalExpression ''{ "Keisi-LLC" = config.sops.secrets."keisi-hub/github".path; }'';
      description = ''
        For each repository owner, a file holding a GitHub token with
        read-only access to the apps' repositories (contents and actions:
        read). Given to the service as a systemd credential; it is never in
        the Nix store.
      '';
    };

    sshKeyFile = mkOption {
      type = types.str;
      example = lib.literalExpression ''config.sops.secrets."keisi-hub/ssh".path'';
      description = ''
        The hub's ssh private key, whose public key is in each server's
        keisi.shipHub.keys. Given to the service as a systemd credential.
      '';
    };

    allowLarge = mkOption {
      type = types.bool;
      default = false;
      description = "keisi-ship's --allow-large for every review: show a review GitHub truncated (saying what was not shown) instead of refusing it.";
    };

    links = mkOption {
      type = types.listOf (types.submodule {
        options = {
          name = mkOption {
            type = types.strMatching "[A-Za-z0-9][A-Za-z0-9._-]{0,31}";
            example = "AppShelf";
            description = "The link's text on the dashboard.";
          };
          host = mkOption {
            type = types.strMatching hostRe;
            example = "keisi-forge.taila70b3f.ts.net";
            description = "The host name the link opens over https.";
          };
          port = mkOption {
            type = types.nullOr types.port;
            default = null;
            example = 4160;
            description = "The port (null: 443).";
          };
        };
      });
      default = [ ];
      example = lib.literalExpression ''[ { name = "AppShelf"; host = "keisi-forge.taila70b3f.ts.net"; port = 4160; } ]'';
      description = ''
        Other tailnet tools the dashboard links to, as https://<host>[:<port>]/
        (at most 8). The hub never contacts them: only the browser follows
        the link.
      '';
    };

    pollSeconds = mkOption {
      type = types.ints.between 30 86400;
      default = 300;
      description = "How often each server is asked what is live.";
    };

    gitHubPollSeconds = mkOption {
      type = types.ints.between 30 86400;
      default = 300;
      description = "How often each repository's newest tags and builds are looked at (apps without `automatic`).";
    };

    automaticPollSeconds = mkOption {
      type = types.ints.between 30 86400;
      default = 60;
      description = ''
        How often each automatic app's branch is looked at. That is one
        GitHub request when nothing is new and four while a build runs, so
        seven apps at 60 seconds make 420 requests an hour, and 1,680 in an
        hour in which all seven build all the time; a token may make 5,000.
        (A new review adds about ten, and up to one per changed file.)
      '';
    };

    caddy = mkOption {
      type = types.bool;
      default = true;
      description = ''
        Serve the hub with Caddy at https://<hostName>, with the certificate
        from Tailscale (services.tailscale must be on and the host on the
        tailnet; this sets services.tailscale.permitCertUid = "caddy").
      '';
    };

    firewallInterface = mkOption {
      type = types.nullOr types.str;
      default = "tailscale0";
      description = ''
        Open port 443 on this interface only. Caddy listens on every
        address: this firewall rule is what keeps the hub on the tailnet.
        null opens nothing here and leaves the host's firewall to you, so
        the hub is reachable on whatever that firewall leaves open.
      '';
    };

    # FOR TESTS ONLY. Nothing in production sets these; their names say so.
    internal = {
      testGitHubBaseURL = mkOption {
        type = types.nullOr types.str;
        default = null;
        internal = true;
        description = ''
          TEST ONLY (tests/keisi-hub.nix): the GitHub API root instead of
          https://api.github.com. Still https, verified against the system's
          trust store. keisi-hub logs a warning at start when it is set.
        '';
      };
      testTLSCertificate = mkOption {
        type = types.nullOr (types.submodule {
          options = {
            cert = mkOption { type = types.path; };
            key = mkOption { type = types.path; };
          };
        });
        default = null;
        internal = true;
        description = "TEST ONLY: a certificate and key for Caddy instead of Tailscale's (a VM has no tailnet).";
      };
    };
  };

  config = mkIf cfg.enable {
    assertions = [
      {
        assertion = lib.length cfg.links <= 8 && lib.all (l: lib.hasInfix "." l.host && lib.stringLength l.host <= 253) cfg.links;
        message = "services.keisi-hub.links: at most 8, each host a full host name (with a dot).";
      }
      {
        assertion = builtins.match hostRe cfg.hostName != null && lib.hasInfix "." cfg.hostName;
        message = "services.keisi-hub.hostName must be the hub's full lower-case tailnet name, e.g. \"keisi-hub.taila70b3f.ts.net\".";
      }
      {
        assertion = cfg.apps != { } && lib.all (n: builtins.match nameRe n != null) (lib.attrNames cfg.apps);
        message = "services.keisi-hub.apps: at least one app; each name lower-case letters, digits and '-', starting with a letter, at most 32 characters.";
      }
      {
        assertion = lib.all (a: builtins.match "[A-Za-z0-9-]+/[A-Za-z0-9._-]+" a.repo != null) (lib.attrValues cfg.apps);
        message = "services.keisi-hub.apps.<name>.repo must be Owner/Name.";
      }
      {
        assertion = lib.all (a: a.targets != [ ] && lib.all (t: cfg.targets ? ${t}) a.targets) (lib.attrValues cfg.apps);
        message = "services.keisi-hub.apps.<name>.targets: at least one, each defined in services.keisi-hub.targets.";
      }
      {
        assertion = lib.all (a: a.automatic == null || lib.elem a.automatic.target a.targets) (lib.attrValues cfg.apps);
        message = "services.keisi-hub.apps.<name>.automatic.target must be one of the app's targets.";
      }
      {
        assertion = lib.all (n: builtins.match nameRe n != null) (lib.attrNames cfg.targets)
          && lib.all (t: builtins.match hostRe t.host != null) (lib.attrValues cfg.targets);
        message = "services.keisi-hub.targets: names as networking.hostName (lower case), hosts lower-case DNS names.";
      }
      {
        assertion = lib.all (t: builtins.match "(ssh-ed25519|ecdsa-sha2-nistp256|ecdsa-sha2-nistp384|ecdsa-sha2-nistp521) [A-Za-z0-9+/]+=*( [^\n]*)?" t.hostKey != null)
          (lib.attrValues cfg.targets);
        message = "services.keisi-hub.targets.<name>.hostKey must be one ed25519 or ecdsa ssh public key line.";
      }
      {
        assertion = lib.all (o: cfg.githubTokenFiles ? ${o}) owners;
        message = "services.keisi-hub.githubTokenFiles needs a token file for each repository owner: ${concatStringsSep ", " owners}.";
      }
      {
        assertion = lib.all (o: builtins.match "[A-Za-z0-9-]+" o != null) (lib.attrNames cfg.githubTokenFiles);
        message = "services.keisi-hub.githubTokenFiles: keys are GitHub owner names.";
      }
      {
        assertion = lib.length cfg.review.expected <= 8 && lib.allUnique cfg.review.expected;
        message = "services.keisi-hub.review.expected: at most 8 names, each once.";
      }
      {
        assertion = test.testGitHubBaseURL == null || lib.hasPrefix "https://" test.testGitHubBaseURL;
        message = "services.keisi-hub.internal.testGitHubBaseURL (TEST ONLY) must be https.";
      }
      {
        assertion = !cfg.caddy || test.testTLSCertificate != null || config.services.tailscale.enable;
        message = "services.keisi-hub.caddy gets its certificate from Tailscale: turn on services.tailscale.";
      }
    ];

    warnings = lib.optional (cfg.approvalKeys == [ ])
      "services.keisi-hub: no approval keys: the hub serves only /enroll until one is added (enrol at https://${cfg.hostName}/enroll, add the entry to services.keisi-hub.approvalKeys, rebuild)."
    ++ lib.optional (test.testGitHubBaseURL != null)
      "services.keisi-hub.internal.testGitHubBaseURL is set (TEST ONLY): this hub talks to ${test.testGitHubBaseURL}, not to GitHub. Never set it on a real hub."
    ++ lib.optional (test.testTLSCertificate != null)
      "services.keisi-hub.internal.testTLSCertificate is set (TEST ONLY): Caddy serves a fixed certificate instead of Tailscale's. Never set it on a real hub.";

    users.users.keisi-hub = {
      isSystemUser = true;
      group = "keisi-hub";
      home = "/var/empty";
      description = "keisi-hub";
    };
    users.groups.keisi-hub = { };

    systemd.services.keisi-hub = {
      description = "keisi-hub: review and approve ships";
      wantedBy = [ "multi-user.target" ];
      wants = [ "network-online.target" ];
      after = [ "network-online.target" ];
      serviceConfig = {
        ExecStart = "${package}/bin/keisi-hub ${configFile}";
        User = "keisi-hub";
        Group = "keisi-hub";
        StateDirectory = "keisi-hub";
        StateDirectoryMode = "0700";
        # The socket's directory: Caddy (in the keisi-hub group) can reach
        # the socket, nobody else.
        RuntimeDirectory = "keisi-hub";
        RuntimeDirectoryMode = "0750";
        UMask = "0077";
        LoadCredential = [ "ssh-key:${cfg.sshKeyFile}" ]
          ++ mapAttrsToList (owner: path: "github-${owner}:${path}") cfg.githubTokenFiles;
        Restart = "on-failure";
        RestartSec = 5;
        # Shutdown: up to 20 s for requests, 60 s for a running deploy, then
        # the deploy is cancelled and recorded as "outcome unknown".
        TimeoutStopSec = 120;
        KillMode = "mixed";
        # Resources. The largest thing the hub holds is a review: a full diff
        # of at most 16 MiB and 200000 lines (larger is refused), stored as
        # at most 128 MiB of JSON, which each review page reads and decodes
        # (roughly 300 MiB at the worst for one request). 1 GiB is three such
        # requests at once and the rest of the hub; past it the kernel kills
        # the hub, which restarts. What the hub does by itself (making
        # reviews, checking them) holds one review at a time; what waits for
        # an AI reviewer is its input only (review.inputLimit). GOMEMLIMIT
        # makes Go collect garbage harder well before the limit. Tasks: Go's
        # threads, plus one ssh per server being asked something (the poller,
        # a prepare, a deploy).
        MemoryMax = "1G";
        Environment = [ "GOMEMLIMIT=768MiB" ];
        TasksMax = 128;

        NoNewPrivileges = true;
        CapabilityBoundingSet = "";
        AmbientCapabilities = "";
        ProtectSystem = "strict";
        ProtectHome = true;
        PrivateTmp = true;
        PrivateDevices = true;
        PrivateIPC = true;
        ProtectKernelTunables = true;
        ProtectKernelModules = true;
        ProtectKernelLogs = true;
        ProtectControlGroups = true;
        ProtectClock = true;
        ProtectHostname = true;
        ProtectProc = "invisible";
        ProcSubset = "pid";
        RestrictAddressFamilies = [ "AF_UNIX" "AF_INET" "AF_INET6" ];
        RestrictNamespaces = true;
        RestrictRealtime = true;
        RestrictSUIDSGID = true;
        LockPersonality = true;
        MemoryDenyWriteExecute = true;
        RemoveIPC = true;
        SystemCallArchitectures = "native";
        # ssh runs under the same filter (it needs nothing privileged).
        SystemCallFilter = [ "@system-service" "~@privileged" ];
        SystemCallErrorNumber = "EPERM";
        DevicePolicy = "closed";
      };
    };

    services.caddy = mkIf cfg.caddy {
      enable = true;
      virtualHosts.${cfg.hostName}.extraConfig = ''
        ${if test.testTLSCertificate != null
          then "tls ${test.testTLSCertificate.cert} ${test.testTLSCertificate.key}"
          else ''
            tls {
              get_certificate tailscale
            }''}
        request_body {
          max_size 1MB
        }
        # The hub rate-limits its public POSTs per client address: the last
        # address in X-Forwarded-For. Caddy does not trust a client's own
        # forwarding headers (no trusted_proxies is set: do not set one): it
        # replaces X-Forwarded-For with the connection's peer address. Even
        # with trusted_proxies, Caddy appends that address last. Either way a
        # forged X-Forwarded-For gets no fresh budget (tests/keisi-hub.nix
        # checks it).
        reverse_proxy unix/${socket}
      '';
    };
    users.users.caddy = mkIf cfg.caddy { extraGroups = [ "keisi-hub" ]; };
    services.tailscale.permitCertUid = mkIf (cfg.caddy && test.testTLSCertificate == null) "caddy";

    networking.firewall.interfaces = mkIf (cfg.caddy && cfg.firewallInterface != null) {
      ${cfg.firewallInterface}.allowedTCPPorts = [ 443 ];
    };
  };
}
