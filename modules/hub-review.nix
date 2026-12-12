{ config, lib, pkgs, ... }:

# keisi-hub-review (services.keisi-hub.review): AI models' second opinion on
# a release, for keisi-hub (modules/hub.nix imports this file). Off unless
# `reviewers` names one.
#
#   keisi-hub ──unix socket──▶ keisi-hub-review        holds the AI providers' credentials, and nothing else
#    (deploy key,               │ own network namespace: loopback only
#     GitHub tokens)            │ 127.0.11.1:3128
#                               ▼
#                   keisi-hub-review-egress ──▶ api.anthropic.com / api.openai.com, and nowhere else
#
# Two users, so that neither can read the other's secrets: the hub reads
# untrusted repositories and holds the deploy key; the reviewer hands
# untrusted diffs to a model and holds keys that cost money. All the hub can
# do is ask (go/aireview/client).
#
# The network. The unit has a network namespace of its own with a loopback
# interface and nothing else: no address, route or DNS to the outside at
# all. In that namespace, systemd holds one listening socket
# (keisi-hub-review-egress.socket) whose other end is a small keisi-egress of
# its own in the host's network (go/egress, as for the apps): an allowlisting
# CONNECT proxy that checks the TLS server name and the address a name
# resolves to. Its allowlist is the API hosts of the configured kinds. On
# top, the cgroup's IP filter (IPAddressDeny=any) lets only the proxy's
# address through, and nothing can be bound. `keisi-egress probe` checks, as
# the service, that those filters are in force before it starts.
#
# The claude-code kind runs the unmodified `claude` program, once per
# question, with every tool off, in a Landlock sandbox that can read the Nix
# store and its own empty directory only (go/aireview/sandbox.go).

let
  inherit (lib) mkOption mkIf types;
  hub = config.services.keisi-hub;
  cfg = hub.review;
  test = cfg.internal;

  enabled = hub.enable && cfg.reviewers != [ ];
  claudeCode = lib.any (r: r.kind == "claude-code") cfg.reviewers;

  name = "keisi-hub-review";
  socket = "/run/${name}/http.sock";
  credDir = "/run/credentials/${name}.service";
  proxyAddress = "127.0.11.1"; # modules/egress.nix has 127.0.10.0/24
  proxyPort = 3128;

  # The only place where a kind becomes a host the machine connects to. The
  # URLs themselves are constants in go/aireview/transport.go.
  hostOf = {
    anthropic = "api.anthropic.com";
    openai = "api.openai.com";
    # All Claude Code needs with a setup-token and its other traffic off:
    # https://code.claude.com/docs/en/network-config
    claude-code = "api.anthropic.com";
  };
  allow =
    if test.testBaseURL != null then [ (lib.removePrefix "https://" test.testBaseURL) ]
    else lib.unique (map (r: hostOf.${r.kind}) cfg.reviewers);

  configFile = pkgs.writeText "${name}.json" (builtins.toJSON {
    reviewers = map (r: {
      inherit (r) id name kind;
      model = if r.model == null then "" else r.model;
      credentialFile = "${credDir}/${r.id}";
    }) cfg.reviewers;
    summarizer = if cfg.summarizer == null then "" else cfg.summarizer;
    proxy = "http://${proxyAddress}:${toString proxyPort}";
    stateDir = "/var/lib/${name}";
    runtimeDir = "/tmp"; # the unit's own
    claudeCode = if claudeCode then "${cfg.claudeCodePackage}/bin/claude" else "";
    inherit (cfg) dailyLimit inputLimit maxConcurrent timeoutSeconds;
    testBaseURL = if test.testBaseURL == null then "" else test.testBaseURL;
  });

  egressConfig = pkgs.writeText "${name}-egress.json" (builtins.toJSON {
    inherit proxyPort;
    maxConnsPerApp = 64;
    handshakeTimeoutSeconds = 10;
    dialTimeoutSeconds = 10;
    # A model may think for minutes without a byte on the line.
    idleTimeoutSeconds = cfg.timeoutSeconds + 60;
    apps = [{
      inherit name allow;
      address = proxyAddress;
      mode = "enforce";
      privateNetworks = test.testPrivateNetworks;
      forwards = [ ];
    }];
  });

  # The hardening both units share: modules/hub.nix' list.
  hardening = {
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
    RestrictNamespaces = true;
    RestrictRealtime = true;
    RestrictSUIDSGID = true;
    LockPersonality = true;
    MemoryDenyWriteExecute = true;
    RemoveIPC = true;
    SystemCallArchitectures = "native";
    SystemCallErrorNumber = "EPERM";
    DevicePolicy = "closed";
    UMask = "0077";
  };

  idRe = "[a-z][a-z0-9-]{0,31}";
  reviewerName = types.strMatching "[A-Za-z0-9][A-Za-z0-9 ._-]{0,31}";
  unique = l: lib.length (lib.unique l) == lib.length l;
in
{
  options.services.keisi-hub.review = {
    reviewers = mkOption {
      type = types.listOf (types.submodule {
        options = {
          id = mkOption {
            type = types.strMatching idRe;
            example = "claude";
            description = "The reviewer's name in the hub's records. Keep it when the model changes.";
          };
          name = mkOption {
            type = reviewerName;
            example = "Claude";
            description = "What the hub's pages call it.";
          };
          kind = mkOption {
            type = types.enum [ "anthropic" "openai" "claude-code" ];
            description = ''
              `anthropic`: the Claude API, with an API key. `openai`: the
              OpenAI API, with an API key. `claude-code`: the unmodified
              Claude Code program with your own Claude subscription, through
              a token from `claude setup-token` (valid for a year). It is
              unfree: allow `claude-code` in nixpkgs.config.
            '';
          };
          model = mkOption {
            type = types.nullOr (types.strMatching "[A-Za-z0-9][A-Za-z0-9._:-]{0,99}([[]1m[]])?");
            default = null;
            example = "claude-opus-5-5";
            description = ''
              The provider's model id. null: the provider's recommended
              model, as named in go/aireview/config.go (claude-opus-5-5 and
              gpt-6.3-astra). It must take structured output and the
              provider's current reasoning settings, as their recent models do.
            '';
          };
          credentialFile = mkOption {
            type = types.str;
            example = lib.literalExpression ''config.sops.secrets."keisi-hub-review/anthropic".path'';
            description = ''
              A file holding the API key or token, one line. Given to this
              service alone, as a systemd credential; the hub cannot read
              it, and it is never in the Nix store. Give the key a spending
              limit at the provider.
            '';
          };
        };
      });
      default = [ ];
      example = lib.literalExpression ''
        [
          { id = "claude"; name = "Claude"; kind = "anthropic"; credentialFile = config.sops.secrets."keisi-hub-review/anthropic".path; }
          { id = "gpt"; name = "GPT"; kind = "openai"; credentialFile = config.sops.secrets."keisi-hub-review/openai".path; }
        ]
      '';
      description = ''
        The AI models the hub can ask about a release (at most 8). Empty:
        there is no keisi-hub-review at all. The diff and the changed files
        of a release are sent to the providers named here.
      '';
    };

    expected = mkOption {
      type = types.listOf reviewerName;
      default = [ ];
      example = [ "Claude" "GPT" ];
      description = ''
        The names of the reviewers every review should have (at most 8). One
        that is not in `reviewers`, because its key was never set up, is
        listed on the hub's pages all the same, "Not reviewed: no key set
        up", and counts as a missing review. Empty: only the reviewers that
        are set up are listed.
      '';
    };

    summarizer = mkOption {
      type = types.nullOr types.str;
      default = null;
      example = "claude";
      description = "The id of the reviewer that also writes the plain-language summaries. null: none.";
    };

    dailyLimit = mkOption {
      type = types.ints.between 1 10000;
      default = 60;
      description = ''
        How many questions may be asked per day (UTC), summaries included,
        whoever is asked. Counted on disk, when a run starts.
      '';
    };

    inputLimit = mkOption {
      type = types.ints.between 1000 3000000;
      default = 400000;
      description = ''
        The largest diff plus changed files, in bytes (three to four bytes
        are about one token). A larger release is not reviewed, and the hub
        says so; it is never cut to fit.
      '';
    };

    maxConcurrent = mkOption {
      type = types.ints.between 1 16;
      default = 2;
      description = "How many questions are asked at once; more wait.";
    };

    timeoutSeconds = mkOption {
      type = types.ints.between 60 1800;
      default = 900;
      description = "How long one question may take, waiting included.";
    };

    package = mkOption {
      type = types.package;
      default = pkgs.callPackage ../pkgs/keisi-hub-review.nix { };
      defaultText = lib.literalExpression "keisi-nix's pkgs/keisi-hub-review.nix";
      description = "The keisi-hub-review package.";
    };

    egressPackage = mkOption {
      type = types.package;
      default = pkgs.callPackage ../pkgs/keisi-egress.nix { };
      defaultText = lib.literalExpression "keisi-nix's pkgs/keisi-egress.nix";
      description = "The keisi-egress package, for the way out.";
    };

    claudeCodePackage = mkOption {
      type = types.package;
      default = pkgs.claude-code;
      defaultText = lib.literalExpression "pkgs.claude-code";
      description = "Claude Code. Used, and evaluated, only with a reviewer of kind claude-code.";
    };

    socket = mkOption {
      type = types.nullOr types.str;
      default = if enabled then socket else null;
      defaultText = lib.literalExpression ''"/run/keisi-hub-review/http.sock", or null without reviewers'';
      readOnly = true;
      description = "The service's unix socket, which only the keisi-hub user can open. null: no reviewers.";
    };

    # FOR TESTS ONLY. Nothing in production sets these; their names say so.
    internal = {
      testBaseURL = mkOption {
        type = types.nullOr (types.strMatching "https://[a-z0-9.-]+(:[0-9]+)?");
        default = null;
        internal = true;
        description = ''
          TEST ONLY (tests/keisi-hub-review.nix): stands in for every
          provider. Still https, verified against the system's trust store.
          keisi-hub-review logs a warning at start when it is set.
        '';
      };
      testPrivateNetworks = mkOption {
        type = types.listOf types.str;
        default = [ ];
        internal = true;
        description = "TEST ONLY: networks that are not public which the way out may reach (a VM test's).";
      };
    };
  };

  config = mkIf enabled {
    assertions = [
      {
        assertion = lib.length cfg.reviewers <= 8 && unique (map (r: r.id) cfg.reviewers) && unique (map (r: r.name) cfg.reviewers);
        message = "services.keisi-hub.review.reviewers: at most 8, each with its own id and name.";
      }
      {
        assertion = cfg.summarizer == null || lib.any (r: r.id == cfg.summarizer) cfg.reviewers;
        message = "services.keisi-hub.review.summarizer must be the id of one of the reviewers.";
      }
      {
        assertion = lib.all (r: lib.hasPrefix "/" r.credentialFile && !lib.hasPrefix builtins.storeDir r.credentialFile
          && !lib.hasInfix ":" r.credentialFile) cfg.reviewers;
        message = "services.keisi-hub.review.reviewers.*.credentialFile must be an absolute path outside the Nix store, which everyone can read.";
      }
      {
        assertion = lib.all (r: r.kind == "claude-code" || r.model == null || !lib.hasSuffix "]" r.model) cfg.reviewers;
        message = "services.keisi-hub.review.reviewers.*.model: only claude-code takes a [1m] model.";
      }
      {
        # The flags and variables that turn everything off were checked
        # against this version (go/aireview/claudecode.go).
        assertion = !claudeCode || lib.versionAtLeast (lib.getVersion cfg.claudeCodePackage) "2.1.223";
        message = "services.keisi-hub.review: kind claude-code needs Claude Code 2.1.223 or later.";
      }
    ];

    warnings = lib.optional (test.testBaseURL != null || test.testPrivateNetworks != [ ])
      "services.keisi-hub.review.internal is set (TEST ONLY): the AI reviews are not the providers'. Never set it on a real hub.";

    users.users.${name} = {
      isSystemUser = true;
      group = name;
      home = "/var/empty";
      description = "keisi-hub-review";
    };
    users.groups.${name} = { };

    # ── The way in: for the hub's user only ─────────────────────────────
    # Its user, not its group: Caddy is in that.
    systemd.sockets.${name} = {
      description = "keisi-hub-review's socket, for keisi-hub";
      wantedBy = [ "sockets.target" ];
      listenStreams = [ socket ];
      socketConfig = {
        SocketUser = "keisi-hub";
        SocketGroup = "keisi-hub";
        SocketMode = "0600";
        ExecStartPre = "${pkgs.coreutils}/bin/install -d -m 0700 -o keisi-hub -g keisi-hub ${dirOf socket}";
        RemoveOnStop = true;
      };
    };

    # ── The way out ─────────────────────────────────────────────────────
    systemd.sockets."${name}-egress" = {
      description = "keisi-hub-review's way out, in its network namespace";
      wantedBy = [ "sockets.target" ];
      listenStreams = [ "${proxyAddress}:${toString proxyPort}" ];
      # The listening socket is made in a namespace of its own, which the
      # service joins (JoinsNamespaceOf).
      socketConfig.PrivateNetwork = true;
    };

    systemd.services."${name}-egress" = {
      description = "keisi-hub-review's way out: a proxy to the AI providers' API hosts only";
      requires = [ "${name}-egress.socket" ];
      wants = [ "network-online.target" ];
      after = [ "${name}-egress.socket" "network-online.target" "nss-lookup.target" ];
      serviceConfig = hardening // {
        Type = "notify";
        NotifyAccess = "main";
        ExecStart = "${cfg.egressPackage}/bin/keisi-egress ${egressConfig}";
        Restart = "always";
        RestartSec = 1;
        DynamicUser = true;
        LimitNOFILE = 1024;
        MemoryMax = "128M";
        Environment = [ "GOMEMLIMIT=96MiB" ];
        TasksMax = 64;
        # AF_UNIX for sd_notify only.
        RestrictAddressFamilies = [ "AF_INET" "AF_INET6" "AF_UNIX" ];
        SystemCallFilter = [ "@system-service" "~@privileged" "~@resources" ];
      };
    };

    # ── The service ─────────────────────────────────────────────────────
    systemd.services.${name} = {
      description = "keisi-hub-review: AI models' second opinion on a release";
      wantedBy = [ "multi-user.target" ];
      requires = [ "${name}.socket" "${name}-egress.socket" ];
      wants = [ "${name}-egress.service" ];
      after = [ "${name}.socket" "${name}-egress.socket" "${name}-egress.service" ];
      unitConfig.JoinsNamespaceOf = [ "${name}-egress.socket" ];
      serviceConfig = hardening // {
        Type = "exec";
        # Fail closed: the network filters must be in force.
        ExecStartPre = "${cfg.egressPackage}/bin/keisi-egress probe enforce ${name} ${proxyAddress} ${toString proxyPort}";
        ExecStart = "${cfg.package}/bin/keisi-hub-review ${configFile}";
        User = name;
        Group = name;
        StateDirectory = name;
        StateDirectoryMode = "0700";
        LoadCredential = map (r: "${r.id}:${r.credentialFile}") cfg.reviewers;
        Restart = "on-failure";
        RestartSec = 5;
        TimeoutStopSec = 20;

        # A tmpfs of its own (Claude Code's homes). Plain PrivateTmp would be
        # shared through JoinsNamespaceOf, with a socket unit that has none.
        PrivateTmp = "disconnected";

        PrivateNetwork = true;
        IPAddressDeny = "any";
        IPAddressAllow = "${proxyAddress}/32";
        SocketBindDeny = "any";
        RestrictAddressFamilies = [ "AF_UNIX" "AF_INET" "AF_INET6" ];
        # No daemon's socket in sight that would fetch something for it, or
        # tell it anything (nscd, D-Bus, nix-daemon, the hub's own).
        TemporaryFileSystem = [ "/run:ro" "/nix/var:ro" ];
        PrivatePIDs = true;
        NoExecPaths = [ "/" ];
        ExecPaths = [ builtins.storeDir ];

        # A run holds a few copies of its input (inputLimit); each Claude
        # Code process takes several hundred MiB. A cap, not a reservation.
        MemoryMax = if claudeCode then "${toString (1 + cfg.maxConcurrent)}G" else "1G";
        Environment = [ "GOMEMLIMIT=768MiB" ];
        TasksMax = if claudeCode then 64 + 128 * cfg.maxConcurrent else 64;
        # Claude Code's JavaScript engine writes machine code at run time.
        MemoryDenyWriteExecute = !claudeCode;
        SystemCallFilter = [ "@system-service" "~@privileged" ]
          ++ lib.optional claudeCode "landlock_create_ruleset landlock_add_rule landlock_restrict_self";
      };
    };
  };
}
