{ config, lib, pkgs, ... }:

# services.keisi.rustfs: S3-compatible object storage on the box itself, for
# a dev server (keisi-home). Apps keep files outside their database (uploads,
# photo libraries) through the S3 API everywhere, so the code path production
# uses (R2, B2) is the one tested; on a dev server it ends here instead of in
# a cloud bucket, and the box holds no cloud storage key at all
# (keisi-handbook docs/plans/agent-safe-environments-execution.md, "Later
# decisions", 2026-12-08: file storage).
#
#   apps, browsers, phones ──https://s3.<wildcardDomain>──► Caddy ──► RustFS on 127.0.0.1:<port>
#
# Presigned links and the short-lived credentials RustFS's STS hands out
# (AssumeRole; Bresson gives each account its own) name that public address,
# so a phone on the tailnet can upload and download directly. The app itself
# uses the same address.
#
#   services.keisi.rustfs = {
#     enable = true;
#     apps.bresson = { };                                # bucket "bresson", S3_* variables
#     apps.citadel = {                                   # another app's names for the same five things
#       envNames = { endpoint = "R2_ENDPOINT"; bucket = "R2_BUCKET";
#                    accessKey = "R2_ACCESS_KEY_ID"; secretKey = "R2_SECRET_ACCESS_KEY"; region = null; };
#     };
#   };
#
# Credentials: RustFS's root key pair is made on the box at its first start
# (/var/lib/keisi-rustfs/root-*-key, 0600, its own user) and is never in a
# repository or a sops file. For each app in `apps`, keisi-rustfs-apps makes
# its bucket and writes /run/keisi-rustfs/<app>.env (0400 root) with the
# endpoint, region, bucket and that key pair; app@<app> loads it after its
# own /etc/apps/<app>.env, so these five values win over the same names
# there. Every app gets the root pair: on a box where every app runs as the
# shared `apps` user, each can already read the others' data, so per-app
# keys would add a step and no separation. Give each app a user and a
# bucket-scoped key of its own when apps get users of their own (before any
# production use; this module is for dev servers).

let
  inherit (lib) mkOption mkEnableOption mkIf types concatStringsSep mapAttrsToList optionalString;
  keisi = config.services.keisi;
  cfg = keisi.rustfs;

  stateDir = "/var/lib/keisi-rustfs";
  envDir = "/run/keisi-rustfs";
  endpoint = "https://${cfg.subdomain}.${keisi.wildcardDomain}";
  local = "http://127.0.0.1:${toString cfg.port}";

  # Upstream's static musl build (RustFS is not in nixpkgs). Same version as
  # keisi-infra's modules/bresson-dev-storage.nix (Forge) and Bresson's
  # scripts/s3-emulator.sh: change them together. To update:
  #   nix store prefetch-file https://github.com/rustfs/rustfs/releases/download/<v>/rustfs-linux-x86_64-musl-v<v>.zip
  defaultPackage = pkgs.stdenvNoCC.mkDerivation rec {
    pname = "rustfs";
    version = "1.0.4";
    src = pkgs.fetchurl {
      url = "https://github.com/rustfs/rustfs/releases/download/${version}/rustfs-linux-x86_64-musl-v${version}.zip";
      hash = "sha256-SSStS2mbn1mUMFHv7a4tHrbUysUDobA4TEsl98LDG1w=";
    };
    nativeBuildInputs = [ pkgs.unzip ];
    unpackPhase = "unzip -q $src";
    installPhase = "install -Dm755 rustfs $out/bin/rustfs";
    dontStrip = true; # a static binary from upstream: leave it byte for byte
    meta = {
      description = "RustFS, an S3-compatible object store (upstream static build)";
      homepage = "https://github.com/rustfs/rustfs";
      platforms = [ "x86_64-linux" ];
      sourceProvenance = [ lib.sourceTypes.binaryNativeCode ];
    };
  };

  # The root key pair, made once. Runs as the service user, so the files are
  # its own and 0600; RustFS reads them itself.
  makeKeys = pkgs.writeShellScript "keisi-rustfs-keys" ''
    set -eu
    umask 077
    mkdir -p ${stateDir}/data
    if ! [ -s ${stateDir}/root-access-key ] || ! [ -s ${stateDir}/root-secret-key ]; then
      ${pkgs.coreutils}/bin/head -c 64 /dev/urandom | ${pkgs.coreutils}/bin/base32 -w0 | ${pkgs.coreutils}/bin/tr -dc 'A-Z0-9' | ${pkgs.coreutils}/bin/head -c 20 > ${stateDir}/root-access-key.new
      ${pkgs.coreutils}/bin/head -c 64 /dev/urandom | ${pkgs.coreutils}/bin/base64 -w0 | ${pkgs.coreutils}/bin/tr -dc 'A-Za-z0-9' | ${pkgs.coreutils}/bin/head -c 40 > ${stateDir}/root-secret-key.new
      mv ${stateDir}/root-secret-key.new ${stateDir}/root-secret-key
      mv ${stateDir}/root-access-key.new ${stateDir}/root-access-key
    fi
  '';

  envLines = app: a:
    let n = a.envNames; in
    concatStringsSep "\n" (lib.filter (l: l != "") [
      (optionalString (n.endpoint != null) "${n.endpoint}=${endpoint}")
      (optionalString (n.region != null) "${n.region}=${cfg.region}")
      (optionalString (n.bucket != null) "${n.bucket}=${a.bucket}")
      "${n.accessKey}=$access"
      "${n.secretKey}=$secret"
    ]);

  # Each app's bucket (PUT is idempotent for its owner: 200 or 409) and env
  # file. Root reads the root pair; the env files are root's, 0400, read by
  # systemd before it starts the app as `apps`.
  provision = pkgs.writeShellScript "keisi-rustfs-apps" ''
    set -eu
    umask 077
    access="$(cat ${stateDir}/root-access-key)"
    secret="$(cat ${stateDir}/root-secret-key)"
    bucket() {
      for _ in $(seq 1 60); do
        code="$(${pkgs.curl}/bin/curl -s -o /dev/null -w '%{http_code}' -X PUT \
          --aws-sigv4 "aws:amz:${cfg.region}:s3" --user "$access:$secret" \
          "${local}/$1" || true)"
        case "$code" in 200|409) return 0 ;; esac
        sleep 1
      done
      echo "keisi-rustfs-apps: the bucket $1 could not be created (last answer: $code)" >&2
      return 1
    }
    mkdir -p ${envDir}
    ${concatStringsSep "\n" (mapAttrsToList (app: a: ''
      bucket ${lib.escapeShellArg a.bucket}
      cat > ${envDir}/${app}.env.new <<EOF
      ${envLines app a}
      EOF
      chmod 0400 ${envDir}/${app}.env.new
      mv -f ${envDir}/${app}.env.new ${envDir}/${app}.env
    '') cfg.apps)}
  '';

  envNamesType = types.submodule {
    options = {
      endpoint = mkOption { type = types.nullOr types.str; default = "S3_ENDPOINT"; description = "Variable for the endpoint (https://<subdomain>.<wildcardDomain>); null leaves it out."; };
      region = mkOption { type = types.nullOr types.str; default = "S3_REGION"; description = "Variable for the region; null leaves it out."; };
      bucket = mkOption { type = types.nullOr types.str; default = "S3_BUCKET"; description = "Variable for the bucket name; null leaves it out."; };
      accessKey = mkOption { type = types.str; default = "S3_ACCESS_KEY_ID"; description = "Variable for the access key id."; };
      secretKey = mkOption { type = types.str; default = "S3_SECRET_ACCESS_KEY"; description = "Variable for the secret access key."; };
    };
  };
in
{
  options.services.keisi.rustfs = {
    enable = mkEnableOption "RustFS object storage at https://<subdomain>.<wildcardDomain>, for a dev server";

    package = mkOption {
      type = types.package;
      default = defaultPackage;
      defaultText = lib.literalMD "upstream's static RustFS 1.0.4 (x86_64-linux)";
      description = "The RustFS package.";
    };

    port = mkOption {
      type = types.port;
      default = 9000;
      description = "RustFS listens on 127.0.0.1 on this port; only Caddy (and the box) reaches it.";
    };

    subdomain = mkOption {
      type = types.str;
      default = "s3";
      description = "RustFS is served at https://<subdomain>.<wildcardDomain>, through the wildcard vhost.";
    };

    region = mkOption {
      type = types.str;
      default = "us-east-1";
      description = "The region RustFS answers for (SigV4 signs it).";
    };

    restrictedClientsMayReach = mkOption {
      type = types.bool;
      default = true;
      description = ''
        Whether services.keisi.restrictedClients (Forge, on keisi-home) may
        reach the storage name. On by default: what they may open there is
        decided by S3 credentials and presigned links, which only the apps
        they may already reach hand out, and an app's pages show its images
        through such links.
      '';
    };

    apps = mkOption {
      type = types.attrsOf (types.submodule ({ name, ... }: {
        options = {
          bucket = mkOption {
            type = types.str;
            default = name;
            description = "The app's bucket, made at boot if missing.";
          };
          envNames = mkOption {
            type = envNamesType;
            default = { };
            description = "The variable names the app reads the endpoint, region, bucket and key pair from.";
          };
        };
      }));
      default = { };
      example = lib.literalExpression ''{ bresson = { }; }'';
      description = ''
        Apps (in services.keisi.apps) that use this storage. Each gets its
        bucket and /run/keisi-rustfs/<app>.env, which app@<app> loads.
      '';
    };
  };

  config = mkIf (keisi.enable && cfg.enable) (lib.mkMerge [{
    assertions = [
      {
        assertion = keisi.wildcardDomain != null;
        message = "services.keisi.rustfs is served under services.keisi.wildcardDomain; set it.";
      }
      {
        assertion = lib.all (app: builtins.elem app keisi.apps) (builtins.attrNames cfg.apps);
        message = "services.keisi.rustfs.apps must be apps in services.keisi.apps.";
      }
      {
        assertion = !(builtins.elem cfg.subdomain keisi.apps) && !(keisi.listeners ? ${cfg.subdomain})
          && !(keisi.mailpit.enable && cfg.subdomain == keisi.mailpit.uiHost);
        message = "services.keisi.rustfs.subdomain must not be an app's, a listener's or Mailpit's name.";
      }
      {
        assertion = lib.all (b: builtins.match "[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]" b != null)
          (mapAttrsToList (_: a: a.bucket) cfg.apps);
        message = "services.keisi.rustfs.apps: bucket names are 3 to 63 lowercase letters, digits, '.' and '-'.";
      }
    ];

    users.users.keisi-rustfs = { isSystemUser = true; group = "keisi-rustfs"; };
    users.groups.keisi-rustfs = { };

    services.keisi.hostRoutes.${cfg.subdomain} = {
      upstream = "127.0.0.1:${toString cfg.port}";
      inherit (cfg) restrictedClientsMayReach;
    };

    systemd.services.keisi-rustfs = {
      description = "RustFS object storage on 127.0.0.1:${toString cfg.port} (${endpoint})";
      wantedBy = [ "multi-user.target" ];
      after = [ "network.target" ];
      environment = {
        # The web console is on by default, on every interface (:9001).
        RUSTFS_CONSOLE_ENABLE = "false";
      };
      serviceConfig = {
        User = "keisi-rustfs";
        Group = "keisi-rustfs";
        StateDirectory = "keisi-rustfs";
        StateDirectoryMode = "0700";
        UMask = "0077";
        ExecStartPre = makeKeys;
        ExecStart = lib.escapeShellArgs [
          "${cfg.package}/bin/rustfs" "server"
          "--address" "127.0.0.1:${toString cfg.port}"
          "--access-key-file" "${stateDir}/root-access-key"
          "--secret-key-file" "${stateDir}/root-secret-key"
          "--region" cfg.region
          "${stateDir}/data"
        ];
        Restart = "on-failure";
        RestartSec = 5;
        LimitNOFILE = 1048576;

        NoNewPrivileges = true;
        PrivateTmp = true;
        PrivateDevices = true;
        ProtectSystem = "strict";
        ProtectHome = true;
        CapabilityBoundingSet = "";
        RestrictAddressFamilies = [ "AF_INET" "AF_INET6" "AF_UNIX" ];
        SystemCallFilter = [ "@system-service" ];
        LockPersonality = true;
        RestrictNamespaces = true;
        ProtectKernelTunables = true;
        ProtectKernelModules = true;
        ProtectControlGroups = true;
      };
    };

    # Buckets and env files. Again at every boot: /run is empty then.
    systemd.services.keisi-rustfs-apps = mkIf (cfg.apps != { }) {
      description = "RustFS buckets and env files for ${concatStringsSep ", " (builtins.attrNames cfg.apps)}";
      wantedBy = [ "multi-user.target" ];
      after = [ "keisi-rustfs.service" ];
      requires = [ "keisi-rustfs.service" ];
      path = [ pkgs.coreutils ];
      # A new app in the list, or a changed name, runs it again on switch.
      restartTriggers = [ provision ];
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
        ExecStart = provision;
      };
    };

  }
  {
    # A drop-in for each of these apps' instances only (app@<app>.service.d):
    # every other app@ instance is left exactly as the template makes it.
    systemd.services = lib.mapAttrs' (app: _: lib.nameValuePair "app@${app}" {
      overrideStrategy = "asDropin";
      after = [ "keisi-rustfs-apps.service" ];
      wants = [ "keisi-rustfs-apps.service" ];
      serviceConfig.EnvironmentFile = [ "${envDir}/${app}.env" ];
    }) cfg.apps;
  }]);
}
