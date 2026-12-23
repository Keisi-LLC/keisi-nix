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
# Credentials. RustFS's root key pair is made on the box at its first start
# (/var/lib/keisi-rustfs/root-*-key, 0600, its own user), is never in a
# repository or a sops file, and is used by keisi-rustfs-apps alone: no app
# gets it. For each app in `apps`, keisi-rustfs-apps makes
#
#   - its bucket;
#   - a RustFS user, keisi-app-<app>, whose policy (keisi-app-<app>) allows
#     the object calls the apps make on that bucket and nothing else: no
#     bucket settings (policy, CORS, deletion), no other bucket, no new
#     bucket, no admin API. Its secret is made once and kept in
#     /var/lib/keisi-rustfs-apps/<app>.secret (root, 0600);
#   - /run/keisi-rustfs/<app>.env (root, 0400): endpoint, region, bucket and
#     that user's key pair. app@<app> loads it after its own
#     /etc/apps/<app>.env, so these values win over the same names there.
#
# The user is also the app's STS parent: temporary credentials from
# AssumeRole are that user's policy narrowed by the session policy, so they
# reach the app's bucket at most, even when the app sends no session policy.
# That is the ceiling on credentials that leave the box (presigned links,
# per-account keys handed to phones; Forge may reach s3.<domain>).
#
# Each env file is root's, 0400, in a directory that is root's, 0700
# (made under umask 077); systemd reads it, as root, when app@<app> starts.
# No app opens it. What an app could still read is the environment systemd
# handed another app's process, /proc/<pid>/environ: with the shared `apps`
# user every app can read every other app's keys there, so on the box this
# is not separation between apps. With services.keisi.perAppUsers it is:
# each app runs as its own user, which cannot read another uid's environ,
# and with ProtectProc=invisible does not even see its processes.
#
# An app dropped from `apps` loses its env file and its user is disabled at
# the next run (switch or boot); its bucket and data stay.

let
  inherit (lib) mkOption mkEnableOption mkIf types concatStringsSep mapAttrsToList optionalString escapeShellArg;
  keisi = config.services.keisi;
  cfg = keisi.rustfs;

  stateDir = "/var/lib/keisi-rustfs";
  secretsDir = "/var/lib/keisi-rustfs-apps";
  envDir = "/run/keisi-rustfs";
  userOf = app: "keisi-app-${app}";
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

  # `gen <file> <length> <characters>`: a random string of exactly that
  # length into <file>.new, checked, then moved into place. Plenty of input
  # (base64 of 256 bytes keeps about 330 letters and digits).
  genFn = ''
    gen() {
      ${pkgs.coreutils}/bin/head -c 256 /dev/urandom | ${pkgs.coreutils}/bin/base64 -w0 \
        | ${pkgs.coreutils}/bin/tr -dc "$3" | ${pkgs.coreutils}/bin/head -c "$2" > "$1.new"
      if [ "$(${pkgs.coreutils}/bin/wc -c < "$1.new")" -ne "$2" ]; then
        echo "$1: could not make a $2-character key" >&2
        rm -f "$1.new"
        return 1
      fi
      mv -f "$1.new" "$1"
    }
  '';

  # The root key pair, made once. Runs as the service user, so the files are
  # its own and 0600; RustFS reads them itself.
  makeKeys = pkgs.writeShellScript "keisi-rustfs-keys" ''
    set -eu
    umask 077
    ${genFn}
    mkdir -p ${stateDir}/data
    if ! [ -s ${stateDir}/root-access-key ] || ! [ -s ${stateDir}/root-secret-key ]; then
      gen ${stateDir}/root-secret-key 40 'A-Za-z0-9'
      gen ${stateDir}/root-access-key 20 'A-Z0-9'
    fi
  '';

  envLines = app: a:
    let n = a.envNames; in
    concatStringsSep "\n" (lib.filter (l: l != "") [
      (optionalString (n.endpoint != null) "${n.endpoint}=${endpoint}")
      (optionalString (n.region != null) "${n.region}=${cfg.region}")
      (optionalString (n.bucket != null) "${n.bucket}=${a.bucket}")
      "${n.accessKey}=${userOf app}"
      "${n.secretKey}=$app_secret"
    ]);

  # The app's policy: its bucket and what is in it, nothing else. The
  # actions are listed rather than s3:*, which would let the app's key set a
  # bucket policy (opening its bucket to anyone), or delete the bucket.
  # HeadObject is GetObject, HeadBucket is ListBucket, DeleteObjects is
  # DeleteObject, and making, filling and completing a multipart upload is
  # PutObject.
  policyFile = app: a: pkgs.writeText "keisi-app-${app}-policy.json" (builtins.toJSON {
    Version = "2012-10-17";
    Statement = [
      {
        Effect = "Allow";
        Action = [ "s3:ListBucket" "s3:GetBucketLocation" "s3:ListBucketMultipartUploads" ];
        Resource = [ "arn:aws:s3:::${a.bucket}" ];
      }
      {
        Effect = "Allow";
        Action = [ "s3:GetObject" "s3:PutObject" "s3:DeleteObject" "s3:AbortMultipartUpload" "s3:ListMultipartUploadParts" ];
        Resource = [ "arn:aws:s3:::${a.bucket}/*" ];
      }
    ];
  });

  # The bucket's CORS rule, for browser uploads from the app's own pages.
  corsFile = app: a: pkgs.writeText "keisi-app-${app}-cors.xml" (
    "<CORSConfiguration><CORSRule>"
    + concatStringsSep "" (map (o: "<AllowedOrigin>${o}</AllowedOrigin>") a.corsOrigins)
    + "<AllowedMethod>GET</AllowedMethod><AllowedMethod>HEAD</AllowedMethod><AllowedMethod>PUT</AllowedMethod>"
    + "<AllowedHeader>*</AllowedHeader><ExposeHeader>ETag</ExposeHeader><MaxAgeSeconds>3600</MaxAgeSeconds>"
    + "</CORSRule></CORSConfiguration>");

  # Each app's bucket, user, policy and env file. Every step is idempotent,
  # so it runs again on each switch and at every boot (/run is empty then).
  # Runs as root: it reads the root pair, which no app has. The root pair
  # reaches rc (RustFS's own client) through RC_HOST_local, in this
  # process's environment (root's alone), and app secrets go to curl's
  # stdin: neither is on a command line.
  wanted = builtins.attrNames cfg.apps;
  provision = pkgs.writeShellScript "keisi-rustfs-apps" ''
    set -eu -o pipefail
    umask 077
    PATH=${lib.makeBinPath [ pkgs.coreutils pkgs.curl pkgs.jq pkgs.rustfs-cli ]}
    ${genFn}

    RC_CONFIG_DIR="$(mktemp -d)"
    trap 'rm -rf "$RC_CONFIG_DIR"' EXIT
    HOME="$RC_CONFIG_DIR"
    export RC_CONFIG_DIR HOME
    root_access="$(cat ${stateDir}/root-access-key)"
    root_secret="$(cat ${stateDir}/root-secret-key)"
    RC_HOST_local="http://$root_access:$root_secret@127.0.0.1:${toString cfg.port}"
    export RC_HOST_local

    # `add_user <name> <secret>`: make the user, or set its secret. rc takes
    # a new user's secret as an argument, which any process on the box could
    # read, so this one call goes to RustFS's admin API with curl: the root
    # pair and the secret both come from the shell's own printf.
    add_user() {
      printf '{"secretKey":"%s","status":"enabled"}' "$2" |
        curl -sS --fail-with-body --max-time 30 -o /dev/null \
          -K <(printf 'user = "%s:%s"\n' "$root_access" "$root_secret") \
          --aws-sigv4 aws:amz:us-east-1:s3 -X PUT --data-binary @- \
          "${local}/rustfs/admin/v3/add-user?accessKey=$1"
    }

    # RustFS may still be starting (or restarting). Give it a minute, then
    # fail with a message: app@<app> wants this unit but does not require
    # it, so a RustFS that never comes up fails this unit, not every app
    # start that waits on it.
    ready= last=
    for _ in $(seq 1 60); do
      if last="$(rc admin user ls local 2>&1 >/dev/null)"; then ready=1; break; fi
      sleep 1
    done
    if [ -z "$ready" ]; then
      echo "keisi-rustfs-apps: RustFS on ${local} did not answer for 60 seconds; buckets, users and env files not made (last: $last)" >&2
      exit 1
    fi

    mkdir -p ${envDir}
    ${concatStringsSep "\n" (mapAttrsToList (app: a: ''
      # ${app}
      [ -s ${secretsDir}/${app}.secret ] || gen ${secretsDir}/${app}.secret 40 'A-Za-z0-9'
      app_secret="$(cat ${secretsDir}/${app}.secret)"
      rc -q bucket create --ignore-existing local/${escapeShellArg a.bucket} >/dev/null
      rc -q admin policy create local ${userOf app} ${policyFile app a} >/dev/null
      add_user ${userOf app} "$app_secret"
      rc -q admin user enable local ${userOf app} >/dev/null
      rc -q admin policy attach local ${userOf app} --user ${userOf app} >/dev/null
      rc admin user info local ${userOf app} --json | jq -e '.policies == ["${userOf app}"]' >/dev/null
      ${if a.corsOrigins != [ ]
        then "rc -q bucket cors set local/${escapeShellArg a.bucket} ${corsFile app a} >/dev/null"
        else "rc -q bucket cors remove local/${escapeShellArg a.bucket} >/dev/null # exits 0 when none is set"}
      cat > ${envDir}/${app}.env.new <<EOF
      ${envLines app a}
      EOF
      chmod 0400 ${envDir}/${app}.env.new
      mv -f ${envDir}/${app}.env.new ${envDir}/${app}.env
    '') cfg.apps)}

    # Apps no longer in the list: env file removed, user disabled.
    wanted=" ${concatStringsSep " " wanted} "
    for f in ${envDir}/*.env; do
      [ -e "$f" ] || continue
      app="$(basename "$f" .env)"
      case "$wanted" in *" $app "*) ;; *) rm -f "$f" ;; esac
    done
    rc admin user ls local --json | jq -r '.users[] | select(.status == "enabled") | .accessKey | select(startswith("keisi-app-"))' |
      while read -r user; do
        case "$wanted" in *" ''${user#keisi-app-} "*) ;; *) rc -q admin user disable local "$user" >/dev/null ;; esac
      done
  '';

  envName = types.strMatching "[A-Za-z_][A-Za-z0-9_]*";

  envNamesType = types.submodule {
    options = {
      endpoint = mkOption { type = types.nullOr envName; default = "S3_ENDPOINT"; description = "Variable for the endpoint (https://<subdomain>.<wildcardDomain>); null leaves it out."; };
      region = mkOption { type = types.nullOr envName; default = "S3_REGION"; description = "Variable for the region; null leaves it out."; };
      bucket = mkOption { type = types.nullOr envName; default = "S3_BUCKET"; description = "Variable for the bucket name; null leaves it out."; };
      accessKey = mkOption { type = envName; default = "S3_ACCESS_KEY_ID"; description = "Variable for the access key id."; };
      secretKey = mkOption { type = envName; default = "S3_SECRET_ACCESS_KEY"; description = "Variable for the secret access key."; };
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
      type = types.strMatching "[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?";
      default = "s3";
      description = "RustFS is served at https://<subdomain>.<wildcardDomain>, through the wildcard vhost. One DNS label, lowercase.";
    };

    region = mkOption {
      type = types.strMatching "[a-z0-9-]+";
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
          corsOrigins = mkOption {
            type = types.listOf (types.strMatching "https?://[A-Za-z0-9.-]+(:[0-9]+)?");
            default = [ ];
            example = [ "https://citadel.keisi.dev" ];
            description = ''
              Web origins whose pages may PUT to and GET from the bucket
              directly, as a browser upload with a presigned URL does. Set on
              the bucket at each switch; an empty list removes the bucket's
              CORS rule.
            '';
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
        bucket, a RustFS user limited to it, and /run/keisi-rustfs/<app>.env
        with that user's key pair, which app@<app> loads.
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
        # RustFS users are keisi-app-<app>; rc and the shell see the name bare.
        assertion = lib.all (app: builtins.match "[a-z0-9]([a-z0-9-]{0,48}[a-z0-9])?" app != null) wanted;
        message = "services.keisi.rustfs.apps: app names are up to 50 lowercase letters, digits and '-', not starting or ending with '-'.";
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
      {
        assertion = let bs = mapAttrsToList (_: a: a.bucket) cfg.apps; in lib.length (lib.unique bs) == lib.length bs;
        message = "services.keisi.rustfs.apps: each app needs its own bucket.";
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

    # Buckets, users and env files. Again at every boot: /run is empty then.
    # Even with no apps, so that dropping the last one removes its env file
    # and disables its user.
    systemd.services.keisi-rustfs-apps = {
      description = "RustFS buckets, users and env files${optionalString (cfg.apps != { }) " for ${concatStringsSep ", " wanted}"}";
      wantedBy = [ "multi-user.target" ];
      # Wants, not Requires: with Requires, each automatic restart of a
      # crash-looping RustFS would stop and requeue this unit mid-wait, so it
      # (and every app@ start waiting on it) would never finish. With Wants
      # it gives up after its minute and fails with its message.
      after = [ "keisi-rustfs.service" ];
      wants = [ "keisi-rustfs.service" ];
      # A new app in the list, or a changed name, runs it again on switch.
      restartTriggers = [ provision ];
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
        ExecStart = provision;
        StateDirectory = "keisi-rustfs-apps"; # the apps' secrets
        StateDirectoryMode = "0700";
        PrivateTmp = true;
        TimeoutStartSec = "5min"; # a backstop: the wait above is a minute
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
