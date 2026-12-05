{ config, lib, pkgs, ... }:

# services.keisi.mailpit — every app on the box sends mail to Mailpit, and
# Mailpit decides what leaves.
#
#   apps ──SMTP──► 127.0.0.1:1025 (Mailpit, loopback only)
#                    │ every message is kept in the inbox (the web UI)
#                    ├─ recipients matching the allowlist: relayed at once
#                    └─ everything else: held until released in the UI
#   web UI: 127.0.0.1:8025, reached only through Caddy at
#           https://<uiHost>.<services.keisi.wildcardDomain> (apps.nix)
#
# Everything about the relay comes from ONE file, relayEnvironmentFile: the
# relay host and its credential, and the allowlist. It is an environment file
# (KEY=value lines) read by systemd as root before Mailpit starts, so a
# root-only 0400 sops secret works and nothing else on the box can read it.
# The allowlist is in there rather than in Nix because it holds personal
# addresses, and `smtp-relay-matching` is not a key of Mailpit's YAML relay
# file (--smtp-relay-config), only a flag or MP_SMTP_RELAY_MATCHING; one env
# file keeps the credential and the allowlist together.
#
# The variables (Mailpit 1.30.7 in keisi-infra's nixpkgs pin, unchanged in
# 1.34; cmd/root.go initConfigFromEnv):
#
#   MP_SMTP_RELAY_HOST=smtp.resend.com         # or email-smtp.<region>.amazonaws.com
#   MP_SMTP_RELAY_PORT=587
#   MP_SMTP_RELAY_STARTTLS=true                # or MP_SMTP_RELAY_TLS=true on 465
#   MP_SMTP_RELAY_AUTH=plain
#   MP_SMTP_RELAY_USERNAME=resend              # SES: the SMTP user name
#   MP_SMTP_RELAY_PASSWORD=<send-only key>     # SES: the SMTP password
#   MP_SMTP_RELAY_OVERRIDE_FROM=staging@example.com   # optional: a From your relay accepts
#   MP_SMTP_RELAY_MATCHING='^(you@example\.com|.*@test\.example\.com)$'
#
# QUOTE the regex in single quotes. systemd reads this file
# (EnvironmentFile) and drops the backslashes from unquoted values, so
# `you@example\.com` unquoted arrives as `you@example.com`, whose dot
# matches any character, and `you\+test@...` loses its `\+`.
#
# MP_SMTP_RELAY_MATCHING is a Go regular expression matched against each
# envelope recipient on its own. A message is relayed to the recipients that
# match and to no one else (internal/smtpd/relay.go autoRelayMessage); the
# rest stay in the UI for a manual release (POST /api/v1/message/{id}/release,
# the Release button). Anchor it (^...$) and escape the dots: an unanchored
# `you@example.com` also matches `you@example.com.attacker.test`. Unset or
# empty: nothing is relayed on its own; everything waits for a release.
# Optionally MP_SMTP_RELAY_ALLOWED_RECIPIENTS (a regex) limits who a manual
# release may go to (release only), and MP_SMTP_RELAY_BLOCKED_RECIPIENTS who
# mail never goes to (release and the automatic relay).
#
# Without MP_SMTP_RELAY_HOST there is no relay at all: Mailpit keeps
# everything and the Release button is gone.
#
# Before Mailpit starts, a check refuses any MP_ variable in that file other
# than MP_SMTP_RELAY_*, and MP_SMTP_RELAY_ALL (relay everything) outright, so
# a mistake in the secret cannot turn the allowlist off, forward every
# message somewhere (MP_SMTP_FORWARD_*) or move a listener off loopback.
#
# SMTP accepts any credentials, or none, so apps that insist on SMTP
# AUTH (Citadel's smtp mode wants a user name and password) work unchanged;
# the listener is loopback-only, so anything on the box can send to it
# either way.

let
  inherit (lib) mkOption mkEnableOption mkIf types;
  cfg = config.services.keisi.mailpit;

  # Refuse anything in the relay env file that is not relay configuration.
  envGuard = pkgs.writeShellScript "keisi-mailpit-env-guard" ''
    set -eu
    bad=""
    for name in $(${pkgs.coreutils}/bin/env | ${pkgs.gnused}/bin/sed -n 's/^\(MP_[A-Za-z0-9_]*\)=.*/\1/p'); do
      case $name in
        MP_SMTP_RELAY_ALL) bad="$bad $name" ;;
        MP_SMTP_RELAY_*) ;;
        *) bad="$bad $name" ;;
      esac
    done
    if [ -n "$bad" ]; then
      echo "keisi-mailpit: refusing to start: the relay environment file may set only MP_SMTP_RELAY_* (not MP_SMTP_RELAY_ALL); found:$bad" >&2
      exit 1
    fi
  '';
in
{
  options.services.keisi.mailpit = {
    enable = mkEnableOption "Mailpit: loopback SMTP for every app, allowlisted auto-relay, manual release for the rest";

    smtpPort = mkOption {
      type = types.port;
      default = 1025;
      description = "SMTP port on 127.0.0.1. Apps send here (no TLS; any credentials or none).";
    };

    uiPort = mkOption {
      type = types.port;
      default = 8025;
      description = "Web UI and API port on 127.0.0.1. Reached from outside only through Caddy.";
    };

    uiHost = mkOption {
      type = types.str;
      default = "mail";
      description = ''
        The web UI's name under services.keisi.wildcardDomain:
        `<uiHost>.<wildcardDomain>`, served by the wildcard vhost (so by its
        wildcard certificate). Must not be an app name.
      '';
    };

    relayEnvironmentFile = mkOption {
      type = types.nullOr types.str;
      default = null;
      example = "/run/secrets/mailpit-relay";
      description = ''
        Environment file with the relay settings and the auto-relay
        allowlist (MP_SMTP_RELAY_* only; see the comment at the top of
        modules/mailpit.nix for the format). Read by systemd as root, so it
        can be a root-only 0400 file. Null: no relay; Mailpit keeps
        everything and nothing can be released.
      '';
    };

    maxMessages = mkOption {
      type = types.ints.unsigned;
      default = 5000;
      description = "Messages kept; older ones are deleted. 0 keeps everything.";
    };
  };

  config = mkIf cfg.enable {
    assertions = [{
      assertion = !(builtins.elem cfg.uiHost config.services.keisi.apps);
      message = "services.keisi.mailpit.uiHost (${cfg.uiHost}) is also an app name; pick another name for the Mailpit UI.";
    }];

    # The nixpkgs module: one unit, mailpit-keisi, DynamicUser, state in
    # /var/lib/mailpit. Each attribute is a command-line flag; flags win over
    # MP_ environment variables, so the relay file cannot move the listeners.
    services.mailpit.instances.keisi = {
      database = "mailpit.db"; # kept across restarts: held mail survives a reboot
      max = cfg.maxMessages;
      listen = "127.0.0.1:${toString cfg.uiPort}";
      smtp = "127.0.0.1:${toString cfg.smtpPort}";
      smtp-auth-accept-any = true;
      smtp-auth-allow-insecure = true;
      disable-version-check = true; # no calls home
      label = config.networking.hostName;
    };

    # A changed relay file reaches Mailpit only on a restart: give the sops
    # secret `restartUnits = [ "mailpit-keisi.service" ]` on the host.
    systemd.services.mailpit-keisi = {
      serviceConfig = {
        EnvironmentFile = lib.optional (cfg.relayEnvironmentFile != null) cfg.relayEnvironmentFile;
        ExecStartPre = [ envGuard ];

        # Hardening on top of DynamicUser (which already gives a private
        # /tmp, a read-only /usr and /etc, and no new privileges).
        ProtectSystem = "strict";
        ProtectHome = true;
        PrivateDevices = true;
        CapabilityBoundingSet = "";
        RestrictAddressFamilies = [ "AF_INET" "AF_INET6" "AF_UNIX" ];
        RestrictNamespaces = true;
        SystemCallFilter = [ "@system-service" ];
        SystemCallArchitectures = "native";
        LockPersonality = true;
        MemoryDenyWriteExecute = true;
        ProtectKernelTunables = true;
        ProtectKernelModules = true;
        ProtectKernelLogs = true;
        ProtectControlGroups = true;
        ProtectClock = true;
        ProtectHostname = true;
        UMask = "0077";
      };
    };
  };
}
