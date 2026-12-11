{ config, lib, pkgs, ... }:

# services.keisi.mailpit — every app on the box sends mail to Mailpit, and
# Mailpit decides what leaves.
#
#   apps ──SMTP──► 127.0.0.1:1025 (Mailpit, loopback only)
#                    │ every message is kept in the inbox (the web UI)
#                    ├─ recipients matching the allowlist: relayed at once
#                    └─ everything else: held until released in the UI
#   web UI: the unix socket /run/keisi-mailpit/ui.sock, reached only through
#           Caddy at https://<uiHost>.<services.keisi.wildcardDomain> (apps.nix)
#
# Who may use the web UI (and its API: read, release, send, delete):
#   - services.keisi.restrictedClients (Forge): no password, GET and HEAD only,
#     and refused while a production copy is loaded (apps.nix);
#   - every other client: only with the password (Caddy basic_auth against the
#     bcrypt hash in uiAuth.hashFile), on every path of the UI's host name.
# The UI is not on a TCP port at all, so nothing on the box can go around
# Caddy: its socket is in /run/keisi-mailpit (root:keisi-mailpit-ui, 2770),
# itself 0660, and only Mailpit and Caddy are in that group. The apps (the
# `apps` user, or each its own with services.keisi.perAppUsers, running code
# that agents write) cannot connect to it.
# Nor can they reconfigure Caddy: with Mailpit on, Caddy's admin API is a
# unix socket only Caddy and root can use, not localhost:2019 (apps.nix).
# Mailpit's own UI auth (--ui-auth-file) is not used: it would ask Forge for
# a password too, unless Caddy held a working credential to add for it.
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

    uiSocket = mkOption {
      type = types.str;
      default = "/run/keisi-mailpit/ui.sock";
      readOnly = true;
      description = ''
        The web UI and API, on a unix socket (no TCP port) that only Mailpit,
        Caddy and root can open. Reached from outside only through Caddy.
      '';
    };

    uiAuth = {
      user = mkOption {
        type = types.str;
        default = "operator";
        description = "The user name for the web UI's password (Caddy basic_auth).";
      };

      hashFile = mkOption {
        type = types.nullOr types.str;
        default = null;
        example = "/run/secrets/mailpit-ui-hash";
        description = ''
          A file holding the bcrypt hash of the web UI's password, as printed
          by `caddy hash-password` (one line, `$2a$...`). Required. Read by
          Caddy itself (a `{file.*}` placeholder, when its config loads), so
          the file must be readable by the `caddy` user: a sops secret with
          `owner = "caddy"`, mode 0400, and `restartUnits = [ "caddy.service" ]`
          (a reload also works: it forces a re-provision).
          Every client except services.keisi.restrictedClients.addresses must
          give this password for every request to the UI's host name. If the
          file is missing or empty, Caddy refuses its whole config (fails
          closed).
        '';
      };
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
    assertions = [
      {
        assertion = !(builtins.elem cfg.uiHost config.services.keisi.apps);
        message = "services.keisi.mailpit.uiHost (${cfg.uiHost}) is also an app name; pick another name for the Mailpit UI.";
      }
      {
        assertion = cfg.uiAuth.hashFile != null;
        message = ''
          services.keisi.mailpit.uiAuth.hashFile is not set. The Mailpit UI
          releases held mail through the relay credential and shows every
          message, so every client but services.keisi.restrictedClients must
          give a password: set it to a Caddy-readable file holding a
          `caddy hash-password` bcrypt hash.
        '';
      }
      {
        assertion = builtins.match "[A-Za-z0-9._-]+" cfg.uiAuth.user != null;
        message = "services.keisi.mailpit.uiAuth.user: letters, digits, '.', '_' and '-' only.";
      }
      {
        assertion = cfg.uiAuth.hashFile == null || builtins.match "/[A-Za-z0-9._/-]+" cfg.uiAuth.hashFile != null;
        message = "services.keisi.mailpit.uiAuth.hashFile must be an absolute path of letters, digits, '.', '_', '-' and '/' (it goes into a Caddy placeholder).";
      }
    ];

    # The UI's socket directory: Mailpit (a DynamicUser) creates the socket in
    # it through the group; setgid, so the socket gets the group too and
    # Mailpit's chmod 0660 lets Caddy (and no one else but root) connect.
    users.groups.keisi-mailpit-ui = { };
    users.users.caddy.extraGroups = [ "keisi-mailpit-ui" ];
    systemd.tmpfiles.rules = [ "d ${dirOf cfg.uiSocket} 2770 root keisi-mailpit-ui -" ];

    # The nixpkgs module: one unit, mailpit-keisi, DynamicUser, state in
    # /var/lib/mailpit. Each attribute is a command-line flag; flags win over
    # MP_ environment variables, so the relay file cannot move the listeners.
    services.mailpit.instances.keisi = {
      database = "mailpit.db"; # kept across restarts: held mail survives a reboot
      max = cfg.maxMessages;
      listen = "unix:${cfg.uiSocket}:0660"; # Mailpit's own syntax (internal/tools/unixsocket.go)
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
        SupplementaryGroups = [ "keisi-mailpit-ui" ];
        ReadWritePaths = [ (dirOf cfg.uiSocket) ];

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
