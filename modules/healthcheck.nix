{ config, lib, pkgs, ... }:

# keisi.healthcheck — ping a healthchecks.io check on a timer, so a box that
# stops (power or internet cut, a hung VM) raises an alarm somewhere else.
#
# The ping URL is a credential (anyone holding it can keep the check green),
# so it comes from a file — a sops secret — and never appears on a command
# line: curl reads it from stdin (`-K -`).

let
  inherit (lib) mkOption mkEnableOption mkIf types;
  cfg = config.keisi.healthcheck;
in
{
  options.keisi.healthcheck = {
    enable = mkEnableOption "a healthchecks.io ping timer";

    urlFile = mkOption {
      type = types.str;
      example = "/run/secrets/healthcheck-url";
      description = "File holding the check's ping URL (https://hc-ping.com/<uuid>), one line.";
    };

    interval = mkOption {
      type = types.str;
      default = "5min";
      description = "How often to ping (systemd time span). Set the check's period to match, with some grace.";
    };
  };

  config = mkIf cfg.enable {
    systemd.services.keisi-healthcheck = {
      description = "ping the healthchecks.io check";
      after = [ "network-online.target" ];
      wants = [ "network-online.target" ];
      serviceConfig = {
        Type = "oneshot";
        DynamicUser = true;
        LoadCredential = [ "url:${cfg.urlFile}" ];
        ProtectSystem = "strict";
        ProtectHome = true;
        PrivateDevices = true;
        CapabilityBoundingSet = "";
        RestrictAddressFamilies = [ "AF_INET" "AF_INET6" ];
        NoNewPrivileges = true;
      };
      script = ''
        set -eu
        url=$(${pkgs.coreutils}/bin/head -n1 "$CREDENTIALS_DIRECTORY/url")
        printf 'url = "%s"\n' "$url" |
          ${pkgs.curl}/bin/curl -fsS -o /dev/null --max-time 10 --retry 5 -K -
      '';
    };

    systemd.timers.keisi-healthcheck = {
      wantedBy = [ "timers.target" ];
      timerConfig = {
        OnBootSec = "1min";
        OnUnitActiveSec = cfg.interval;
        RandomizedDelaySec = "30s";
      };
    };
  };
}
