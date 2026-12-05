{ config, lib, ... }:

# keisi.tailnetOnly — a box reachable only over Tailscale.
#
# base.nix opens 22/80/443 on every interface, which is right for a public
# box. A tailnet-only box (keisi-home) opens nothing on its own network and
# only 22 (ssh) and 443 (Caddy) on tailscale0:
#
#   networking.firewall.allowedTCPPorts           = mkForce [ ]   (every interface)
#   networking.firewall.interfaces.tailscale0     = 22, 443
#
# Port 80 stays closed: certificates on such a box come from DNS-01 (the
# wildcard vhost), so nothing needs HTTP-01. UDP is forced to Tailscale's
# own WireGuard port (41641) alone, on every interface, so peers can connect
# directly instead of through a DERP relay; it answers nothing that is not an
# authenticated WireGuard packet.
#
# tailscaled must not add its own firewall rules. By default
# (--netfilter-mode=on) it puts a `ts-input` chain in front of the host's
# INPUT rules, and that chain ACCEPTs everything arriving on tailscale0
# (tailscale util/linuxfw: "Explicitly allow all other inbound traffic to the
# tun interface"), so the NixOS firewall's per-interface ports would never be
# consulted. --netfilter-mode=nodivert keeps tailscaled out of INPUT, and the
# rules above decide. The tailnet ACL (which peers may reach this box at all)
# is the other half; it lives in the Tailscale admin console.
#
# Tailscale SSH stays off (--ssh=false): logins go through sshd and
# keisi.adminKeys / keisi.shipKeys only.

let
  inherit (lib) mkOption mkEnableOption mkIf mkForce types;
  cfg = config.keisi.tailnetOnly;
  fw = config.networking.firewall;

  tsFlags = [
    "--hostname=${config.networking.hostName}"
    "--netfilter-mode=nodivert"
    "--ssh=false"
  ];
in
{
  options.keisi.tailnetOnly = {
    enable = mkEnableOption "a Tailscale-only box: no ports on the box's own network, 22 and 443 on tailscale0 only";

    authKeyFile = mkOption {
      type = types.nullOr types.str;
      default = null;
      example = "/run/secrets/tailscale-authkey";
      description = ''
        A file holding a Tailscale auth key, used once to join the tailnet
        (services.tailscale.authKeyFile). Use a tagged, pre-approved key: the
        tag decides what the tailnet ACL lets this box reach and be reached
        by. Null: join by hand with `tailscale up`.
      '';
    };

    tcpPorts = mkOption {
      type = types.listOf types.port;
      default = [ 22 443 ];
      description = "TCP ports open on tailscale0. Nothing is open anywhere else.";
    };
  };

  config = mkIf cfg.enable {
    assertions = [
      {
        assertion = fw.enable;
        message = "keisi.tailnetOnly needs networking.firewall.enable.";
      }
      {
        assertion = fw.trustedInterfaces == [ "lo" ];
        message = "keisi.tailnetOnly: networking.firewall.trustedInterfaces must stay [ \"lo\" ]; a trusted tailscale0 would open every port to the tailnet.";
      }
      {
        assertion = lib.all
          (name: name == "tailscale0"
            || (fw.interfaces.${name}.allowedTCPPorts == [ ] && fw.interfaces.${name}.allowedTCPPortRanges == [ ]))
          (builtins.attrNames fw.interfaces);
        message = "keisi.tailnetOnly: only tailscale0 may open TCP ports (networking.firewall.interfaces.<other>.allowedTCPPorts must be empty).";
      }
    ];

    services.tailscale = {
      enable = true;
      openFirewall = true; # UDP 41641 only: direct WireGuard paths
      authKeyFile = cfg.authKeyFile;
      # `up` runs once, at first login; `set` runs at every boot, so the
      # flags hold even if someone changes them by hand.
      extraUpFlags = tsFlags;
      extraSetFlags = tsFlags;
    };

    services.openssh.openFirewall = false;

    networking.firewall = {
      allowedTCPPorts = mkForce [ ];
      allowedTCPPortRanges = mkForce [ ];
      # UDP likewise: only Tailscale's own WireGuard port, on every interface.
      allowedUDPPorts = mkForce [ config.services.tailscale.port ];
      allowedUDPPortRanges = mkForce [ ];
      interfaces.tailscale0.allowedTCPPorts = cfg.tcpPorts;
    };
  };
}
