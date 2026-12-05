{ config, lib, pkgs, ... }:

# keisi-ship's way onto the box: the `ship` user, and nothing more.
#
# keisi-ship (tools/keisi-ship in keisi-infra) runs on the operator's Mac and
# connects as `ship` with a key that can do exactly one thing: hand a release
# binary to keisi-deploy for one of this box's apps.
#
#   ssh ship@box '<app> <sha256>' < <app>.bin
#
#   sshd ─ forced command ─► keisi-receive        (as ship: checks the request)
#        ─ sudo, one rule ─► keisi-ship-deploy    (as root: reads stdin into a
#                            root-only temp dir, checks the SHA-256)
#        ─ systemd-run ────► keisi-deploy <app> <file>, in unit keisi-deploy-<app>
#
# The ship key gets no shell, no pty, no forwarding and no other command:
# its authorized_keys lines are `restrict,command="<keisi-receive>"`, and a
# `Match User ship` block forces the same command whatever key logs in.
# `ship` is not in wheel; its only sudo rule is keisi-ship-deploy.
#
# A leaked ship key can therefore deploy a binary whose SHA-256 the holder
# chooses — the same as anyone who can get a release built — but not get
# root, read secrets or run anything else. The `deploy` user and
# keisi.adminKeys are unchanged: `nixos-rebuild --target-host` still uses them.
#
# Off until keisi.shipKeys is set.

let
  inherit (lib) mkOption mkIf types;
  keisiCfg = config.services.keisi;
  shipKeys = config.keisi.shipKeys;

  # A bare public key: type, base64, optional comment. No options, no newlines:
  # the line gets ours prepended.
  keyRe = "(ssh-ed25519|sk-ssh-ed25519@openssh\\.com|ecdsa-sha2-nistp(256|384|521)|sk-ecdsa-sha2-nistp256@openssh\\.com) [A-Za-z0-9+/]+=*( [ -~]*)?";

  keisi-ship-deploy = pkgs.callPackage ../pkgs/keisi-ship-deploy.nix {
    apps = keisiCfg.apps;
    keisi-deploy = keisiCfg.package;
    systemd = config.systemd.package;
    maxBytes = config.keisi.shipMaxBytes;
  };
  keisi-receive = pkgs.callPackage ../pkgs/keisi-receive.nix {
    apps = keisiCfg.apps;
    inherit keisi-ship-deploy;
    sudo = "${config.security.wrapperDir}/sudo";
  };
  receiveBin = "${keisi-receive}/bin/keisi-receive";
in
{
  options.keisi = {
    shipKeys = mkOption {
      type = types.listOf types.str;
      default = [ ];
      example = [ "ssh-ed25519 AAAAC3Nza... keisi-ship" ];
      description = ''
        SSH public keys keisi-ship deploys with, as the `ship` user. Each one
        can only run keisi-receive: hand a binary for one of
        services.keisi.apps to keisi-deploy. Plain keys only (no options).
        Empty (the default) turns the `ship` user off.
      '';
    };
    shipMaxBytes = mkOption {
      type = types.ints.positive;
      default = 512 * 1024 * 1024;
      description = "Largest release binary keisi-ship-deploy accepts, in bytes.";
    };
  };

  config = mkIf (shipKeys != [ ]) {
    assertions = [
      {
        assertion = keisiCfg.enable;
        message = "keisi.shipKeys needs services.keisi.enable: the ship user only feeds keisi-deploy.";
      }
      {
        assertion = keisiCfg.apps != [ ];
        message = "keisi.shipKeys is set but services.keisi.apps is empty, so the ship key could deploy nothing.";
      }
      {
        assertion = lib.all (k: builtins.match keyRe k != null) shipKeys;
        message = "keisi.shipKeys: each entry must be one plain public key line (`ssh-ed25519 AAAA... comment`), with no options.";
      }
    ];

    users.users.ship = {
      isSystemUser = true;
      group = "ship";
      description = "keisi-ship deploys (forced command)";
      home = "/var/empty";
      createHome = false;
      # A real shell: sshd runs the forced command through it.
      useDefaultShell = true;
      openssh.authorizedKeys.keys =
        map (k: ''restrict,command="${receiveBin}" ${k}'') shipKeys;
    };
    users.groups.ship = { };

    # Whatever key ship logs in with, and whatever it asks for, it gets
    # keisi-receive and nothing else.
    services.openssh.extraConfig = lib.mkAfter ''
      Match User ship
        ForceCommand ${receiveBin}
        PermitTTY no
        AllowTcpForwarding no
        AllowStreamLocalForwarding no
        AllowAgentForwarding no
        X11Forwarding no
        PermitTunnel no
        PermitUserRC no
      Match all
    '';

    # ship may run exactly keisi-ship-deploy as root (with any arguments; it
    # checks them itself), and nothing else.
    security.sudo.extraRules = [{
      users = [ "ship" ];
      runAs = "root";
      commands = [{ command = "${keisi-ship-deploy}/bin/keisi-ship-deploy"; options = [ "NOPASSWD" ]; }];
    }];
  };
}
