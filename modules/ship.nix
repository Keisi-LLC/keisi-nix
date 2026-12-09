{ config, lib, pkgs, ... }:

# keisi-ship's way onto the box: the `ship` user, and nothing more.
#
# keisi-ship (tools/keisi-ship in keisi-infra) runs on the operator's Macs and
# connects as `ship` with a key that can do exactly two things: hand a release
# binary to keisi-deploy for one of this box's apps, and ask which commit is
# live there.
#
#   ssh ship@box 'live <app>'                     (as ship, no sudo, no stdin:
#        ─► keisi-live <app> <commit> <tag> <when> | none | unknown)
#   ssh ship@box '<app> <sha256> <commit> <tag> <expect>' < <app>.bin
#   ssh ship@box '<app> <sha256>' < <app>.bin     (legacy: no record)
#
#   sshd ─ forced command ─► keisi-receive        (as ship: checks the request,
#                            answers `live` itself)
#        ─ sudo, one rule ─► keisi-ship-deploy    (as root: under the app's lock,
#                            refuses (76) unless the state is <expect>; reads
#                            stdin into a root-only temp dir, checks the SHA-256)
#        ─ systemd-run ────► keisi-deploy <app> <file>, in unit keisi-deploy-<app>
#        ─ on exit 0 ──────► /var/lib/keisi-ship-live/<app>, written by root:
#                            <commit> <tag> <when> <release> <sha256>
#
# The live record is the base of the operator's code review, so only the ship
# key (through keisi-ship-deploy) and root write it; its commit and tag come
# from the ship request only, never from the binary, GitHub or the apps. Its
# state is the recorded commit only while `readlink /opt/apps/<app>/current`
# is still the recorded <release> and the file there still hashes to the
# recorded <sha256> (the upload's): a legacy, manual or failed-to-record
# deploy, or a release file changed in place, makes it `unknown`. `none`
# means no record and nothing live (no /opt/apps/<app>/current at all): an
# app deployed before it had a record is `unknown`, not `none`.
#
# The ship key gets no shell, no pty, no forwarding and no other command:
# its authorized_keys lines are `restrict,command="<keisi-receive>"`, and a
# `Match User ship` block forces the same command whatever key logs in.
# `ship` is not in wheel; its only sudo rule is keisi-ship-deploy.
#
# What a leaked ship key still gives: it can deploy a binary of its holder's
# choosing to a listed app, and record it as any commit and tag it likes.
# That binary runs as `apps`, the user every app on the box shares, so it can
# read and change every app's data under /var/lib/apps, read what /etc/apps
# lets the apps group read, read the other apps' keys from their processes'
# environment, and reach the network. With services.keisi.perAppUsers it
# runs as that app's own user, app-<app>, instead: it reaches that app's data
# and keys (and what services.keisi.dataWriters share with it), not another
# app's, and still the network and what the box serves on loopback. Either
# way it does not get root (keisi-deploy does its database work as the
# app's user, never as root, so files an app leaves behind cannot steer it),
# a shell over ssh, or any other command.
# The `deploy` user and keisi.adminKeys are unchanged: `nixos-rebuild
# --target-host` still uses them.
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
        services.keisi.apps to keisi-deploy (recording its commit in
        /var/lib/keisi-ship-live), or ask which commit is live. Plain keys
        only (no options).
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
        assertion = config.security.sudo.enable;
        message = "keisi.shipKeys needs security.sudo.enable: ship reaches keisi-ship-deploy through one sudoers rule.";
      }
      {
        assertion = keisiCfg.enable;
        message = "keisi.shipKeys needs services.keisi.enable: the ship user only feeds keisi-deploy.";
      }
      {
        assertion = keisiCfg.apps != [ ];
        message = "keisi.shipKeys is set but services.keisi.apps is empty, so the ship key could deploy nothing.";
      }
      {
        assertion = lib.all (app: builtins.match "[a-z][a-z0-9-]{0,31}" app != null) keisiCfg.apps;
        message = "services.keisi.apps: with keisi.shipKeys set, each app name must be lower-case letters, digits and '-', start with a letter, and be at most 32 characters.";
      }
      {
        assertion = lib.all (k: builtins.match keyRe k != null) shipKeys;
        message = "keisi.shipKeys: each entry must be one plain ed25519 or ecdsa public key line (`ssh-ed25519 AAAA... comment`), with no options. RSA keys are not accepted.";
      }
    ];

    users.users.ship = {
      isSystemUser = true;
      group = "ship";
      description = "keisi-ship deploys (forced command)";
      home = "/var/empty";
      createHome = false;
      # A real shell, pinned: sshd runs the forced command through it.
      shell = pkgs.bashInteractive;
      openssh.authorizedKeys.keys =
        map (k: ''restrict,command="${receiveBin}" ${k}'') shipKeys;
    };
    users.groups.ship = { };

    # Uploads land here (root only), not in /tmp, which may be RAM. Leftovers
    # from a crash are cleared after a day. The live records get a directory
    # of their own, readable by ship (for `live`), written by root only, and
    # never aged out (keisi-ship-state.nix names it too).
    systemd.tmpfiles.rules = [
      "d /var/lib/keisi-ship 0700 root root 1d"
      # The per-app locks are never aged out: unlinking one while a deploy
      # holds it would let a second deploy lock a new file and run alongside.
      "x /var/lib/keisi-ship/*.lock"
      "d /var/lib/keisi-ship-live 0755 root root -"
    ];

    # Whatever key ship logs in with, and whatever it asks for, it gets
    # keisi-receive and nothing else.
    services.openssh.extraConfig = lib.mkAfter ''
      Match User ship
        AuthenticationMethods publickey
        AuthorizedKeysFile /etc/ssh/authorized_keys.d/%u
        ForceCommand ${receiveBin}
        DisableForwarding yes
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
