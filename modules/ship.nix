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
# keisi-deploy's refusal to deploy without a backup (74) comes back as it is.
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
#
# keisi-hub's way onto the box: the `shiphub` user (keisi.shipHub). The hub,
# a web service the operator uses from a phone, has a key that reaches
# `shiphub`, whose forced command keisi-receive-hub answers `live <app>`
# (exactly as for ship), `build <app>` (the same, and the installed binary's
# SHA-256), `backup <app>` (is the app's off-site backup proven:
# services.keisi.backupCheck) and `nonce <app>` (a single-use nonce, recorded
# in /var/lib/keisi-ship-hub/nonces), and passes `approved ...` requests,
# through one sudoers rule, to keisi-hub-deploy. That verifies (as the
# unprivileged user shiphub-verify) and before reading the binary, a
# WebAuthn assertion by an enrolled key (keisi.shipHub.approvalKeys) over
# the statement
#
#   keisi-approve-v1 <networking.hostName> <app> <sha256> <commit> <tag> <expect> <notafter> <nonce>
#
# consumes the nonce (moving it into the root-only
# /var/lib/keisi-ship-hub/used), and then execs the same keisi-ship-deploy as
# above (lock, <expect> check, SHA-256, deploy, record), with the same
# keisi-deploy: the binary runs, and its backup is made, as `apps` or (with
# services.keisi.perAppUsers) as app-<app>, just as for ship. The hub key alone
# can only ask `live`, `build`, `backup` and `nonce`. The upload directory, the locks and the
# live records are shared by both users and exist when either is on. Off
# until keisi.shipHub.keys is set; with both lists empty this module changes
# nothing.
#
# Automatic deploys (keisi.shipHub.automatic, off by default; a tailnet-only
# staging box only): one more request, answered on no other box,
#
#   ssh shiphub@box 'auto <app> <sha256> <commit> <tag> <expect>' < <app>.bin
#        ─ sudo, a rule of its own ─► keisi-hub-auto-deploy  (as root: refuses
#                            (79) while a production copy is on the box)
#        ─ exec ───────────► keisi-ship-deploy  (a build of it that checks
#                            for a production copy again, with the app's lock
#                            held and once it has the upload)
#
# with no approval: there the hub key alone can deploy any binary to any of
# the box's apps. So it does not evaluate on a box that looks like it runs
# production apps, nor together with keisi.stagingCopy (assertions below), and
# without it the scripts and the sudo rules have no trace of it.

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

  hub = config.keisi.shipHub;
  shipOn = shipKeys != [ ];
  hubOn = hub.keys != [ ];

  keisi-hub-deploy = pkgs.callPackage ../pkgs/keisi-hub-deploy.nix {
    apps = keisiCfg.apps;
    inherit keisi-ship-deploy;
    keisi-approve-verify = pkgs.callPackage ../pkgs/keisi-approve-verify.nix { };
    approvalKeys = hub.approvalKeys;
    rpId = toString hub.rpId;
    origin = toString hub.origin;
    requireUserVerification = hub.requireUserVerification;
    target = config.networking.hostName;
  };
  # keisi.shipHub.automatic: the unapproved path, with a keisi-ship-deploy of
  # its own (the same but for its production-copy checks). Referenced only
  # with the option on.
  prodCopy = {
    markerDir = keisiCfg.restrictedClients.prodCopyDir;
    loadDir = "/var/lib/keisi-stage"; # keisi-stage's locks (pkgs/keisi-stage.nix)
  };
  keisi-hub-auto-deploy = pkgs.callPackage ../pkgs/keisi-hub-auto-deploy.nix {
    apps = keisiCfg.apps;
    inherit prodCopy;
    keisi-ship-deploy = keisi-ship-deploy.override { inherit prodCopy; };
  };
  servesPublicly = import ../lib/serves-publicly.nix { inherit lib; } config.networking.firewall;
  keisi-receive-hub = pkgs.callPackage ../pkgs/keisi-receive-hub.nix {
    apps = keisiCfg.apps;
    inherit keisi-hub-deploy;
    keisi-hub-auto-deploy = if hub.automatic then keisi-hub-auto-deploy else null;
    inherit (keisiCfg) backupCheck;
    sudo = "${config.security.wrapperDir}/sudo";
  };
  receiveHubBin = "${keisi-receive-hub}/bin/keisi-receive-hub";

  # The key itself (type and base64), without its comment.
  # A key's base64 blob, and every word of a list of key lines (with or
  # without options or comments): a hub key's blob must be none of them.
  keyBlob = k: builtins.elemAt (lib.splitString " " k) 1;
  wordsOf = lib.concatMap (lib.splitString " ");
  hostRe = "[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?";
  # A 65-byte uncompressed P-256 point (0x04 || X || Y), base64url without
  # padding: 87 characters, starting "B" then A-P (0x04 and X's top bits),
  # ending in a character whose low two bits are zero. Whether it is on the
  # curve is checked when the keys file is built (keisi-approve-verify).
  pubKeyRe = "B[A-P][A-Za-z0-9_-]{84}[AEIMQUYcgkosw048]";
  unique = l: lib.length (lib.unique l) == lib.length l;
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

    shipHub = {
      keys = mkOption {
        type = types.listOf types.str;
        default = [ ];
        example = [ "ssh-ed25519 AAAAC3Nza... keisi-hub" ];
        description = ''
          SSH public keys of keisi-hub, as the `shiphub` user. Each one can
          only run keisi-receive-hub: ask which commit is live
          (`live <app>`), that and the binary's SHA-256 (`build <app>`) or
          whether the off-site backup is proven (`backup <app>`), or deploy a binary for one of services.keisi.apps
          together with a valid, unexpired WebAuthn assertion by one of
          approvalKeys over a statement naming this box, the app and the
          binary's SHA-256, with a nonce this box issued (`nonce <app>`),
          used once. Plain keys only (no options), and none of
          keisi.shipKeys or keisi.adminKeys. Empty (the default) turns the
          `shiphub` user off and changes nothing on the box.

          The box names itself in approvals by networking.hostName, so it
          must be unique among the boxes that share approval keys: an
          approval for one box is then refused by every other.
        '';
      };
      approvalKeys = mkOption {
        type = types.listOf (types.submodule {
          options = {
            name = mkOption {
              type = types.str;
              example = "yubikey-a";
              description = "A name for the key, [a-z0-9-]{1,32}; logged with each deploy it approves.";
            };
            credentialId = mkOption {
              type = types.str;
              description = "The WebAuthn credential id, base64url without padding.";
            };
            publicKey = mkOption {
              type = types.str;
              description = "The P-256 public key, the 65-byte uncompressed point (0x04 || X || Y), base64url without padding.";
            };
          };
        });
        default = [ ];
        description = ''
          The enrolled approval keys (security keys): the only keys whose
          assertions keisi-hub-deploy accepts. Nothing at run time can add
          one. See keisi-infra docs/keisi-hub.md for enrolling.
        '';
      };
      rpId = mkOption {
        type = types.nullOr types.str;
        default = null;
        example = "keisi-hub.taila70b3f.ts.net";
        description = "The WebAuthn relying party id the approval keys are registered for.";
      };
      origin = mkOption {
        type = types.nullOr types.str;
        default = null;
        example = "https://keisi-hub.taila70b3f.ts.net";
        description = "The exact origin clientDataJSON must name (https, no path, no trailing slash).";
      };
      requireUserVerification = mkOption {
        type = types.bool;
        default = true;
        description = ''
          Require the UV flag (the key's PIN or a biometric), not only user
          presence (a touch). On by default, so a found key plus the hub is
          not enough to approve a deploy. Off, a touch is enough, and an
          approval with the PIN is accepted too: turn it off on the boxes
          before the hub stops asking for the PIN.
        '';
      };
      automatic = mkOption {
        type = types.bool;
        default = false;
        description = ''
          Let keisi-hub also deploy WITHOUT an approval
          (`auto <app> <sha256> <commit> <tag> <expect>`), to any of
          services.keisi.apps: the hub's key alone is then enough to run a
          binary on this box. For a tailnet-only staging box (keisi-home)
          whose data is test data. Everything else about a deploy stays: the
          live commit must be the expected one, the SHA-256 must match, and a
          failed health check rolls back.

          Refuses to evaluate on a box that looks like it runs production
          apps (keisi.tailnetOnly off, services.keisi.domains set, or HTTP or
          HTTPS open beyond the tailnet) and together with
          keisi.stagingCopy. At run time an automatic deploy is refused (79)
          while a production copy is still on the box.
        '';
      };
    };
  };

  config = lib.mkMerge [
    # Automatic deploys: only on a tailnet-only staging box without
    # production copies. Outside the blocks below, so that turning it on
    # without a hub key is refused too. The same traits keisi.stagingCopy
    # refuses, except Litestream: a staging box may replicate its apps.
    (mkIf hub.automatic {
      assertions = [
        {
          assertion = hubOn;
          message = "keisi.shipHub.automatic is on but keisi.shipHub.keys is empty: there is no hub to deploy automatically.";
        }
        {
          assertion = !config.keisi.stagingCopy.enable;
          message = ''
            keisi.shipHub.automatic: keisi.stagingCopy is enabled. Code that
            nobody approved would run where a copy of production data can be
            loaded, and could read it. Turn one of them off; refusing.
          '';
        }
        {
          assertion = config.keisi.tailnetOnly.enable;
          message = ''
            keisi.shipHub.automatic: deploys without an approval are for a
            tailnet-only staging box (keisi.tailnetOnly.enable); refusing.
          '';
        }
        {
          assertion = keisiCfg.domains == { };
          message = ''
            keisi.shipHub.automatic: this box serves apps on their own public
            domains (services.keisi.domains: ${lib.concatStringsSep ", " (builtins.attrNames keisiCfg.domains)}),
            so it runs production apps. Every deploy there needs an approval;
            refusing.
          '';
        }
        {
          assertion = !servesPublicly;
          message = ''
            keisi.shipHub.automatic: this box has HTTP or HTTPS open beyond
            the tailnet (networking.firewall.allowed*Ports, or on an interface
            other than tailscale0 and lo), trusts such an interface, or has no
            firewall, so it is a public box. Every deploy there needs an
            approval; refusing.
          '';
        }
      ];
    })

    # Shared by the ship and shiphub users.
    (mkIf (shipOn || hubOn) {
      assertions = [
        {
          assertion = config.security.sudo.enable;
          message = "keisi.shipKeys and keisi.shipHub.keys need security.sudo.enable: ship and shiphub reach their deploy through one sudoers rule each.";
        }
        {
          assertion = keisiCfg.enable;
          message = "keisi.shipKeys and keisi.shipHub.keys need services.keisi.enable: the ship and shiphub users only feed keisi-deploy.";
        }
        {
          assertion = keisiCfg.apps != [ ];
          message = "keisi.shipKeys or keisi.shipHub.keys is set but services.keisi.apps is empty, so the key could deploy nothing.";
        }
        {
          assertion = lib.all (app: builtins.match "[a-z][a-z0-9-]{0,31}" app != null) keisiCfg.apps;
          message = "services.keisi.apps: with keisi.shipKeys or keisi.shipHub.keys set, each app name must be lower-case letters, digits and '-', start with a letter, and be at most 32 characters.";
        }
      ];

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
    })

    (mkIf shipOn {
      assertions = [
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
    })

    (mkIf hubOn {
      assertions = [
        {
          assertion = lib.all (k: builtins.match keyRe k != null) hub.keys;
          message = "keisi.shipHub.keys: each entry must be one plain ed25519 or ecdsa public key line (`ssh-ed25519 AAAA... keisi-hub`), with no options. RSA keys are not accepted.";
        }
        {
          assertion = lib.all (k: builtins.match keyRe k == null || !(builtins.elem (keyBlob k) (wordsOf shipKeys))) hub.keys;
          message = "keisi.shipHub.keys: a key is also in keisi.shipKeys. The hub key must not be a ship key: as ship it could deploy without an approval.";
        }
        {
          assertion = lib.all (k: builtins.match keyRe k == null || !(builtins.elem (keyBlob k) (wordsOf config.keisi.adminKeys))) hub.keys;
          message = "keisi.shipHub.keys: a key is also in keisi.adminKeys. The hub key must not be an admin key: as deploy it has root.";
        }
        {
          assertion = hub.approvalKeys != [ ];
          message = "keisi.shipHub.keys is set but keisi.shipHub.approvalKeys is empty: no deploy could ever be approved.";
        }
        {
          assertion = lib.all (k: builtins.match "[a-z0-9-]{1,32}" k.name != null) hub.approvalKeys;
          message = "keisi.shipHub.approvalKeys: each name must be 1 to 32 of a-z, 0-9 and '-'.";
        }
        {
          assertion = lib.all
            (k: builtins.match "[A-Za-z0-9_-]{1,1024}" k.credentialId != null
              && lib.mod (lib.stringLength k.credentialId) 4 != 1)
            hub.approvalKeys;
          message = "keisi.shipHub.approvalKeys: each credentialId must be base64url without padding ([A-Za-z0-9_-], at most 1024 characters).";
        }
        {
          assertion = lib.all (k: builtins.match pubKeyRe k.publicKey != null) hub.approvalKeys;
          message = "keisi.shipHub.approvalKeys: each publicKey must be a P-256 key as the 65-byte uncompressed point (0x04 || X || Y), base64url without padding: 87 characters starting with \"B\".";
        }
        {
          assertion = unique (map (k: k.name) hub.approvalKeys)
            && unique (map (k: k.credentialId) hub.approvalKeys)
            && unique (map (k: k.publicKey) hub.approvalKeys);
          message = "keisi.shipHub.approvalKeys: names, credential ids and public keys must each be unique.";
        }
        {
          assertion = hub.rpId != null && builtins.match hostRe hub.rpId != null;
          message = "keisi.shipHub.rpId must be set to the hub's host name (lower case), e.g. \"keisi-hub.taila70b3f.ts.net\".";
        }
        {
          assertion = hub.origin != null && hub.rpId != null
            && builtins.match "https://${hostRe}(:[0-9]{1,5})?" hub.origin != null
            && (let host = builtins.head (lib.splitString ":" (lib.removePrefix "https://" hub.origin));
                in host == hub.rpId || lib.hasSuffix ".${hub.rpId}" host);
          message = "keisi.shipHub.origin must be set to the hub's https origin (no path, no trailing slash), on rpId or a subdomain of it, e.g. \"https://keisi-hub.taila70b3f.ts.net\".";
        }
        {
          assertion = builtins.match "[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?" config.networking.hostName != null;
          message = "keisi.shipHub: networking.hostName names the box in every approval, and must be a lower-case host name label.";
        }
      ];

      users.users.shiphub = {
        isSystemUser = true;
        group = "shiphub";
        description = "keisi-hub deploys (forced command)";
        home = "/var/empty";
        createHome = false;
        # A real shell, pinned: sshd runs the forced command through it.
        shell = pkgs.bashInteractive;
        openssh.authorizedKeys.keys =
          map (k: ''restrict,command="${receiveHubBin}" ${k}'') hub.keys;
      };
      users.groups.shiphub = { };

      # keisi-approve-verify runs as this user (setpriv, from
      # keisi-hub-deploy): it parses the request's bytes, so not as root, and
      # not as a user any other process runs as. No login, no home.
      users.users.shiphub-verify = {
        isSystemUser = true;
        group = "shiphub-verify";
        description = "keisi-approve-verify (unprivileged)";
      };
      users.groups.shiphub-verify = { };

      # Nonces: issued by shiphub into its own directory, consumed by root
      # into a root-only one, where a used nonce stays recorded for a day
      # (any approval naming it expired long before).
      systemd.tmpfiles.rules = [
        "d /var/lib/keisi-ship-hub 0755 root root -"
        "d /var/lib/keisi-ship-hub/nonces 0700 shiphub shiphub -"
        "d /var/lib/keisi-ship-hub/used 0700 root root 1d"
        "x /var/lib/keisi-ship-hub/used/.lock"
      ];

      # Whatever key shiphub logs in with, and whatever it asks for, it gets
      # keisi-receive-hub and nothing else. sshd takes, for each keyword,
      # the first value that applies; this block matches shiphub only
      # ("ship" above is an exact name, not a prefix) and, like ship's,
      # ends with `Match all`, so their order does not matter.
      services.openssh.extraConfig = lib.mkAfter ''
        Match User shiphub
          AuthenticationMethods publickey
          AuthorizedKeysFile /etc/ssh/authorized_keys.d/%u
          ForceCommand ${receiveHubBin}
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

      # shiphub may run exactly keisi-hub-deploy as root (with any
      # arguments; it checks them itself), and nothing else: not
      # keisi-ship-deploy, which keisi-hub-deploy runs only after the
      # approval verifies.
      security.sudo.extraRules = [{
        users = [ "shiphub" ];
        runAs = "root";
        commands = [{ command = "${keisi-hub-deploy}/bin/keisi-hub-deploy"; options = [ "NOPASSWD" ]; }];
      }] ++ lib.optional hub.automatic {
        # keisi.shipHub.automatic only: the deploy without an approval. Not
        # keisi-ship-deploy itself, which would take <expect> none or unknown
        # and the ship user's two-word form.
        users = [ "shiphub" ];
        runAs = "root";
        commands = [{ command = "${keisi-hub-auto-deploy}/bin/keisi-hub-auto-deploy"; options = [ "NOPASSWD" ]; }];
      };
    })
  ];
}
