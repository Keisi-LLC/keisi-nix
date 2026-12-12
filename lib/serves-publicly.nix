{ lib }:

# servesPublicly <config.networking.firewall>: true if this box has HTTP or
# HTTPS open beyond the tailnet (globally, or on an interface other than
# tailscale0 and lo), trusts such an interface, or has no firewall. It is
# half of how keisi.stagingCopy and keisi.shipHub.automatic tell a tailnet-only
# staging box from a public one (the other half: keisi.tailnetOnly on, and no
# services.keisi.domains), so both ask the same question.
#
# It reads the NixOS options, not the network: hand-written firewall rules
# (extraCommands, nftables) are not seen.
fw:
let
  # The tailnet is the only way in; loopback is harmless.
  privateIfs = [ "tailscale0" "lo" ];
  publicPorts = [ 80 443 ];
  inRanges = port: lib.any (r: r.from <= port && port <= r.to);
  opens = f: port:
    builtins.elem port (f.allowedTCPPorts or [ ]) || inRanges port (f.allowedTCPPortRanges or [ ])
    || builtins.elem port (f.allowedUDPPorts or [ ]) || inRanges port (f.allowedUDPPortRanges or [ ]);
  publicIfs = lib.filter (i: !(builtins.elem i privateIfs)) (builtins.attrNames fw.interfaces);
in
!fw.enable
|| lib.any (opens fw) publicPorts
|| lib.any (i: lib.any (opens fw.interfaces.${i}) publicPorts) publicIfs
|| lib.any (i: !(builtins.elem i privateIfs)) fw.trustedInterfaces
