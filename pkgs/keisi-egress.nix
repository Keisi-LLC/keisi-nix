{ lib, buildGoModule }:

# keisi-egress: the outbound proxy of the keisi apps that opt in to an
# egress allowlist (services.keisi.egress, modules/egress.nix). Go standard
# library only (go/egress). The check phase runs go/egress's unit tests.
buildGoModule {
  pname = "keisi-egress";
  version = "1";
  # Only what it is built from, so other code under go/ does not rebuild it.
  src = lib.fileset.toSource {
    root = ../go;
    fileset = lib.fileset.unions [ ../go/go.mod ../go/egress ../go/cmd/keisi-egress ];
  };
  vendorHash = null;
  env.CGO_ENABLED = "0";
  subPackages = [ "cmd/keisi-egress" ];
  ldflags = [ "-s" "-w" ];
  checkPhase = ''
    runHook preCheck
    go test -count=1 ./egress/...
    runHook postCheck
  '';
  meta.mainProgram = "keisi-egress";
}
