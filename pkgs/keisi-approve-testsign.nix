{ lib, buildGoModule }:

# keisi-approve-testsign: a software WebAuthn authenticator FOR TESTS ONLY
# (tests/keisi-ship-hub.nix). No module references it; it must never be
# installed on a server.
buildGoModule {
  pname = "keisi-approve-testsign";
  version = "1";
  # Only what it is built from, so other code under go/ (keisi-hub) does not
  # rebuild it.
  src = lib.fileset.toSource {
    root = ../go;
    fileset = lib.fileset.unions [ ../go/go.mod ../go/approve ../go/internal/softauthn ../go/cmd/keisi-approve-testsign ];
  };
  vendorHash = null;
  env.CGO_ENABLED = "0";
  subPackages = [ "cmd/keisi-approve-testsign" ];
  ldflags = [ "-s" "-w" ];
  meta.mainProgram = "keisi-approve-testsign";
}
