{ buildGoModule }:

# keisi-approve-testsign: a software WebAuthn authenticator FOR TESTS ONLY
# (tests/keisi-ship-hub.nix). No module references it; it must never be
# installed on a server.
buildGoModule {
  pname = "keisi-approve-testsign";
  version = "1";
  src = ../go;
  vendorHash = null;
  env.CGO_ENABLED = "0";
  subPackages = [ "cmd/keisi-approve-testsign" ];
  ldflags = [ "-s" "-w" ];
  meta.mainProgram = "keisi-approve-testsign";
}
