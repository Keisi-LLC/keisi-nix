{ lib, buildGoModule }:

# keisi-hub: the phone web app that reviews a build and sends its approved
# deploy to a server's `shiphub` user, and that deploys each merge to the
# staging server by itself (modules/hub.nix). Go standard library only;
# templates, scripts and styles are embedded.
#
# The check phase runs the unit tests of every package keisi-hub is built
# from (go/approve, go/github, go/review, go/checks, go/aireview/client,
# go/hub), not only of cmd/keisi-hub.
buildGoModule {
  pname = "keisi-hub";
  version = "1";
  src = lib.fileset.toSource {
    root = ../go;
    fileset = lib.fileset.unions [
      ../go/go.mod
      ../go/aireview/client
      ../go/approve
      ../go/checks
      ../go/github
      ../go/review
      ../go/hub
      ../go/cmd/keisi-hub
      ../go/internal # softauthn and fakegithub, for the tests
    ];
  };
  vendorHash = null;
  env.CGO_ENABLED = "0";
  subPackages = [ "cmd/keisi-hub" ];
  ldflags = [ "-s" "-w" ];
  checkPhase = ''
    runHook preCheck
    go test -count=1 ./approve/... ./github/... ./review/... ./checks/... ./aireview/client/... ./hub/...
    runHook postCheck
  '';
  meta.mainProgram = "keisi-hub";
}
