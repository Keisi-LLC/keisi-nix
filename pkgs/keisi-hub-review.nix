{ lib, buildGoModule }:

# keisi-hub-review: the isolated service that asks AI models for a second
# opinion on a release (services.keisi-hub.review, modules/hub-review.nix).
# Go standard library only; the prompts are embedded.
#
# The check phase runs go/aireview's unit tests: every way a provider can
# answer, against a fake one, and the sandbox Claude Code runs in (skipped
# where the builder's kernel has no Landlock; the VM test has it).
buildGoModule {
  pname = "keisi-hub-review";
  version = "1";
  src = lib.fileset.toSource {
    root = ../go;
    fileset = lib.fileset.unions [
      ../go/go.mod
      ../go/aireview
      ../go/egress # SystemdListeners
      ../go/cmd/keisi-hub-review
    ];
  };
  vendorHash = null;
  env.CGO_ENABLED = "0";
  subPackages = [ "cmd/keisi-hub-review" ];
  ldflags = [ "-s" "-w" ];
  checkPhase = ''
    runHook preCheck
    go test -count=1 ./aireview/...
    runHook postCheck
  '';
  meta.mainProgram = "keisi-hub-review";
}
