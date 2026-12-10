{ buildGoModule }:

# keisi-approve-verify: checks a keisi-hub approval (a WebAuthn assertion
# over a deploy statement) for keisi-hub-deploy, and an enrolled keys file
# for the build. Go standard library only (go/approve).
buildGoModule {
  pname = "keisi-approve-verify";
  version = "1";
  src = ../go;
  vendorHash = null;
  env.CGO_ENABLED = "0";
  subPackages = [ "cmd/keisi-approve-verify" ];
  ldflags = [ "-s" "-w" ];
  meta.mainProgram = "keisi-approve-verify";
}
