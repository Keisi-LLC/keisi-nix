{ writeShellApplication, sqlite, curl, coreutils, findutils, util-linux, systemd }:

# Wraps keisi-deploy.sh with its runtime deps on PATH. Installed into the box's
# system packages by modules/apps.nix; the `deploy` user runs it via sudo.
writeShellApplication {
  name = "keisi-deploy";
  # util-linux: logger; findutils: xargs.
  runtimeInputs = [ sqlite curl coreutils findutils util-linux systemd ];
  text = builtins.readFile ./keisi-deploy.sh;
}
