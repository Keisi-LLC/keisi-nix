{ lib
, writeShellApplication
, sqlite
, curl
, coreutils
, findutils
, util-linux
, systemd
  # The box's PostgreSQL (client tools included), or null on a box without
  # one. Deliberately NOT named `postgresql`: callPackage would then fill it
  # in from nixpkgs on every box, and with whatever version nixpkgs calls
  # default rather than the one the server runs.
, postgresqlPackage ? null
}:

# Wraps keisi-deploy.sh with its runtime deps on PATH. Installed into the box's
# system packages by modules/apps.nix; the `deploy` user runs it via sudo.
writeShellApplication {
  name = "keisi-deploy";
  # util-linux: logger, setpriv, runuser; findutils: xargs.
  runtimeInputs = [ sqlite curl coreutils findutils util-linux systemd ]
    # psql + pg_dump for the pre-swap snapshot of a PostgreSQL app.
    ++ lib.optional (postgresqlPackage != null) postgresqlPackage;
  text = builtins.readFile ./keisi-deploy.sh;
}
