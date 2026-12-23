{
  description = "keisi pattern for Go web apps on NixOS: managed static-binary app boxes + a git-push dev/prod workflow.";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.11";
    sops-nix.url = "github:Mic92/sops-nix";
    sops-nix.inputs.nixpkgs.follows = "nixpkgs";
  };

  outputs = { self, nixpkgs, sops-nix, ... }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" ];
      # With this flake's overlay, as mkHost gives the boxes.
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system:
        f (nixpkgs.legacyPackages.${system}.extend self.overlays.default));
    in
    {
      # Packages nixpkgs does not have new enough yet. mkHost applies it; a
      # host built with a plain nixosSystem that wants PostgreSQL backups has
      # to set nixpkgs.overlays itself (postgres-backup.nix asserts it).
      overlays.default = import ./overlays/pgbackrest.nix;

      # ── Reusable NixOS pieces (imported by box configs) ──────────────────
      nixosModules = {
        base = import ./modules/base.nix; # ssh/firewall/deploy-user/gc/sops age; keisi.tailnetOnly, keisi.healthcheck
        apps = import ./modules/apps.nix; # the managed app runner (app@ + Caddy) + keisi-ship's `ship` user + Mailpit + opt-in PostgreSQL + opt-in egress allowlists
        hub = import ./modules/hub.nix; # keisi-hub: review and approve ships from a phone (its own host; not with base/apps)
      };

      # `keisi-nix.lib.mkHost { system; hostName; modules; }` → a nixosSystem.
      lib.mkHost = import ./lib/mkHost.nix { inherit self nixpkgs sops-nix; };

      # The on-box deploy tool, also exposed so you can `nix run` / inspect it.
      packages = forAllSystems (pkgs: {
        keisi-deploy = pkgs.callPackage ./pkgs/keisi-deploy.nix { };
        # keisi-hub approvals: the server's verifier (also the hub's, for
        # logins: go/approve), and a software authenticator for tests only.
        keisi-approve-verify = pkgs.callPackage ./pkgs/keisi-approve-verify.nix { };
        keisi-approve-testsign = pkgs.callPackage ./pkgs/keisi-approve-testsign.nix { };
        # The hub itself (services.keisi-hub, modules/hub.nix).
        keisi-hub = pkgs.callPackage ./pkgs/keisi-hub.nix { };
        # Its AI reviewer (services.keisi-hub.review, modules/hub-review.nix).
        keisi-hub-review = pkgs.callPackage ./pkgs/keisi-hub-review.nix { };
        # The apps' outbound proxy (services.keisi.egress, modules/egress.nix).
        keisi-egress = pkgs.callPackage ./pkgs/keisi-egress.nix { };
      });

      # Scaffolds: `nix flake init -t github:<owner>/keisi-nix#app|#infra`
      templates = {
        app = {
          path = ./templates/app;
          description = "A keisi Go web app repo: targets.yml + CI/deploy workflows (plain Go, no per-repo Nix).";
        };
        infra = {
          path = ./templates/infra;
          description = "The box fleet: the shared keisi.co dev/staging host + a prod host example.";
        };
      };

      # `nix flake check`: VM tests (need KVM) of keisi-ship's `ship` user and
      # keisi-hub's `shiphub` user, of keisi-hub itself against those users and
      # a fake GitHub, of a tailnet-only staging box (firewall,
      # restricted clients, Mailpit) and of keisi.stagingCopy, and
      # keisi.stagingCopy's refusal to evaluate on a production box (evaluation
      # only), and of services.keisi.postgres with keisi-deploy's pre-swap
      # pg_dump, of services.keisi.backupCheck and keisi-deploy's refusal to
      # deploy without a backup, of RustFS, and of services.keisi.perAppUsers (per-app-users:
      # the switch there and back, what each app can reach, deploys,
      # Litestream as a data writer).
      #
      # With services.keisi.perAppUsers off (the default), as keisi-ship,
      # keisi-ship-hub, keisi-hub, egress, staging-access, keisi-stage,
      # postgres, backup-check and rustfs run; with it on, as
      # egress-per-app-users, backup-check-per-app-users,
      # backup-check-litestream-instances,
      # keisi-ship-hub-per-app-users, keisi-stage-per-app-users,
      # postgres-per-app-users and rustfs-per-app-users run, and
      # per-app-users-guard checks the option's refusals (evaluation only).
      checks = forAllSystems (pkgs: {
        keisi-ship = import ./tests/keisi-ship.nix { inherit pkgs self sops-nix; };
        keisi-ship-hub = import ./tests/keisi-ship-hub.nix { inherit pkgs self sops-nix; };
        keisi-ship-hub-per-app-users = import ./tests/keisi-ship-hub-per-app-users.nix { inherit pkgs self sops-nix; };
        # keisi.shipHub.automatic: deploys without an approval, staging only.
        keisi-ship-hub-auto = import ./tests/keisi-ship-hub-auto.nix { inherit pkgs self sops-nix; };
        keisi-ship-hub-guard = import ./tests/keisi-ship-hub-guard.nix { inherit pkgs self sops-nix nixpkgs; };
        keisi-hub = import ./tests/keisi-hub.nix { inherit pkgs self sops-nix; };
        # services.keisi-hub.review against a fake AI provider (VM).
        keisi-hub-review = import ./tests/keisi-hub-review.nix { inherit pkgs self; };
        keisi-hub-review-guard = import ./tests/keisi-hub-review-guard.nix { inherit pkgs self nixpkgs; };
        # services.keisi.egress: enforce and log mode on an iptables and an
        # nftables host (VM), and its evaluation-time checks (no VM).
        egress = import ./tests/egress.nix { inherit pkgs self sops-nix; };
        egress-per-app-users = import ./tests/egress.nix { inherit pkgs self sops-nix; perAppUsers = true; };
        egress-guard = import ./tests/egress-guard.nix { inherit pkgs self sops-nix nixpkgs; };
        staging-access = import ./tests/staging-access.nix { inherit pkgs self sops-nix; };
        keisi-stage = import ./tests/keisi-stage.nix { inherit pkgs self sops-nix; };
        keisi-stage-per-app-users = import ./tests/keisi-stage.nix { inherit pkgs self sops-nix; perAppUsers = true; };
        keisi-stage-guard = import ./tests/keisi-stage-guard.nix { inherit pkgs self sops-nix nixpkgs; };
        postgres = import ./tests/postgres.nix { inherit pkgs self sops-nix; };
        postgres-per-app-users = import ./tests/postgres.nix { inherit pkgs self sops-nix; perAppUsers = true; };
        # No deploy without a backup: services.keisi.backupCheck with a real
        # Litestream and bucket, keisi-deploy's refusals, the way past them.
        backup-check = import ./tests/backup-check.nix { inherit pkgs self sops-nix; };
        backup-check-per-app-users = import ./tests/backup-check.nix { inherit pkgs self sops-nix; perAppUsers = true; };
        # …and with a Litestream per app (services.keisi.litestreamInstances)
        # instead of services.litestream.
        backup-check-litestream-instances = import ./tests/backup-check.nix { inherit pkgs self sops-nix; perAppUsers = true; litestreamInstances = true; };
        rustfs = import ./tests/rustfs.nix { inherit pkgs self sops-nix; };
        rustfs-per-app-users = import ./tests/rustfs.nix { inherit pkgs self sops-nix; perAppUsers = true; };
        per-app-users = import ./tests/per-app-users.nix { inherit pkgs self sops-nix; };
        # services.keisi.perAppUsers and dataWriters: their refusals, the box
        # without the option, the env-file lock step (evaluation; no VM).
        per-app-users-guard = import ./tests/per-app-users-guard.nix { inherit pkgs self sops-nix nixpkgs; };
      });

      formatter = forAllSystems (pkgs: pkgs.nixpkgs-fmt);
    };
}
