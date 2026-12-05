# keisi-nix — managed Go app boxes + a git-push workflow

The reusable half of the deploy story. NixOS defines the **boxes**
declaratively; a tiny deploy tool (`keisi-deploy`) ships **app binaries** onto
them. One shared box serves every dev/staging app at `<app>.keisi.co`;
dedicated boxes serve promoted apps at their own TLD. Adding an app needs **no
box rebuild**.

> **Status:** target-state, **not yet piloted** — no `nix flake check` on a
> real box. Review-grade; `TODO(you)` marks every value only you know. This
> **supersedes the earlier `deploy-rs`/per-project-flake scaffold** — that was
> heavier than the seamless-many-apps workflow we landed on. The invariants it
> kept: one CGO-free static binary, hardened systemd unit, loopback/socket
> behind Caddy, `/healthz`-gated deploy with rollback, Litestream for SQLite.

Should become its **own repo** (`github:<owner>/keisi-nix`) so app/infra repos
can pin it. Lives here only as the authoring home.

## The pieces

| Output | What it is |
|---|---|
| `nixosModules.base` | box baseline: ssh hardening, firewall, `deploy` sudoer, gc, sops age identity; `keisi.tailnetOnly` (`modules/tailnet.nix`) and `keisi.healthcheck` (`modules/healthcheck.nix`) |
| `nixosModules.apps` | `services.keisi` — the templated `app@` unit + Caddy routing + `keisi-deploy`, keisi-ship's `ship` user (`modules/ship.nix`), `restrictedClients`, and Mailpit (`modules/mailpit.nix`) |
| `lib.mkHost { system; hostName; modules; }` | a `nixosSystem` = base + apps + sops |
| `packages.<sys>.keisi-deploy` | the on-box deploy tool |
| `checks.<sys>.keisi-ship` | NixOS VM test of the `ship` user (`nix flake check`; needs KVM) |
| `checks.<sys>.staging-access` | NixOS VM test of a tailnet-only staging box: firewall, `restrictedClients` and the prodcopy flags, Mailpit's relay |
| `templates.app` | `nix flake init -t …#app` — a Go app repo's deploy layer (no per-repo Nix) |
| `templates.infra` | `…#infra` — the box fleet (shared keisi.co + a prod host example) |

## How a deploy works

```
app repo: git push main ─► CI builds CGO-free binary ─► scp to box:/tmp
                                                          └─ ssh: sudo keisi-deploy <app> /tmp/<app>.bin
keisi-deploy on the box:  timestamped release ─► pre-swap sqlite .backup ─► flip `current`
                       symlink ─► restart app@<app> ─► poll /healthz over the socket
                       ─► auto-rollback on failure ─► prune
Caddy:  *.keisi.co ─► reverse_proxy unix//run/apps/{subdomain}/app.sock   (no per-app config)
```

### keisi-ship's `ship` user

keisi-ship (keisi-infra `tools/keisi-ship`, run on the operator's Mac) does
not use an admin key. It logs in as `ship`, a non-wheel user whose keys
(`keisi.shipKeys`) can only run one forced command:

```
ssh ship@box '<app> <sha256>' < <app>.bin
  sshd ─ forced command ─► keisi-receive       as ship: exactly "<app> <64 hex>", <app> in services.keisi.apps
       ─ sudo (one rule) ─► keisi-ship-deploy  as root: one deploy per app at a time (75 if busy);
                                               reads stdin (512 MiB cap) into a root-only dir under
                                               /var/lib/keisi-ship, checks the SHA-256 (97 if wrong), then
       ─ systemd-run ────► keisi-deploy <app> <file>, in unit keisi-deploy-<app>
```

The key gets no shell, pty, forwarding, scp or sftp (`restrict` plus a
`Match User ship` ForceCommand). A leaked ship key can still deploy a binary
of its holder's choosing to a listed app. That binary runs as `apps`, which
every app on the box shares, so it can read and change every app's data and
reach the network; it cannot get root. keisi-deploy does its database
backup as `apps` (`setpriv`), never as root, so symlinks an app leaves under
`/var/lib/apps` cannot steer it. `services.keisi.apps`
lists the apps a box serves (default: the names in `domains`; wildcard-only
apps must be added). Nothing changes until `keisi.shipKeys` is set; `deploy`
and `keisi.adminKeys` stay as they are, for `nixos-rebuild --target-host`.

```nix
keisi.shipKeys = [ "ssh-ed25519 AAAA... keisi-ship" ];
services.keisi.apps = [ "sharedgrove" "events" ];
```

Boxes themselves change rarely; when they do:
`nixos-rebuild switch --flake .#keisi --target-host deploy@<ip> --elevate=sudo`.

## The on-box contract (what `apps.nix` and `keisi-deploy` agree on)

```
/opt/apps/<app>/current            symlink → live release binary
/var/lib/apps/<app>/<app>.db       SQLite DB (+ backups/)
/run/apps/<app>/app.sock           the socket Caddy proxies to
/etc/apps/<app>.env                optional secrets (EnvironmentFile)
app@<app>.service                  the per-app unit (from one template)
```

Injected env: `APP_ADDR` (the socket), `APP_DB`, `APP_ENV` (`staging`|`prod`),
`APP_TRUSTED_PROXY=true`. Apps listen on `APP_ADDR` (unix when it's a path).

## Shared vs dedicated box

```nix
# shared dev/staging (keisi.co): wildcard cert + subdomain-to-socket routing
services.keisi = { enable = true; env = "staging"; wildcardDomain = "keisi.co"; dnsProvider = "cloudflare"; };

# dedicated prod: a normal auto-TLS vhost per real domain
services.keisi = { enable = true; env = "prod"; domains.kirkpatrick = "kirkpatrick.app"; };
```

## A tailnet-only staging box (keisi-home)

```nix
keisi.tailnetOnly = { enable = true; authKeyFile = config.sops.secrets.tailscale-authkey.path; };
services.keisi = {
  enable = true; env = "prod";
  wildcardDomain = "staging.keisi.dev"; dnsProvider = "cloudflare";
  apps = [ "sharedgrove" "citadel" ];
  # Forge's tailnet addresses: the staging apps and a read-only Mailpit only.
  restrictedClients = { addresses = [ "100.x.y.z/32" "fd7a:…/128" ]; apps = [ "sharedgrove" "citadel" ]; };
  mailpit = { enable = true; relayEnvironmentFile = config.sops.secrets.mailpit-relay.path; };
};
keisi.healthcheck = { enable = true; urlFile = config.sops.secrets.healthcheck-url.path; };
```

- **`keisi.tailnetOnly`**: no TCP port on the box's own network; 22 and 443
  on `tailscale0` only. tailscaled runs with `--netfilter-mode=nodivert`:
  in its default mode it puts a chain ahead of the NixOS firewall that
  accepts everything on `tailscale0`, so the per-interface ports would never
  be consulted. Tailscale SSH off.
- **`services.keisi.restrictedClients`**: those source addresses may reach
  `<app>.<wildcardDomain>` for the listed apps and the Mailpit UI (GET/HEAD
  only, no live event stream), and nothing else. While
  `/var/lib/keisi-staging/prodcopy-<app>` exists they are refused that app,
  and while any `prodcopy-*` exists, the Mailpit UI, which then stays
  refused until `systemctl start keisi-mailpit-purge` has emptied Mailpit.
  Caddy checks the files on every request; no rebuild or reload. List both
  the IPv4 and IPv6 address of each client (asserted). Everyone else
  reaching Caddy gets everything.
- **`services.keisi.mailpit`**: SMTP on 127.0.0.1:1025 for every app; the UI
  at `mail.<wildcardDomain>` through Caddy. Recipients matching the
  allowlist are relayed at once, the rest held for a release in the UI. The
  relay host, credential and allowlist are one root-only environment file
  (format at the top of `modules/mailpit.nix`; single-quote the regex, or
  systemd drops its backslashes).
- **`keisi.healthcheck`**: a timer that pings a healthchecks.io URL read
  from a file.
- The wildcard vhost now finds the app label from the domain's length, so
  `*.staging.keisi.dev` routes `sharedgrove.staging.keisi.dev` to
  `sharedgrove` (it used `labels.2`, right only for two-label domains).

Secrets are sops-nix (see `../ENV-VARS.md`); dev apps usually need none
(graceful degradation). Local dev is unchanged: `op run --environment <Dev>`.
Full workflow + promotion: `../GITOPS.md`.
