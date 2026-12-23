# keisi-nix — managed Go app boxes + a git-push workflow

The reusable half of the deploy story. NixOS defines the **boxes**
declaratively; a tiny deploy tool (`keisi-deploy`) ships **app binaries** onto
them. One shared box serves every dev/staging app at `<app>.keisi.co`;
dedicated boxes serve promoted apps at their own TLD. Adding an app needs **no
box rebuild** (unless the box runs [per-app users](#per-app-users-serviceskeisiperappusers)).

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
| `nixosModules.apps` | `services.keisi` — the templated `app@` unit + Caddy routing + `keisi-deploy`, opt-in PostgreSQL with backups (`services.keisi.postgres`, `modules/postgres.nix`, `modules/postgres-backup.nix`), keisi-ship's `ship` user and keisi-hub's `shiphub` user (`modules/ship.nix`), `restrictedClients`, Mailpit (`modules/mailpit.nix`), `keisi.stagingCopy` for a staging box (`modules/staging-copy.nix`), an app's second listener (`services.keisi.listeners`), RustFS object storage for a dev server (`services.keisi.rustfs`, `modules/rustfs.nix`), and the proof that a SQLite app's off-site copy is good (`services.keisi.backupCheck`, `modules/backup-check.nix`) |
| `lib.mkHost { system; hostName; modules; }` | a `nixosSystem` = base + apps + sops |
| `packages.<sys>.keisi-deploy` | the on-box deploy tool |
| `checks.<sys>.keisi-ship` | NixOS VM test of the `ship` user (`nix flake check`; needs KVM) |
| `checks.<sys>.keisi-ship-hub` | NixOS VM test of the `shiphub` user: nonces, approved deploys, replays, every refusal, and the `ship` user beside it (needs KVM) |
| `checks.<sys>.keisi-ship-hub-auto` | NixOS VM test of `keisi.shipHub.automatic`: deploys without an approval on a staging box, their refusals, and none while a production copy is on the box (needs KVM) |
| `checks.<sys>.keisi-ship-hub-guard` | `keisi.shipHub` refuses bad configurations, and `keisi.shipHub.automatic` a production box (evaluation, and `check-keys` on a point off the curve) |
| `nixosModules.hub` | `services.keisi-hub` (`modules/hub.nix`) — keisi-hub itself, on its own host: the phone web app that deploys each merge to the staging box, reviews the build and approves its deploy to production with a security key; behind Caddy with a Tailscale certificate |
| `packages.<sys>.keisi-hub` | the hub (`go/hub`, `go/cmd/keisi-hub`); its build runs the unit tests of every package it is made from |
| `checks.<sys>.keisi-hub` | NixOS VM test of keisi-hub end to end, with real `shiphub` users over ssh, a fake GitHub over TLS and fake AI reviewers: sign-in, a tag's review and approval; a merge that goes to a staging box by itself, its review, the approval for production with one touch, going back, and what happens when a build or a deploy fails (needs KVM) |
| `services.keisi-hub.review` (in `nixosModules.hub`) | keisi-hub-review (`modules/hub-review.nix`, `go/aireview`): AI models' security review and summary of a release, in a service of its own that holds the AI credentials; off by default |
| `packages.<sys>.keisi-hub-review` | that service; its build runs `go/aireview`'s unit tests |
| `checks.<sys>.keisi-hub-review` | NixOS VM test of it against a fake provider: who can use the socket and read the credentials, what the unit and its proxy reach, every kind of bad answer, the Claude Code sandbox, restarts, the daily limit (needs KVM) |
| `checks.<sys>.keisi-hub-review-guard` | `services.keisi-hub.review` refuses bad configurations, and a hub without reviewers has nothing of it (evaluation only) |
| `packages.<sys>.keisi-approve-verify` | checks a keisi-hub approval on a box (`go/approve`); `keisi-approve-testsign` is its test-only signer |
| `checks.<sys>.staging-access` | NixOS VM test of a tailnet-only staging box: firewall, `restrictedClients` and the prodcopy flags, Mailpit's password and relay |
| `checks.<sys>.keisi-stage` | NixOS VM test of `keisi.stagingCopy` (needs KVM) |
| `checks.<sys>.keisi-stage-guard` | `keisi.stagingCopy` refuses to evaluate on a production box (evaluation only) |
| `checks.<sys>.rustfs` | NixOS VM test of `services.keisi.rustfs` and `services.keisi.listeners`: RustFS on loopback with keys made on the box, each app's bucket, bucket-scoped user and env file, a real `app@` start reading it, S3 and STS through Caddy (the user's and the session policy enforced, no anonymous access, no admin API), a dropped app disabled, RustFS down and a reboot, the second listener refused to restricted clients (IPv4, IPv6, uppercase Host), and apps using neither left on the plain template (needs KVM) |
| `checks.<sys>.postgres` | NixOS VM test of `services.keisi.postgres` beside a SQLite app, `keisi-deploy`'s pre-swap `pg_dump`, and the backups against a RustFS node: first-boot stanza, full backup and dump, encrypted WAL archiving, and the check passing when healthy and failing on a down bucket or a stale backup (needs KVM) |
| `checks.<sys>.backup-check` | NixOS VM test of no deploy without a backup: `services.keisi.backupCheck` with a real Litestream and S3 bucket (proven, stopped, bucket down, stamps that prove nothing), `keisi-deploy`'s refusals (74) with the old version still running, `keisi-deploy-without-backup` for one deploy, and `build`/`backup` as `shiphub`; `….backup-check-per-app-users` is the same with `perAppUsers`, `….backup-check-litestream-instances` also with a Litestream per app (`services.keisi.litestreamInstances`) and a second checked app, whose restored copy and credentials the first one's restore cannot read (needs KVM) |
| `checks.<sys>.per-app-users` | NixOS VM test of `services.keisi.perAppUsers` and `dataWriters`: a box switched on and back off with data and a running Litestream, each app kept from the other's files, processes, environment and socket, keisi-deploy's backup, rollback and refusals as the app's user (needs KVM) |
| `checks.<sys>.keisi-stage-per-app-users`, `….postgres-per-app-users`, `….egress-per-app-users`, `….rustfs-per-app-users` | the `keisi-stage`, `postgres`, `egress` and `rustfs` tests with `perAppUsers` on; the others run with it off (needs KVM) |
| `checks.<sys>.per-app-users-guard` | `perAppUsers` and `dataWriters` refuse bad configurations, each with its message; a box without the option keeps `apps` and the plain template; the env-file lock step skips a file that vanished and fails on any other error (evaluation, and the step run against a directory of its own) |
| `checks.<sys>.keisi-ship-hub-per-app-users` | NixOS VM test of a `shiphub` deploy on a `perAppUsers` box through the real keisi-deploy: the app runs as `app-<app>`, and its pre-swap backup is made as that user (needs KVM) |
| `services.keisi.egress` (in `nixosModules.apps`) | per-app outbound allowlists, enforced by the kernel: each app's own loopback address, `keisi-egress` as its only way out, log and enforce modes (`modules/egress.nix`; see "Outbound network") |
| `packages.<sys>.keisi-egress` | the apps' outbound proxy (`go/egress`, `go/cmd/keisi-egress`); its build runs `go/egress`'s unit tests |
| `checks.<sys>.egress` | NixOS VM test of `services.keisi.egress`: enforce mode (only the allowlist, through the proxy; nothing direct, no DNS, no other app's address; a `/run` of its own; the forward), log mode (everything through, logged by the proxy and the kernel, also after a restart), no binding, the probe, keisi-egress down, a switch, an app without it unchanged, and an nftables host (needs KVM) |
| `checks.<sys>.egress-guard` | `services.keisi.egress` refuses bad configurations, and a box without it is unchanged (evaluation only) |
| `templates.app` | `nix flake init -t …#app` — a Go app repo's deploy layer (no per-repo Nix) |
| `templates.infra` | `…#infra` — the box fleet (shared keisi.co + a prod host example) |

## How a deploy works

```
app repo: git push main ─► CI builds CGO-free binary ─► scp to box:/tmp
                                                          └─ ssh: sudo keisi-deploy <app> /tmp/<app>.bin
keisi-deploy on the box:  timestamped release ─► pre-swap sqlite .backup (or pg_dump); none, no deploy (74)
                       ─► flip `current` symlink ─► restart app@<app> ─► poll /healthz over the socket
                       ─► auto-rollback on failure ─► prune
Caddy:  *.keisi.co ─► reverse_proxy unix//run/apps/{subdomain}/app.sock   (no per-app config)
```

### No deploy without a backup

`keisi-deploy` refuses, with exit status **74**, when it cannot make the
pre-swap snapshot: SQLite's `.backup` or `pg_dump` fails, PostgreSQL does not
answer (so whether the app has a database is unknown; not when its SQLite
database was just copied), or the app's user cannot open the data directory.
Nothing is deployed then, the old version never stops, and the new release is
removed. An app that has no database yet deploys. With
[`services.keisi.backupCheck`](#is-the-off-site-backup-good-serviceskeisibackupcheck)
an app's off-site copy can be required as well. The refusal says what to do
about it; when the deploy is itself the repair:

```
sudo keisi-deploy-without-backup <app>
```

lets **one** deploy of that app go ahead, within the hour, however it
arrives. That deploy uses it up whether it needed it or not, still takes its
snapshot if it can, and says loudly (there and in `journalctl -t
keisi-deploy`) that it went ahead. Only root can run it: neither the `ship`
nor the `shiphub` key can.

### keisi-ship's `ship` user

keisi-ship (keisi-infra `tools/keisi-ship`, run on the operator's Macs) does
not use an admin key. It logs in as `ship`, a non-wheel user whose keys
(`keisi.shipKeys`) can only run one forced command:

```
ssh ship@box '<app> <sha256> <commit> <tag> <expect>' < <app>.bin
  sshd ─ forced command ─► keisi-receive       as ship: exactly one of the requests below, <app> in services.keisi.apps
       ─ sudo (one rule) ─► keisi-ship-deploy  as root: one deploy per app at a time (75 if busy);
                                               the app's state must be <expect> (76 if not, nothing read);
                                               reads stdin (512 MiB cap) into a root-only dir under
                                               /var/lib/keisi-ship, checks the SHA-256 (97 if wrong), then
       ─ systemd-run ────► keisi-deploy <app> <file>, in unit keisi-deploy-<app>; on exit 0
       ─ record ─────────► /var/lib/keisi-ship-live/<app>: "<commit> <tag> <when> <release> <sha256>"
ssh ship@box 'live <app>'                      as ship, no sudo, stdin not read: one line,
                                               "keisi-live <app> <commit> <tag> <when>", "… none" or "… unknown"
ssh ship@box '<app> <sha256>' < <app>.bin      legacy (old keisi-ship): deploys, writes no record
```

**The live record** is which commit is live on the box, kept on the box so
every Mac that ships sees the same one; it is the base of the operator's code
review. Only the ship key (through keisi-ship-deploy) and root write it
(`/var/lib/keisi-ship-live`, 0755 root, never aged out); its commit and tag
come from the ship request only, never from the binary or from GitHub.
`<sha256>` is the upload's hash, checked before the deploy. An app's state is
`none` when there is no record and nothing live (no `/opt/apps/<app>/current`
at all); the recorded commit while `readlink /opt/apps/<app>/current` is still
the recorded `<release>` and the file there still hashes to the recorded
`<sha256>`; and `unknown` otherwise: an app deployed before it had a record, a
legacy or manual deploy, a release file changed in place, a record that could
not be written, or a malformed record. `live` prints only commit, tag and
time. A deploy names the state it expects (`<commit>`, `none` or
`unknown`), so a second Mac's stale view is refused instead of overwritten. `commit` is 40 lowercase
hex, `tag` is `vYYYY.MM.DD` or `vYYYY.MM.DD.N`. Exit statuses: 0 live and
recorded (a failed record write is said loudly but stays 0), 2 refused, 75
busy, 74 refused because there is no backup (nothing deployed, above), 76 the
state is not `<expect>`, 97 upload damaged, anything else
keisi-deploy's failure (its own 2, 75, 76, 97 and 255 become 1). Writes and
refusals are in `journalctl -t keisi-ship`.

The key gets no shell, pty, forwarding, scp or sftp (`restrict` plus a
`Match User ship` ForceCommand). A leaked ship key can still deploy a binary
of its holder's choosing to a listed app, and record it as any commit. That binary runs as `apps`, which
every app on the box shares, so it can read and change every app's data and
reach the network; it cannot get root. With `services.keisi.perAppUsers` it
runs as `app-<app>` instead and reaches that app's data only (and still the
network). keisi-deploy does its database backup as the app's user
(`setpriv`), never as root, so symlinks an app leaves under
`/var/lib/apps` cannot steer it. `services.keisi.apps`
lists the apps a box serves (default: the names in `domains`; wildcard-only
apps must be added). Nothing changes until `keisi.shipKeys` is set; `deploy`
and `keisi.adminKeys` stay as they are, for `nixos-rebuild --target-host`.

### keisi-hub's `shiphub` user

keisi-hub is the operator's web service (on its own VM, on the tailnet) for
reviewing and shipping from a phone. Its ssh key reaches `shiphub`, a
second non-wheel user, and that user alone cannot deploy anything. A deploy
needs an approval: a WebAuthn assertion, made with an enrolled security key
(a touch, and by default its PIN), over a statement that names this box,
the app, the binary and a nonce the box issued. The box checks the approval
itself, before it reads the binary. (A staging box can also take deploys
without one: [below](#automatic-deploys-on-a-staging-box-keisishiphubautomatic).)

```
ssh shiphub@box 'live <app>'                   as shiphub, no sudo, stdin not read: the same line as for ship
ssh shiphub@box 'build <app>'                  the same way: "keisi-build <app> <commit> <tag> <when> <sha256>",
                                               "… none" or "… unknown"; <sha256> is the installed binary's
ssh shiphub@box 'backup <app>'                 the same way: is its off-site backup proven? "keisi-backup <app> off",
                                               "… ok <when>", "… bad <when>" or "… bad never"
ssh shiphub@box 'nonce <app>'                  as shiphub, no sudo, stdin not read: "keisi-nonce <app> <nonce>"
ssh shiphub@box 'approved <app> <sha256> <commit> <tag> <expect> <notafter> <nonce> <credid> <authdata> <clientdata> <sig>' < <app>.bin
  sshd ─ forced command ─► keisi-receive-hub     as shiphub: checks the request's syntax, <app> in services.keisi.apps
       ─ sudo (one rule) ─► keisi-hub-deploy     as root, stdin untouched: checks the fields again, then
                                                 keisi-approve-verify (as shiphub-verify, stdin /dev/null):
                                                 builds the statement, checks the time, verifies the assertion;
                                                 then consumes the nonce
       ─ exec ───────────► keisi-ship-deploy     the ship user's deploy: lock, <expect>, SHA-256, deploy, record
```

`build` is the same state as `live`, computed by the same code, with the hash
it has just checked. `backup` is `off` where no check is set up for the app
([below](#is-the-off-site-backup-good-serviceskeisibackupcheck)); otherwise
`<when>` is the last proof and the box says whether that is recent enough, by
the same code that `keisi-deploy` refuses with. It cannot start a check. A box
from before these two refuses them like anything else (2, nothing on stdout).

The request is one line of ASCII, single spaces, at most 4096 bytes.
`<expect>` is the live commit the deploy replaces; it must be a commit
(`none` and `unknown` are refused: a first release, or a box whose state is
unknown, is shipped from the terminal). `<notafter>` is unix seconds, ten
digits, no leading zero. `<nonce>` is 32 lowercase hex, from `nonce <app>`.
The last four fields are base64url without padding: the credential id, the
authenticator data, the clientDataJSON as the browser produced it, and the
DER ECDSA signature (at most 1024, 1024, 2048 and 256 characters). The
signed statement is

```
keisi-approve-v1 <networking.hostName> <app> <sha256> <commit> <tag> <expect> <notafter> <nonce>
```

and the WebAuthn challenge is its SHA-256. The box builds the statement
from its own host name and the request's fields. So `networking.hostName`
must be unique among the boxes that share approval keys: an approval names
one box and every other box refuses it.

**Nonces.** `nonce <app>` takes 16 bytes from the kernel's random source and
records them as an empty file `<app>.<nonce>` in
`/var/lib/keisi-ship-hub/nonces` (0700 shiphub). Before it issues one, it
removes nonce files older than 900 seconds; if 64 unexpired ones exist, it
issues none (75), so a stolen hub key cannot fill the disk. After the
approval verifies, keisi-hub-deploy (root) renames the nonce file into
`/var/lib/keisi-ship-hub/used` (0700 root), where the name must not exist
yet, and checks what it moved: a regular empty file owned by shiphub, made
at most 900 seconds ago. The rename is the consumption, under a lock. Of
two identical requests, only one gets the file. A used nonce stays recorded
under `used/` for a day, long after any approval naming it has expired, so
it is refused even if the file is made again. A nonce is used up whether
or not the deploy then succeeds: a failed deploy needs a new approval.

**Checks.** The box accepts the approval only if `now <= notafter <= now +
900`; the credential id is an enrolled key's; clientDataJSON is one JSON
object with `type` `webauthn.get`, that challenge, exactly `origin`, and
`crossOrigin` absent or false (no duplicate members, nothing after the
object); the authenticator data starts with SHA-256(`rpId`), has UP set,
UV set (unless `requireUserVerification = false`), BE and BS clear (a
hardware key, not a synced passkey), AT clear, and is exactly 37 bytes
unless ED is set; the ES256 signature over `authenticatorData ||
SHA-256(clientDataJSON)` verifies with that key's public key; and then the
nonce is consumed as above. Extension data (ED) is accepted and not read:
the signature covers it and the hub asks for no extensions. Then
keisi-ship-deploy runs as for `ship`, with the box's own keisi-deploy: with
`services.keisi.perAppUsers` the binary runs as `app-<app>` and its pre-swap
backup is made as that user. keisi-approve-verify parses the
request's bytes, so it runs as `shiphub-verify`, a user nothing else runs
as, with no groups, no capabilities and no new privileges.

Exit statuses: 0 live and recorded; 2 malformed (nothing read); 77 the
approval is not valid, not current, or its nonce is unknown, expired or
used (nothing read); 78 the approval could not be checked, which is the
box's configuration (nothing read); 75 from `nonce`: too many unexpired
nonces; otherwise keisi-ship-deploy's own: 74 refused because there is no
backup, 76 the state is not `<expect>`,
97 the upload does not match `<sha256>`, 75 busy. Approvals (with the key's
name and the nonce) and refusals are in `journalctl -t keisi-hub`; the
deploy itself in `journalctl -t keisi-ship`.

The time and the nonce are checked before the upload. keisi-ship-deploy
then allows up to 900 seconds for the binary to arrive, holding the app's
lock. So a deploy can complete up to 15 minutes after its approval was
accepted.

**What this guarantees, and what it does not.** Unless the box has
`keisi.shipHub.automatic` (below), no deploy goes through `shiphub` without
a fresh touch of an enrolled key. Each touch is good for
one statement, once, within 15 minutes of the box issuing its nonce, and
only on top of the live commit it names. A stolen hub key alone can ask
`live`, `build`, `backup` and `nonce`, and nothing more. A stolen hub key plus a captured,
unused approval gives exactly the deploy that was approved, within its 15
minutes, and nothing else.

It does not guarantee that every deploy is one the operator meant. The hub
chooses the challenge and what the operator sees when touching the key. A
compromised hub VM can show an honest-looking review or login screen and
get the touch for its own binary. So the hub VM is trusted for what the
operator is shown, exactly as the operator's Mac is for keisi-ship. The key
and its PIN stop someone who has the hub but not the key; they do not stop
a hub that lies to the operator.

After a suspected hub compromise: remove its key from `keisi.shipHub.keys`
and rebuild every box (the hub can then do nothing on them), check what is
live and what was deployed (`journalctl -t keisi-hub`, `-t keisi-ship`),
rebuild the hub VM, and enrol a new hub ssh key. Rotate the approval keys
too if their PINs could have been seen on the hub. A stronger design, not
built: the box also requires a signature over the binary made by CI (a key
the hub never holds), so that the hub cannot get anything deployed that CI
did not build.

The hub key gets no shell, pty, forwarding, scp or sftp (`restrict` plus a
`Match User shiphub` ForceCommand). shiphub's only sudo rule is
keisi-hub-deploy; it cannot run keisi-ship-deploy, and `ship` cannot run
keisi-hub-deploy. A hub key must not also be a ship key or an admin key
(assertions check both).

The enrolled keys are in the configuration only; nothing at run time adds
one. The box builds them into a root-owned file in the store, one per line:

```
<name> <credid-b64url> <pubkey-b64url>
```

`<name>` is `[a-z0-9-]{1,32}`; `<pubkey>` is the 65-byte uncompressed P-256
point (0x04 || X || Y). The build fails if a key is not on the curve, or if
a name, credential id or public key appears twice. To enrol a key, see
keisi-infra `docs/keisi-hub.md`.

```nix
keisi.shipHub = {
  keys = [ "ssh-ed25519 AAAA... keisi-hub" ];
  approvalKeys = [
    { name = "yubikey-a"; credentialId = "<b64url>"; publicKey = "<b64url>"; }
  ];
  rpId = "keisi-hub.taila70b3f.ts.net";
  origin = "https://keisi-hub.taila70b3f.ts.net";
  # requireUserVerification = true;  (the default: the key's PIN as well as a touch)
  # automatic = true;  (off by default; a tailnet-only staging box only: see below)
};
```

With `requireUserVerification = false` a touch is enough. Such a box still
accepts an approval made with the PIN, so when dropping the PIN, rebuild the
boxes first and the hub, which then stops asking for it, last.

`shipHub` works with or without `keisi.shipKeys`; the upload directory,
the locks and the live records are shared and exist when either is set.
With `keys = [ ]` (the default) nothing changes on the box. A box with only
the hub cannot make a first release: someone has to ship it from the
terminal (or write its record as root) before the hub can deploy on it.

### Automatic deploys on a staging box (`keisi.shipHub.automatic`)

On keisi-home the hub deploys every merge, with no approval. The box has to
allow that (off by default):

```nix
keisi.shipHub.automatic = true;
```

`shiphub` then takes one more request:

```
ssh shiphub@box 'auto <app> <sha256> <commit> <tag> <expect>' < <app>.bin
  sshd ─ forced command ─► keisi-receive-hub        as shiphub: checks the request's syntax
       ─ sudo (a rule of its own) ─► keisi-hub-auto-deploy
                                                    as root, stdin untouched: checks the fields again,
                                                    refuses (79) while a production copy is on the box
       ─ exec ───────────► keisi-ship-deploy        as for an approved deploy: lock, <expect>, SHA-256,
                                                    deploy (backup, health check, rollback), record
```

The fields are as above, and `<expect>` must be a commit: a first release,
or an app whose state is unknown, is shipped from the terminal. Exit
statuses: 2 malformed, or not allowed on this box (nothing read); 79 a
production copy is on the box, or that could not be determined; otherwise
keisi-ship-deploy's own (76, 75, 97, keisi-deploy's, 0). Each one is in
`journalctl -t keisi-hub` as `automatic deploy of …`.

**What it gives away.** On such a box the hub's key alone is enough to run
any binary as any of the box's apps. Whoever has that key, or the hub, or
can get code merged that the hub then deploys, has what
[a leaked ship key](#keisi-ships-ship-user) has: the app's data and keys
(every app's, without `services.keisi.perAppUsers`, which this option does
not require) and the network. So it is for a box whose data is test data.
It gives nothing on any other box: approvals there are checked as before.

**Where it cannot be on.** The configuration does not evaluate:

- without `keisi.shipHub.keys`;
- together with `keisi.stagingCopy`: code nobody approved must not run where
  production data can be loaded;
- on a box that looks like it runs production apps, with the checks
  `keisi.stagingCopy` makes: `keisi.tailnetOnly` off, `services.keisi.domains`
  set, or HTTP or HTTPS open beyond the tailnet (`lib/serves-publicly.nix`).
  Like those, they read the NixOS options, not hand-written firewall rules.
  Litestream is allowed here.

A box without the option has no sudo rule for it, and its scripts are built
without a line of it (`pkgs/automatic-lines.nix`): `auto` is a malformed
request there.

**Production copies.** As a backstop, for a copy loaded before the box was
switched over, an automatic deploy is refused (79) while any
`/var/lib/keisi-staging/prodcopy-*` exists, for any app and whatever it is
(a dangling symlink counts), while `keisi-stage-load` still holds one of its
locks in `/var/lib/keisi-stage` (its marker is yet to come), and when either
directory cannot be read. A directory that does not exist is fine. This is
checked before anything is read; again with the app's lock held, which
`keisi-stage-load` takes too; and again when the upload is complete, just
before the deploy (then 79 means nothing deployed, though the upload was
read). Reset a loaded copy (`keisi-stage-reset <app>`) **before** turning
`keisi.stagingCopy` off: the command, and the timer that resets expired
copies, go with the option. (If it was forgotten, switch back to
`stagingCopy`, reset, and switch again.) Approved deploys and `ship` are not
affected by a copy.

### keisi-hub itself (`services.keisi-hub`)

The hub runs on its own small host on the tailnet (import
`nixosModules.hub` there, not `base`/`apps`). From a phone, at
`https://<hostName>`:

1. **Sign in** with a hardware security key and its PIN (WebAuthn, the
   same enrolled keys as the servers; synced passkeys are refused). The login challenge is SHA-256 of
   `keisi-hub-login-v1 <random>`; an approval's is SHA-256 of a
   `keisi-approve-v1 ...` statement, so neither assertion can stand for the
   other. Sessions last 30 days (`__Host-` cookie; every POST made with a
   session carries its CSRF token and is Origin checked). The three public
   POSTs (`/login/begin`, `/login/finish`, `/enroll/parse`) have no session
   and so no CSRF token: they have the Origin check and a rate limit per
   client address (`/login/finish` is not charged: it needs a challenge
   from `/login/begin`, which is).
2. **Dashboard**: for each app and server, what the server's record says is
   live (`live <app>` over ssh), and what there is to ship. `links` adds
   plain links to other tailnet tools (AppShelf, for iPhone and Mac builds);
   the hub never contacts them. Every hour each server is also asked whether
   the app's off-site backups were proven to be good lately (`backup <app>`),
   if it checks them: "Backups checked 2 h ago", or in red since when they
   are not. A server that has answered before and can't be asked for a day
   counts as a problem too.
3. **Look**: the review page says what changed (an AI's summary), every flag
   that the fixed checks (`go/checks`) or the [AI reviewers](#ai-reviewers-serviceskeisi-hubreview)
   raised and who raised it, and what each of them said: *No concerns*, *2
   concerns*, or *Not reviewed* and why. The full diff is one tap away: the
   sensitive files first, then every file. Nothing here stops a ship; the
   button says what you look past ("Ship with 2 flags, without GPT's
   review"). What a repo or a model wrote is shown only on pages that run no
   script (a CSP with no `script-src`). A diff of more than 200000 lines, one
   with lines before its first file, or one whose files are not the files
   GitHub's comparison lists is refused: use keisi-ship for it.
4. **Ship**: the approve page checks by itself that the build is still the
   right one and the server still runs what the review compares with,
   downloads the build and hashes it, and only then asks the server for a
   nonce (`nonce <app>`), so a refusal before that uses none up. It shows
   the facts, the number of flags, and (folded) the exact statement the key
   will sign. One tap, then the key. The hub sends the request line (as one
   argument after `--`) and the binary to `shiphub`, whose keisi-hub-deploy
   checks the signature and consumes the nonce itself. The job page shows
   the server's output and the outcome in keisi-ship's words; it says "live"
   only when the server's record, asked afterwards, names the commit. The
   server accepts each nonce once, whether or not the deploy works: another
   try needs another touch.

**The normal way: every merge** (`apps.<name>.automatic`). The hub looks at
the app's default branch every minute. When `release.yml` has built its
newest commit, the hub sends that build to the automatic target (the staging
box, with [`keisi.shipHub.automatic`](#automatic-deploys-on-a-staging-box-keisishiphubautomatic))
and asks what is live afterwards. A merge is on the staging box a minute or
two after its build has finished.

- Each commit is deployed **once**, and that is written down before anything
  is sent. Roll the staging box back by hand and it stays there until the
  next merge. A deploy that failed (health check, damaged upload, refused)
  is not tried again by itself: the dashboard offers *Try again*. Nor is one
  that the server refused because there is no good backup (exit 74): the old
  version keeps running, the job page says what to do, and *Try again* is
  enough once the backup is good again. A server
  that is busy, unreachable or holds a production copy ("Paused") is waited
  for. After a stop in the middle of a deploy, the hub asks the server what
  is live before it does anything else.
- **Production is offered exactly one thing**: the build that is live on the
  staging box now, if production runs something older. The server side of the
  hub decides that; the browser only names the app and the server. Before an
  approval the staging box is asked for the SHA-256 of the binary it runs
  (`build <app>`), and GitHub's build must be that very binary, or nothing is
  prepared: the same commit can be built twice, and only one of the two was
  tried. What the hub knows it sent there must agree too, and the box is
  asked once more after the touch. So a box that can't be reached, can't say
  what it runs, or is from before that request ships nothing to production;
  the page says which it is and what to do. It doesn't matter who shipped
  the build to the staging box. As soon as the box gets a newer build, the
  review is out of date and can't be approved.
- The review is made in the background: its fixed checks, the AI reviewers,
  and one notification when they are done, or after 20 minutes without them
  ("waitlist is ready for production: 2 flags"; never a word of a repo or a
  model). You can ship before that.
- **Going back**: *History* offers each release that was confirmed live on a
  production server. The hub compares it with what is live now, warns about
  database changes since (they are not undone), and needs the key and the
  same binary as then. Only as long as GitHub still has that build
  (`retention-days` in release.yml).
- The first release of an app on a server is keisi-ship's. The dashboard
  says so.
- Notifications (Web Push; on an iPhone, add the page to the Home Screen
  first): ready for production, build failed, deploy failed, nothing for two
  hours, each once; and an app's backups: when they are no longer proven, once
  a day while that lasts, and when they are good again.
- GitHub requests: one a minute per app when nothing is new, four while its
  build runs (seven apps: 420 an hour, at the very worst 1,680; a token may
  make 5,000), plus about ten and one per changed file for a new review.
  `automaticPollSeconds` changes the pace.

`apps.<name>.checks` adds the app's own patterns for what decides who may do
what to the fixed checks. They are checked when the system is built, with the
rest of the hub's configuration (`keisi-hub check-config`).

**Without `automatic`** an app ships git tags, as with keisi-ship: the
dashboard shows the newest tag with a finished build, a button makes its
review, and each server is approved for separately. Nothing is deployed by
itself.

The hub adds no guarantee of its own beyond the one above: it is trusted
for what the operator is shown, and a compromised hub VM can show an
honest-looking review and get the touch for its own binary. Its own
checks (login and approval assertions domain-separated and single-use,
repo and model text kept off pages that run scripts, what is reviewed and
what is shipped bound to the same commit and binary) make an honest hub hard
to misuse; they do not protect against a compromised one. Without a touch it
can deploy only to a server that has `keisi.shipHub.automatic`, which no
production server can have.

What it does not do, by design:

- `/login/begin` gives the enrolled keys' credential ids to any tailnet
  device that asks (a key without resident credentials needs them to
  sign).
- Caddy listens on every address; the firewall rule on
  `firewallInterface` (`tailscale0` by default) is what keeps 443 to the
  tailnet, so `firewallInterface = null` exposes the hub on whatever the
  host's own firewall leaves open.

```nix
imports = [ keisi-nix.nixosModules.hub ];
services.tailscale.enable = true;
services.keisi-hub = {
  enable = true;
  hostName = "keisi-hub.taila70b3f.ts.net";        # also the WebAuthn rpId
  apps.waitlist = {
    repo = "Keisi-LLC/waitlist";
    targets = [ "keisi-home" "lcbuild" ];
    automatic = { branch = "main"; target = "keisi-home"; };   # leave out to ship tags
  };
  targets.keisi-home = { host = "keisi-home"; hostKey = "ssh-ed25519 AAAA..."; };
  targets.lcbuild = { host = "lcbuild"; hostKey = "ssh-ed25519 AAAA..."; };
  approvalKeys = [ { name = "yubikey-a"; credentialId = "..."; publicKey = "B..."; } ];
  githubTokenFiles."Keisi-LLC" = config.sops.secrets."keisi-hub/github".path;  # read-only token
  sshKeyFile = config.sops.secrets."keisi-hub/ssh".path;
};
```

**First install.** A security key can only be enrolled on a page served at
the hub's own origin, so the hub comes first, with no keys:

1. Install the hub with `approvalKeys = [ ]` (evaluation warns). It serves
   only `/enroll`; `/login` says no key is enrolled, nobody can sign in, and
   nothing is polled (no ssh to the servers, no GitHub calls).
2. Set a PIN on each key, open `https://<hostName>/enroll`, and enrol it.
3. Add the printed entries to `services.keisi-hub.approvalKeys` and to each
   server's `keisi.shipHub.approvalKeys`, and rebuild both.

Each server needs `keisi.shipHub` with the hub's public ssh key, the same
`approvalKeys`, `rpId = hostName`, `origin = "https://<hostName>"` and the
same `requireUserVerification` (true by default on both). To enroll a key,
set a PIN on it, then open `https://<hostName>/enroll` (no sign-in
needed): it prints the `approvalKeys` entry to add to the configuration,
and refuses a synced passkey (BE or BS set), which the servers would refuse
at approval time; nothing at run time can add a key. State is in `/var/lib/keisi-hub` (0700): sessions (as
hashes), reviews and what was said about them, which commits were deployed
by themselves (`automatic/`), jobs and their output, `history.jsonl`, push
subscriptions. A binary is deleted when its job ends, or its commit is done
with. If the hub stops
during a deploy, the job is recorded as *outcome unknown: check the
server*. Logs: `journalctl -u keisi-hub`.

#### AI reviewers (`services.keisi-hub.review`)

A second opinion on a release from one or more AI models: a list of
security concerns from each, and a plain-language summary from one. It
never approves anything. The diff and the changed files are sent to the
providers named here, without commit messages or authors. What looks like a
password or key is blanked out, and the code around it is sent. A file is
left out if its name says it holds secrets (`.env`), or if it isn't certain
where its secret starts and ends; so are the changes of generated files (templ's `_templ.go`)
when the change is too large with them. The review page lists them, and they
count as a missing review. This is a best effort, not a guarantee (see below). A change that is still over `inputLimit` is not
sent at all ("Not reviewed: too large").

Each review asks every reviewer once, and the summarizer once more: with two
reviewers three of `dailyLimit`'s questions. What can pass (no connection, an
answer cut short) is asked again twice, after 1 and 10 minutes; after a limit,
every hour for as long as the release is on offer. "Ask the AI reviewers
again" on the review page asks whoever did not answer, for instance after a
key was replaced.

```nix
services.keisi-hub.review = {
  reviewers = [
    { id = "claude"; name = "Claude"; kind = "anthropic"; credentialFile = config.sops.secrets."keisi-hub-review/anthropic".path; }
    { id = "gpt"; name = "GPT"; kind = "openai"; credentialFile = config.sops.secrets."keisi-hub-review/openai".path; }
  ];
  summarizer = "claude";
};
```

`expected = [ "Claude" "GPT" ]` names the reviewers every review should have.
One that isn't in `reviewers`, because its key was never set up, is then
listed all the same ("Not reviewed: no key set up") and counts as a missing
review on every page and in the notification, also when there is no reviewer
at all. It is empty by default. A review keeps whom it was made with: a key
set up later counts from the next one, or from "Ask the AI reviewers again"
if nobody had answered.

`kind = "claude-code"` runs the unmodified Claude Code program with your
own Claude subscription, through a token from `claude setup-token`; it is
unfree (`nixpkgs.config.allowUnfreePredicate`). The other options are
`model` (null: the provider's recommended one), `dailyLimit`, `inputLimit`,
`maxConcurrent` and `timeoutSeconds`.

- **No answer is never "no concerns".** A review counts only when the
  provider says the message is finished and the reply is exactly the JSON
  document asked for, ending in the words that say the whole change was
  reviewed. Cut short, refused, empty, malformed, over a limit or too large
  to send whole is shown as *not reviewed* (`go/aireview/client`, whose zero
  value is that).
- **A hostile diff gets nowhere.** The models have no tools. The service has
  its own user, holds only the AI credentials, and lives in a network
  namespace whose one way out is a keisi-egress that connects to the
  configured providers' API hosts and nothing else. Claude Code, which would
  put the content of a file mentioned as `@/path` into the conversation, has
  that turned off and runs under Landlock, which lets it read the Nix store
  and its own empty directory. What a model writes is cut to printable ASCII
  with its web addresses broken up, and a reply holding a piece of a
  credential is thrown away.
- **Secrets are filtered as well as a program can tell them.** Found are the
  known forms of keys and tokens, logins in addresses, long random strings,
  and what a setting called `password`, `token`, `apiKey` and the like is
  given, unless that is clearly something else: a label, a name, a
  placeholder, a path. Not found, for instance: a password under a name that
  doesn't say so, in a sentence of a comment or document, shorter than six
  characters, or one that reads like a name or a message (`my-secret`). A
  password in the code can reach the providers, and everyone who reads the
  repository has it anyway: keep them out of the code.
- A model can still miss things, or be talked out of mentioning them by the
  code it reads. It is a second opinion, not a check.

The hub talks to it over `config.services.keisi-hub.review.socket`, which
only the `keisi-hub` user can open. Logs (who was asked, about which
commit, how it ended; never a diff or an answer): `journalctl -u
keisi-hub-review -u keisi-hub-review-egress`. After replacing a credential,
restart `keisi-hub-review`.

### Production copies on the staging box (`keisi.stagingCopy`)

To test a big migration against real data, the operator loads a copy of a
production SQLite database into a **staging** app on keisi-home, with
keisi-infra `tools/keisi-stage-copy <app>` (run on the Studio). Off unless
enabled; for a tailnet-only staging box (keisi-home, see
[below](#a-tailnet-only-staging-box-keisi-home)) only:

```nix
keisi.stagingCopy.enable = true;
keisi.stagingCopy.apps = [ "sharedgrove" "citadel" ];   # each in services.keisi.apps, APP_STAGING=1 in its env file
```

The marker it writes is `restrictedClients`' production-copy flag: while it
exists Caddy refuses Forge that app, and the Mailpit UI until
`systemctl start keisi-mailpit-purge` (which a reset reminds you of).

```
ssh deploy@keisi-home sudo keisi-stage-load <app> <sha256> < <app>.db
  root-only work dir under /var/lib/keisi-stage: size cap, SHA-256, PRAGMA integrity_check (read-only, -safe)
  → marker /var/lib/keisi-staging/prodcopy-<app> (loaded=…, expires=…; Caddy refuses Forge while it exists)
  → mask app@<app> for this boot (nothing restarts it meanwhile), stop it
  → `<live binary> staging-scrub <copy>` as the app's user in a transient unit: no network, the copy
    still in the root-only dir (bound in), nothing else writable, the app's env file and
    APP_ENV plus APP_STAGING=1; it must exit 0 AND print `staging-scrub: ok` last on stdout;
    then VACUUM, rollback mode
  → into place as <app>.db, the previous db kept in stage-previous/ for this one load
  → unmask, start app@<app>, health-gated as keisi-deploy does
sudo keisi-stage-reset <app>     staging-seed into the root-only dir first → mask, stop
                                 → delete everything under /var/lib/apps/<app> → seed in place
                                 → remove the marker → unmask, start
keisi-stage-expire.timer         every 10 min (and after a clock jump or boot): reset any app
                                 whose marker has expired (default 3 days) or cannot be read
```

Any failure leaves the app stopped or on its previous database, never on an
unscrubbed copy; `journalctl -t keisi-stage` has every step. Exit statuses: 0
done, 2 refused, 75 busy (another load, reset or keisi-ship deploy of the
app), 97 the upload is damaged or unsound, 1 failed (the message says what
state the app is in).

- **Which apps.** Each must be in `services.keisi.apps` and flagged
  `APP_STAGING=1` (in `/etc/apps/<app>.env` or on its unit): a reset deletes
  its whole data directory. A reset of an app with a production-copy marker
  goes ahead without the flag, so a copy can always be taken away.
- **The binary.** The live binary is `/opt/apps/<app>/current` (a
  root-owned release under `/opt/apps/<app>/releases/`). It must contain the
  text `staging-scrub` (and `staging-seed` for a reset), or the load is
  refused before anything is read: an older binary might ignore an unknown
  subcommand and exit 0, leaving the copy unscrubbed. SharedGrove's binary
  lacks them for now, so its loads are refused.
- **The scrub contract.** `<app> staging-scrub <db-path>` refuses unless
  `APP_STAGING=1` is in its environment, migrates the copy to the binary's
  schema first, then scrubs, and on success prints exactly
  `staging-scrub: ok` as its last line on stdout. The load fails unless it
  exits 0 **and** that line is last **and** it leaves a regular file (not a
  symlink) at the path; the app is not started on the copy. Root never
  opens anything the scrub or seed could have changed: the copy is read in
  the sandbox and reaches the app's directory as bytes on a pipe.
  So the copy is migrated by the **live** binary: to test a new migration
  against it, load the copy while the old release is live, then ship the
  new one.
- **The scrub's environment.** It (and `staging-seed`) runs with what
  `app@<app>` runs with: `EnvironmentFile=-/etc/apps/<app>.env`, read by
  systemd as root (so the file stays root-only, and its values are on no
  command line and not in `systemctl show`), `APP_ENV` and
  `APP_TRUSTED_PROXY`; plus `APP_STAGING=1`, `APP_DB=<the copy>` and an
  `APP_ADDR` inside the sandbox, set through `env(1)` so the env file
  cannot change them. Still no network; `/var/lib/apps`, `/run/apps` and
  `/etc/apps` are hidden from it.
- **A reset with no seed** (no live binary, no `staging-seed`, or it fails)
  changes nothing, unless a production copy is loaded: then the copy is
  deleted all the same, the marker removed and the app left stopped.
- **Locks.** One load or reset per app at a time; a load and a reset also
  take keisi-ship's per-app deploy lock (`/var/lib/keisi-ship/<app>.lock`)
  when `keisi.shipKeys` is set, so no deploy restarts the app half-way.

It **refuses to evaluate** unless the box is a tailnet-only staging box, and
on any box that looks like it runs production apps (assertions in
`modules/staging-copy.nix`, tested by `checks.<sys>.keisi-stage-guard`; with
it enabled, keisi-infra's keisi-home evaluates cleanly and keisi-ovh and
bresson-prod fail all five):

- `keisi.tailnetOnly` off;
- `services.keisi.restrictedClients` unset (the marker would keep no one out);
- any `services.keisi.domains` entry (apps on their own public domains);
- HTTP or HTTPS (80/443, TCP or UDP, ports or ranges) open globally or on any
  interface but `tailscale0` and `lo`, a trusted interface other than those,
  or no firewall;
- Litestream (`services.litestream` or `services.keisi.litestreamInstances`)
  replicating a staging app's database or a directory holding it
  (that is where production lives, and the bucket would keep the copy after
  the reset).

These read the NixOS options only: hand-written firewall rules
(`extraCommands`, raw nftables) and other backup tools are not seen. See
`modules/staging-copy.nix` and `pkgs/keisi-stage.sh`.

Boxes themselves change rarely; when they do:
`nixos-rebuild switch --flake .#keisi --target-host deploy@<ip> --elevate=sudo`.

## The on-box contract (what `apps.nix` and `keisi-deploy` agree on)

```
/opt/apps/<app>/current            symlink → live release binary
/var/lib/apps/<app>/<app>.db       SQLite DB (+ backups/)
PostgreSQL database <app>          instead, for apps in services.keisi.postgres.databases
/var/lib/apps/<app>/backups/       pre-swap snapshots: <app>-<ts>.db or <app>-<ts>.dump
/var/lib/keisi-backup-check/<app>  when its off-site copy was last proven (services.keisi.backupCheck)
/run/apps/<app>/app.sock           the socket Caddy proxies to
/etc/apps/<app>.env                optional secrets (EnvironmentFile)
app@<app>.service                  the per-app unit (from one template)
```

Injected env: `APP_ADDR` (the socket), `APP_DB`, `APP_ENV` (`staging`|`prod`),
`APP_TRUSTED_PROXY=true`. Apps listen on `APP_ADDR` (unix when it's a path).
An app listed in `services.keisi.postgres.databases` also gets
`APP_DATABASE_URL` — see below.

## Per-app users (`services.keisi.perAppUsers`)

Off by default: every `app@` instance runs as the one `apps` user, so any app
can read and change every other app's data and read every other app's keys
from `/proc/<pid>/environ`. On:

```nix
services.keisi.perAppUsers = true;
services.keisi.dataWriters.purse = [ "litestream" ];   # only if something else writes an app's data
```

- **Users.** Each app in `services.keisi.apps` gets a system user and group
  `app-<app>` (the name must be a valid user name of at most 31 characters,
  and must not itself start with `app-`). `apps` is no longer declared. An
  app not in the list has no user, so keisi-deploy refuses it before
  touching anything and `app@` skips it: **adding an app needs a rebuild of
  the box first.**
- **What it separates.** `app@<app>` runs as `app-<app>`, may write
  `/var/lib/apps/<app>` only, and sees no other user's processes
  (`ProtectProc=invisible`). `/var/lib/apps/<app>` and `/run/apps/<app>`
  are the app's (0750); `/var/lib/apps` and `/etc/apps` are root's, 0711
  (an app reaches its own directory but cannot list the others). The env
  files, `/etc/apps/*.env`, are made root's and 0400 at boot, at each switch
  and at each app start, however they were written; systemd reads them as
  root. Until then a file written with a looser mode (`sudo tee` makes
  0644) is readable by every user on the box (`/etc/apps` is 0711 and the
  names are known), so write them 0400 (`install -m 0400`) or through
  sops-nix. A file an app reads itself (an
  allowlist) goes in `/etc/apps` under any other name, `root:app-<app>`,
  0640. An app's database role is refused on every other database.
  keisi-deploy's backups and `pg_dump`,
  keisi-stage's load, reset and sandboxed scrub and seed, and the PostgreSQL
  peer map use the app's user.
- **What it does not.** The binaries under `/opt/apps` (world-readable), the
  network, and what the box serves to everyone on loopback (Mailpit's SMTP,
  RustFS, the PostgreSQL socket: guarded by their own credentials and the
  peer map).
- **Caddy.** Its unit gets every `app-<app>` as a supplementary group, so it
  reaches each `/run/apps/<app>` socket (the second listener's too), and
  `/var/lib/apps` is made inaccessible to it, so the group gives it no
  app's data. It can still read the files in `/run/apps/<app>`, which hold
  only the sockets, and any file in `/etc/apps` given to an app's group
  (`root:app-<app>`, 0640): every app's, since it is in every group.
  On a shared box (`wildcardDomain`) its admin API moves from localhost:2019
  to a unix socket only Caddy and root can open: there, any app could read
  the DNS token and route another app's domain to itself. The switch
  restarts Caddy.
- **The switch.** Turning it on (or off) starts every deployed app, also
  one that was stopped on purpose. On
  its first start as a new user, systemd changes the owner of everything
  under `/var/lib/apps/<app>` to that user (systemd.exec(5),
  `StateDirectory=`: "If the specified directories already exist and their
  owning user or group do not match the configured ones, all files and
  directories below the specified directories as well as the directories
  themselves will have their file ownership recursively changed").
  Switching back off is the way back, to `apps`. A deployed app that is not
  in `services.keisi.apps` (the option off, keisi-deploy takes any name)
  has no user, so it **stops at the switch** and is not started again
  (`journalctl -u keisi-apps-boot` names it): compare `ls /opt/apps` with
  `services.keisi.apps` before switching. A deploy before an app's first
  start since the switch is refused (74): its directory is not the app's
  yet, so it could not be backed up. The refusal says what to do: start the
  app (`sudo systemctl restart app@<app>`), or, for data put there before any
  release, give it to the app's user by hand.
- **Your own uses of `apps`.** Anything the host itself runs as `apps` (a
  Litestream or backup unit, a tmpfiles rule pre-making an app's directory
  as `apps`, an admin wrapper) must move in the same change. A tmpfiles
  rule that owns `/var/lib/apps/<app>` as `apps` would also stop the
  recursive change above. A unit that has to write an app's data runs as a
  user of its own, listed in `dataWriters.<app>`: it joins `app-<app>`, the
  app's directory becomes 2770 (setgid), and at each start of `app@<app>`
  what the app owns there and the group can already read is made
  group-writable, as the app, so a Litestream directory left from `apps`
  needs no manual step; what has no group permission at all (a 0600
  `pg_dump`, a 0700 directory) stays private. So does the database
  keisi-stage-load or -reset puts in place: it is 0600, and the writer
  cannot open it until the app's user makes it group-readable (`chmod
  g+r`; the next start shares it). A writer must fail loudly when it cannot
  open the database, never carry on quietly (keisi-infra's do). Run such a unit with
  `UMask=0007`, and restart it once after it is first added to the group.
  The group gives the writer more than the data: `/run/apps/<app>` and the
  app's sockets in it (0770), so it can talk to the app directly, behind
  Caddy and its gates (`restrictedClients`, Mailpit's password), to an
  app that trusts the forwarding headers it is sent
  (`APP_TRUSTED_PROXY=true`); and any `root:app-<app>` 0640 file in
  `/etc/apps`.
  **One writer per app** (`litestream-<app>`; a user listed for two apps is
  refused): a writer follows what the app plants in its directory (its
  database replaced by a symlink into another app's), so a user in two
  apps' groups joins them. A writer should not follow symlinks where it can
  avoid it, and writes its output (replicas, snapshots) outside the app's
  directory.
- **With egress** (`services.keisi.egress`). Nothing changes there: its
  identity is the cgroup and the address. An app in enforce mode gets its
  own `/run` with `/run/apps/<app>` bound in, still `app-<app>`'s, so
  Caddy reaches it through the group; the probe runs as `app-<app>`.
- **keisi-ship and keisi-hub** deploy through the same keisi-deploy, so the
  same applies to them.

`checks.<sys>.per-app-users` switches a box with live data and a running
Litestream on and back off and checks each of these.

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
  mailpit = {
    enable = true;
    relayEnvironmentFile = config.sops.secrets.mailpit-relay.path;
    uiAuth.hashFile = config.sops.secrets.mailpit-ui-hash.path; # owner caddy; `caddy hash-password`
  };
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
  reaching Caddy gets everything, except that the Mailpit UI asks them for
  a password.
- **`services.keisi.mailpit`**: SMTP on 127.0.0.1:1025 for every app; the UI
  at `mail.<wildcardDomain>` through Caddy. Every client but the
  `restrictedClients` (which get it read-only, without one) gives a password
  for every request there: Caddy `basic_auth` against the bcrypt hash in
  `uiAuth.hashFile` (required; a Caddy-readable file, e.g. a sops secret
  with `owner = "caddy"` and `restartUnits = [ "caddy.service" ]`). The UI
  is on a unix socket that only Mailpit, Caddy and root can open, never a
  TCP port, and Caddy's admin API moves from localhost:2019 to a unix socket
  only Caddy and root can use, so nothing on the box (the apps included)
  can go around Caddy or reconfigure it.
  Recipients matching the
  allowlist are relayed at once, the rest held for a release in the UI. The
  relay host, credential and allowlist are one root-only environment file
  (format at the top of `modules/mailpit.nix`; single-quote the regex, or
  systemd drops its backslashes).
- **`keisi.healthcheck`**: a timer that pings a healthchecks.io URL read
  from a file.
- The wildcard vhost now finds the app label from the domain's length, so
  `*.staging.keisi.dev` routes `sharedgrove.staging.keisi.dev` to
  `sharedgrove` (it used `labels.2`, right only for two-label domains).

### A second listener (`services.keisi.listeners`)

```nix
services.keisi.listeners.bresson-admin = { app = "bresson"; envVar = "APP_ADMIN_ADDR"; };
```

`bresson-admin.<wildcardDomain>` goes to `/run/apps/bresson/bresson-admin.sock`,
and `app@bresson` (only that instance, through a drop-in) gets
`APP_ADMIN_ADDR=/run/apps/bresson/bresson-admin.sock`, so the app opens it
beside its `app.sock`. `restrictedClients` are refused these names: a second
listener is usually an admin. Shared box (`wildcardDomain`) only. With no
listeners and no RustFS, the wildcard vhost and every `app@` unit are exactly
what they were.

### Object storage on the box (`services.keisi.rustfs`)

```nix
services.keisi.rustfs = {
  enable = true;
  apps.bresson = { };                     # bucket "bresson"; S3_ENDPOINT, S3_REGION, S3_BUCKET, S3_ACCESS_KEY_ID, S3_SECRET_ACCESS_KEY
  apps.citadel.envNames = {               # the same five things under an app's own names (null: left out)
    endpoint = "R2_ENDPOINT"; region = null; bucket = "R2_BUCKET";
    accessKey = "R2_ACCESS_KEY_ID"; secretKey = "R2_SECRET_ACCESS_KEY";
  };
};
```

For a dev server (keisi-home), where cloud buckets are not used (keisi-handbook
`docs/plans/agent-safe-environments-execution.md`, "Later decisions",
2026-12-08). RustFS (upstream's static build) runs as its own user on
`127.0.0.1:9000` and is served at `https://s3.<wildcardDomain>` through the
wildcard vhost, so presigned links and STS credentials work from browsers and
phones on the tailnet. STS (`AssumeRole`) is on, as RustFS ships it: Bresson
gives each account a key of its own that way.

- **Keys.** The root key pair is made on the box at first start
  (`/var/lib/keisi-rustfs/root-*-key`, 0600 in a 0700 directory) and is never
  in a repository or sops. Only `keisi-rustfs-apps` uses it; no app gets it.
  Data is in `/var/lib/keisi-rustfs/data`.
- **Apps.** For each app in `apps`, `keisi-rustfs-apps` (at boot and on
  switch) makes its bucket and a RustFS user, `keisi-app-<app>`, whose policy
  allows that bucket and nothing else: no other bucket, no new bucket, no
  admin API. The user's secret is made once
  (`/var/lib/keisi-rustfs-apps/<app>.secret`, root, 0600). It then writes
  `/run/keisi-rustfs/<app>.env` (root, 0400): the endpoint, region, bucket and
  that user's key pair. `app@<app>` loads it after `/etc/apps/<app>.env`, so
  those values win over the same names there.
- **STS.** The app's user is its `AssumeRole` parent, so temporary keys are
  that user's policy narrowed by the session policy: at most the app's
  bucket, even if the app sends no session policy. That caps what keys and
  links that leave the box can open. Between apps on the box it is
  separation only with `perAppUsers`: otherwise they all run as `apps` and
  each can read the others' keys from `/proc/<pid>/environ`. The env file
  itself is root's either way (systemd reads it before dropping to the
  app's user).
- **Dropping an app** from `apps` removes its env file and disables its user
  at the next switch or boot; its bucket and data stay.
- **RustFS down.** `keisi-rustfs-apps` waits a minute for RustFS, then fails
  with a message. `app@<app>` wants it but does not require it, so app
  starts finish: with the env file from before, or failing without one.
- **Who reaches it.** `restrictedClients` reach `s3.<wildcardDomain>` unless
  `restrictedClientsMayReach = false`: what they can open there is decided
  by keys and presigned links, which only the apps hand out.
- RustFS's web console is off. No backups: a dev server's files are dev data.

## Outbound network (`services.keisi.egress`)

Agents write most of the apps' code, and a malicious change is hard to spot in
review. With an egress allowlist, even a malicious build of an app can talk
only to the hosts that app legitimately needs, so it cannot carry the box's
data anywhere else. The kernel enforces it, not the app.

```nix
services.keisi.egress.apps.citadel = {
  address = "127.0.10.1";                        # its own, never reused
  mode = "log";                                  # a week of this, then "enforce"
  allow = [
    "keisi-citadel.s3.us-west-004.backblazeb2.com" # host (port 443) …
    "api.resend.com"
    "nominatim.openstreetmap.org"
    # "smtp.example.com:465"                     # … or host:port
  ];
  forwards."1025" = "127.0.0.1:1025";            # Mailpit's SMTP (staging box)
  # runPaths = [ "/run/secrets/citadel-key" ];   # enforce: more of /run, read-only
};
```

Apps not listed are not changed in any way (no drop-in, no variables, no
filter). Every listed app must be in `services.keisi.apps`; entries are checked
when the box is built (an address in `127.0.10.1`–`254` that no other app has,
lowercase names, a port 1–65535, no wildcards, no URLs).

**How it works** (`modules/egress.nix`, `go/egress`):

```
app@citadel ──CONNECT──► 127.0.10.1:3128 ──► keisi-egress ──► keisi-citadel.s3…:443
  only 127.0.10.1 is        the allowlist, public addresses only,
  reachable (enforce)       the TLS server name must be the host asked for
            ──TCP──────► 127.0.10.1:1025 ──► 127.0.0.1:1025 (a forward)
```

- **An address per app.** Each listed app has its own loopback address,
  `address`, in `127.0.10.1`–`254`. It is required, not derived, so that
  adding an app never moves another one's. Not `127.0.0.1`: that would open
  every loopback service on the box. The app is told it in
  `KEISI_EGRESS_ADDR`, and gets `HTTPS_PROXY`/`https_proxy` =
  `http://<address>:3128` and an empty `NO_PROXY`; Go's `net/http` and the
  AWS SDK use these on their own.
- **enforce: the network.** `app@<app>` gets `IPAddressDeny=any` and
  `IPAddressAllow=<address>/32`: BPF on the unit's cgroup, which no process of
  the app can lift. It reaches its own address and nothing else over IP, so
  no DNS either; the proxy resolves names, and only names on the list. A
  direct connection is dropped: the app sees its connect time out.
- **enforce: a `/run` of its own.** Unix sockets are not IP, and a local
  daemon that makes requests for its clients is the network by another road
  (nscd and resolved look names up, D-Bus, tailscaled's API). So the app gets
  an empty, read-only `/run` (`TemporaryFileSystem`) with only these bound
  back in: `/run/apps/<app>` (its sockets, at the same path, so Caddy and the
  health gate reach them), `/run/systemd/journal`, `/run/postgresql` if it
  has a database (`services.keisi.postgres.databases`; PostgreSQL then keeps
  its runtime directory across restarts, `RuntimeDirectoryPreserve`, so the
  bind mount keeps showing the live socket), and the app's `runPaths`,
  read-only. A daemon that restarts does not come back into it. `/nix/var`
  is hidden the same way: nix-daemon would fetch any URL for it. The app
  also gets a PID namespace and `/proc` of its own (`PrivatePIDs`):
  otherwise `/proc/<pid>/root` of any process with the same uid (another
  app, with the shared `apps` user) would lead back into the full `/run`.
  The app is PID 1 there, so it must handle SIGTERM (Go:
  `signal.NotifyContext`); one that does not exits with status 2 on stop
  instead of by the signal (keisi-deploy resets a failed state before each
  restart, so deploys are not affected). If PostgreSQL's `/run/postgresql`
  is missing, the bind fails and the app does not start (it fails closed;
  it is ordered after PostgreSQL). Env files
  (`EnvironmentFile`) are read by systemd before the sandbox and need
  nothing. An app that reads something else under `/run` at run time (a sops
  secret by path, say) needs it in `runPaths`; log mode does not show this,
  so check before switching to enforce.
- **No binding.** Every listed app gets `SocketBindDeny` (cgroup bind
  hooks): in enforce mode `any`, no `bind()` of any IP address or port; in
  log mode TCP only, so that UDP clients that bind explicitly (HTTP/3, say)
  work as before. Apps listen on unix sockets, which are not affected. So no
  listed app can take another app's proxy address or forward.
- **The probe.** Before an app in enforce mode starts, `keisi-egress probe`
  runs as the app, in its sandbox: a datagram to `127.0.0.1` and a `bind()` of
  its own proxy port must both fail with `EPERM` (the IP and bind filters are
  in force; `EADDRINUSE` would mean no bind filter), and a connection to its
  own proxy port must succeed (so the refusals are the filters, not a broken
  sandbox). Anything else, and the app does not start. In log mode the probe
  only warns (it checks the TCP bind denial and the connection).
- **keisi-egress** (one service, `DynamicUser`, no capabilities). systemd
  holds every app's proxy port and forwards for good (`keisi-egress.socket`,
  socket activation): they stay bound while keisi-egress restarts or is
  stopped, and a connection starts it again. It tells the apps apart by the
  address a connection arrived on. It proxies `CONNECT` only, to `host:port`
  pairs on that app's list. It refuses an IP address unless that address is
  listed. It resolves the name itself (as a rooted name, `host.`, so no
  search domain applies), refuses loopback, private, link-local,
  CGNAT/tailnet, documentation and reserved addresses unless the app's
  `privateNetworks` include them (default: none), and connects to the
  address it checked. The first bytes through the tunnel must be a TLS
  ClientHello whose server name (SNI) is the host asked for, and not an
  encrypted one (ECH). Nothing is decrypted. Plain-HTTP proxying is refused.
  Per app: at most `maxConnsPerApp` (128) connections, 10 s for the request
  and the ClientHello, 10 s to connect, `idleTimeoutSeconds` (300) idle.
- **log.** The same proxy, variables and bind filter, no IP filter, the usual
  `/run`. The proxy lets everything through and logs what enforce would
  refuse as `decision=would-refuse`. The kernel logs what goes around the
  proxy: an nftables rule per app, matched by its cgroup, logs each new
  connection it opens (rate-limited) except to its own address.
- **The nftables tables.** Two tables of their own, outside
  `networking.firewall`, so they work the same beside the default iptables
  firewall (which these hosts use) or an nftables one. They never accept
  anything for another table, so they open nothing.
  - `inet keisi-egress-guard`: a new connection to `127.0.10.0/24` is refused
    unless it is TCP to an app's proxy port or forward. Without it, an app
    could reach every service listening on `0.0.0.0` (sshd, Caddy) at its
    own address. It is static. With `networking.nftables` on, it is one of
    `networking.nftables.tables`, loaded in the same transaction as the rest
    of the ruleset (and its flush), so it is never absent across a reload.
    Otherwise `keisi-egress-nft` loads it, and replaces it in one
    transaction on each switch.
  - `inet keisi-egress-log`: log mode's rules. nft turns a cgroup path into
    the cgroup's id when it loads a rule, and a restarted app has a new
    cgroup, so the table is rebuilt in one transaction, under a lock: at
    each start of an egress app (as root, before its process), at boot, on
    switch, and after `nftables.service` reloads or restarts (which, with
    `flushRuleset`, deletes every table). Rebuilds take a lock that only
    root can open (`/var/lib/keisi-egress-nft/lock`), so no app can stall
    them, and go on without it after 10 s; `keisi-egress-nft` times out
    after 60 s, so it never hangs a boot or a switch.

  An app in enforce mode does not start unless the guard is in place.
- **Logs.** keisi-egress writes one line per connection. Connections that
  reached an upstream are always logged: allowed ones, and log mode's
  `would-refuse` ones that went through (what a rollout is read from); each
  needs a real upstream and TLS handshake. Allowed forward connections need
  only a local service that accepts, so they are limited per app, generously
  (a burst of 200, then 50 a second). Refusals, failures and lines about
  connections that could not even be read are limited per app (a burst of
  50, then 5 a second). What is dropped is counted, with up to five of its
  targets (the first ones and the latest), and appears as `suppressed=<n>
  suppressed_targets=…` on the next such line for that app, or on a
  `decision=suppressed` line once the app has been quiet for 10 s. A
  connection that sends nothing and closes (a port check) is not logged.
  journald's own rate limit stays on (not `LogRateLimitIntervalSec=0`): it
  is the box-wide backstop. Note that it applies to the whole of
  keisi-egress's output, not per app (journald's default: 10,000 lines in
  30 s per service). The per-app limits keep any one app's refusals and
  forwards to at most 55 lines a second after their bursts, well under
  that; but enough apps at their limits together, or an app making
  allowed CONNECTs in bulk (which needs upstreams that answer), can still
  push keisi-egress past it, and journald then drops lines of every app
  alike (and says how many).
- **Users.** The identity is the cgroup and the address, never the Unix
  user, so this works with the shared `apps` user and with a user per app.

**What an app must do.** Use HTTPS, through the proxy variables, to names on
its list. If a client ignores the variables, set the proxy in it. For SMTP,
use a forward: point the app's SMTP host at `$KEISI_EGRESS_ADDR` instead of
`127.0.0.1`. SMTP with STARTTLS cannot go through `CONNECT`: the server
speaks first, and the tunnel must start with a ClientHello. Implicit TLS
(465) can. For S3, use virtual-hosted-style URLs (`UsePathStyle = false`)
and list the bucket's own name; see the risks below. Anything else breaks in
enforce mode: plain HTTP, the app's own DNS lookups (MX, SRV), NTP, UDP,
listening on TCP, and reading under `/run` what is not bound in.

**Rollout, per app.**

1. Add the app with an `address`, `mode = "log"` and what you expect it to
   need. Run it for a week of real use.
2. Read what it did:
   ```sh
   journalctl -u keisi-egress -o cat --since -7d | grep 'app=citadel '      # every connection
   journalctl -u keisi-egress -o cat --since -7d | grep 'app=citadel ' \
     | grep decision=would-refuse | grep -o 'target=[^ ]*' | sort | uniq -c | sort -rn
   journalctl -k --since -7d --grep 'keisi-egress direct app=citadel '      # around the proxy (DST=, DPT=)
   ```
   Each proxied connection is one line when it ends: `app`, `mode`, `kind`
   (`connect` or `forward`), `target`, `decision` (`allowed`, `refused`,
   `would-refuse`), `reason`, `remote` (the address dialled), `error`,
   `bytes_up`, `bytes_down`, `duration_ms`, and `suppressed` when refusals
   were dropped before it. A long-lived connection shows up when it closes.
3. Add what is legitimate to `allow`. Fix anything that goes around the
   proxy: it will stop working under enforce. List in `runPaths` what the
   app reads under `/run`.
4. Set `mode = "enforce"`, and keep reading the log for refusals.

**Residual risks.** Enforce narrows where data can go. It does not stop it
reaching anyone who can read from an allowed destination:

- **Shared services.** An allowed name that serves many customers serves the
  attacker too. `s3.us-west-004.backblazeb2.com` accepts requests for any
  bucket, including one the attacker owns, with the attacker's key. List the
  bucket-specific name (`<bucket>.s3.<region>.backblazeb2.com`) and use
  virtual-hosted-style requests. The same goes for any API that accepts
  someone else's credentials (`api.resend.com` with the attacker's API key).
- **Fronting inside TLS.** The proxy sees the TLS server name, not the HTTP
  `Host` header inside the encrypted session. On a multi-tenant CDN
  (Cloudflare, CloudFront, Fastly), a request for an allowed name can carry
  another customer's `Host` and may be routed there. Prefer names that are
  not on such front ends. ECH is refused, but the `Host` header cannot be
  checked.
- **Email.** An app that may send mail (an email API, an SMTP relay, or
  Mailpit's relay through a forward) can mail data to any recipient that
  relay accepts. On the staging box Mailpit holds everything that is not on
  its own allowlist. In production, the mail API is an open channel.
- **Other apps.** With the shared `apps` user, an app can reach other apps'
  files (`/var/lib/apps`), so it can hand data to an app in log mode, one
  not listed, or one with a wider list. (An app in enforce mode no longer
  sees the others' sockets under `/run/apps` or their processes.) With
  per-app users (`services.keisi.perAppUsers`) it cannot: each app has its
  own directory, sockets and processes. The full benefit needs both, and
  every app on the box in enforce mode.
- **What is still reachable without IP.** PostgreSQL's socket, for an app
  with a database (and PostgreSQL can be made to connect out, by a superuser
  only; the app's role is not one), `runPaths`, and abstract-namespace unix
  sockets, which are not files and which a mount namespace does not hide
  (only a network namespace would). A local service listening on an
  abstract socket that fetches URLs for its clients would be a way out. On
  the VM test's box (base + apps + PostgreSQL + Caddy) the only abstract
  socket is systemd-udevd's own datagram socket, for its workers, and the
  test checks there is no abstract stream listener; on a real box, check
  with `ss -xlpH | grep ' @'`.
- **An app not listed can take an unused address.** `SocketBindDeny` is on
  listed apps only (unlisted apps are not changed at all), and systemd binds
  only the addresses in use. So an unlisted app could bind an address in
  `127.0.10.0/24` that no listed app has yet, and serve whatever app is
  later given that address, until the switch that adds it (the socket unit
  then fails to start, and keisi-egress with it, rather than share). It
  cannot take an address in use: systemd holds those, also while
  keisi-egress is down. The same goes for the moment of a switch that
  changes `keisi-egress.socket` (an app or forward added or removed): the
  socket unit is stopped and started, and in that moment only an unlisted
  app could bind. Listing every app on the box (log mode is enough) closes
  this.
- **Log mode is not a boundary.** It resolves any name (DNS carries data
  out) and passes everything. It only shows what enforce would do.
- **Short gaps.** On an iptables host the guard is replaced in one nft
  transaction, so it is never absent; on an nftables host it is part of the
  ruleset, likewise. A `systemctl restart nftables` (not a reload) removes
  every table, the guard and the firewall alike, until it is loaded again;
  the log table comes back right after, through `keisi-egress-nft`. The
  cgroup filters are not affected by any of this.
- If keisi-egress is down, apps in enforce mode reach nothing: they fail
  closed. The first connection starts it again.

## Is the off-site backup good? (`services.keisi.backupCheck`)

For apps on SQLite that Litestream replicates. Litestream can be stopped, or
running and failing, for weeks without anyone noticing: the app works. With
this on, the box proves the backup every 6 hours, by using it:

```nix
services.keisi.backupCheck.purse = {
  maxAgeHours = 26;          # the default
  requireForDeploy = true;   # off by default
};
# which needs what is there already:
services.litestream.settings.dbs = [{ path = "/var/lib/apps/purse/purse.db"; replicas = [ … ]; }];
```

A box that runs an app's Litestream some other way than through
`services.litestream` (a unit and user per app, say) declares it, and the
check reads the copy from there:

```nix
services.keisi.litestreamInstances.purse = {
  package = pkgs.litestream;                        # the one that writes the copy
  configFile = "/etc/litestream/purse.yml";         # with an entry for /var/lib/apps/purse/purse.db; no credentials in it
  environmentFile = "/run/secrets/litestream-env";  # the bucket's credentials; a path outside the Nix store
  unit = "litestream-purse.service";                # what replicates it
};
```

That runs no Litestream and turns no check on, so a module can declare every
app it replicates. A checked app with both this and a `services.litestream`
entry for its database is refused: which copy counts would be a guess.

`keisi-backup-check-<app>` restores the off-site copy (`litestream restore
-integrity-check full`, with the credentials in that `environmentFile`, or
`services.litestream.environmentFile`) and compares everything it holds with a
fresh copy of the live database, taken before and, if they differ, after. Only
a match is a proof. It tries up to five times, ten seconds apart (the copy
runs a second or so behind the app), and then the unit fails. A proof is recorded as
its time in `/var/lib/keisi-backup-check/<app>`, which only root can write; a
failure leaves the last one there.

```
$ sudo keisi-backup-check            # run every check now; or: sudo keisi-backup-check purse
purse: ok, the off-site copy restores and matches
```

It exits non-zero if any of them failed, and says why.

- **`maxAgeHours`**: a proof older than this counts for nothing. One failed
  check changes nothing yet; a day of them does. So replication that stops is
  in the failed unit within 7 hours, and in `backup <app>` and the deploys
  after `maxAgeHours` at most.
- **`requireForDeploy`**: `keisi-deploy` refuses the app (74) unless the last
  proof is recent enough. When it is not, it runs the check once itself and
  looks again (for at most five minutes), so an app is not held up only
  because the box was off, or the option is new. An app that has no database
  yet and was never proven deploys.
- **keisi-hub** asks `backup <app>` and gets the same verdict. After turning
  the option on, run `sudo keisi-backup-check` once: until the first check it
  is `bad never`.
- **Who reads what.** The live database is read as the app's own data user
  (`apps`, or `app-<app>`), never as root and never written. The restore runs
  as `keisi-backup-check`, a user of its own, because an app could look into a
  process of its own user and find the bucket's credentials. With
  `perAppUsers` it runs as `restore-<app>`, a user per app (so the app's name
  has at most 23 characters): what it opens was written by the app, and a flaw
  exploited that way reaches no other app's restored copy or restore. It does
  reach the credentials that app's restore gets, so one key for every app's
  bucket is still one key. Both copies are on disk in directories only those
  users can open, and are removed whatever happens; the check needs about
  twice the database's size in `/var/lib`.
- **What it cannot do.** An app that writes several times a second without a
  pause may never match. A `dir` entry of Litestream's is not enough, the
  database needs a `path` of its own. PostgreSQL has its own check (below).

A box that sets nothing here has none of this.

## PostgreSQL (opt-in, per app)

SQLite stays the default. An app that has outgrown it is listed, and the box
grows a PostgreSQL 19 server for it — on the same box, reached over the unix
socket, with no password and no TCP listener:

```nix
services.keisi.postgres.databases = [ "kirkpatrick" ];
```

For each name this creates a database and an owning role of that name (not a
superuser), lets the shared `apps` OS user (`app-<name>` with
`perAppUsers`) log in as that role and no other
(peer authentication through an ident map), and gives `app@<name>`:

```
APP_DATABASE_URL=postgres:///<name>?host=/run/postgresql&user=<name>
```

so the app needs no secret to find its database. On a shared box (keisi-home)
without `perAppUsers`, every app runs as `apps`, so every app there can log in
as every listed role, just as each can open every other app's SQLite file;
`perAppUsers` (the handbook plan's 2.3) closes both, and then requires every database to be an
app in `services.keisi.apps`. That variable, and an
ordering after PostgreSQL, arrive in a per-instance drop-in
(`app@<name>.service.d/`). The shared `app@` template is not touched, so
unlisted apps keep their exact unit and are not restarted — SQLite and
PostgreSQL apps can share a box.

| Option (`services.keisi.postgres.…`) | Default | |
|---|---|---|
| `databases` | `[ ]` | apps on PostgreSQL; empty = no PostgreSQL at all |
| `package` | `pkgs.postgresql_19` | pinned here, not left to `system.stateVersion` |
| `initdbArgs` | UTF-8, builtin `C.UTF-8` collation, data checksums | applied once, at cluster creation — text sorts by code point, as in SQLite, and does not depend on glibc |
| `sharedBuffers` | `256MB` | memory settings assume a 2 GB box that also runs the app |
| `effectiveCacheSize` | `768MB` | planner hint; allocates nothing |
| `workMem` | `8MB` | per sort/hash step, per connection |
| `maintenanceWorkMem` | `64MB` | VACUUM, CREATE INDEX |
| `maxConnections` | `40` | |

`keisi-deploy` takes its pre-swap snapshot of such an app with `pg_dump -Fc`
into `/var/lib/apps/<app>/backups/<app>-<ts>.dump` (owned by the app's user,
0600, written as that user like the SQLite snapshot), pruned like the SQLite
ones. It logs in as the app's own role through the peer map, not as the
superuser. Without a dump there is no deploy (74), as with the SQLite
snapshot, nor when PostgreSQL does not answer.

### Moving to a new PostgreSQL major

Each major has its own data directory, so changing `package` on a box that
already has a cluster starts a new, **empty** one beside it. The default moved
from 17 to 19 in 2026-12: **a box with a 17 cluster sets
`services.keisi.postgres.package = pkgs.postgresql_17;` before it takes this
keisi-nix**, and moves in a sitting of its own:

1. Stop the app, then `sudo -u postgres pg_dump -Fc -h /run/postgresql <db>`
   to a file, copied off the box.
2. Change `package` and rebuild. The old data directory stays where it is.
   `keisi-pg-stanza` fails until step 4: expected, the repository still
   describes the old cluster.
3. `sudo -u postgres pg_restore --clean --if-exists --no-owner --role=<db>
   --exit-on-error -h /run/postgresql -d <db>` from that file.
4. `sudo keisi-pgbackrest stanza-upgrade`, then `sudo systemctl start
   pgbackrest-default-full`. Backups from before cannot restore the new
   cluster, and nothing else takes the new one's first.
5. Start the app, then `sudo systemctl start keisi-pg-backup-check`.

To go back before step 5, restore the old `package` and rebuild. PostgreSQL 19
needs pgBackRest 2.59 or newer: `overlays.default` brings it (mkHost applies
it), and the module refuses to build without.

### Backups (`services.keisi.postgres.backup`)

The handbook's two mechanisms, for PostgreSQL:

- **pgBackRest → an S3-compatible bucket (R2).** A full backup weekly, a
  differential nightly, and every WAL segment as it closes (`archiveTimeout`,
  60 s — the exposure if the box is lost). Restores to any moment in the last
  `retentionDays` (14). The stanza is created, and a first full backup taken,
  on first boot — no manual step.
- **Nightly `pg_dump -Fc`**, `dump.keepDays` (14) days, in
  `/var/backups/<app>/<date>/<app>.dump` on local disk (0750
  `postgres:postgres`, out of the app user's reach). It runs as the OS user
  `postgres` but logs in as each database's owning role, not the superuser.
  The first one runs right after the first full backup, so a new box passes
  the check within minutes, not the next night.

```nix
services.keisi.postgres.backup = {
  enable = true;
  s3.endpoint = "<account-id>.r2.cloudflarestorage.com";
  s3.bucket = "kirkpatrick-prod-backups"; # one bucket per box
  environmentFile = config.sops.secrets."pgbackrest-env".path;
  check.pingUrlFile = config.sops.secrets."backup-ping-url".path;
};
sops.secrets."pgbackrest-env".restartUnits = [ "postgresql.service" ];
```

`environmentFile` holds the bucket credentials and the repository's
encryption passphrase as pgBackRest's own variables —
`PGBACKREST_REPO1_S3_KEY=…`, `PGBACKREST_REPO1_S3_KEY_SECRET=…` and
`PGBACKREST_REPO1_CIPHER_PASS=…`, plain `NAME=value` lines. The passphrase must
be there before the first boot (a repository cannot be encrypted afterwards),
and a copy must live off the box. PostgreSQL reads it once, at start (archive_command runs
inside it), hence the `restartUnits`.

| Option (`…backup.…`) | Default | |
|---|---|---|
| `s3.endpoint`, `s3.bucket` | — | required |
| `s3.region` | `auto` | R2's region |
| `s3.uriStyle` | `path` | `https://<endpoint>/<bucket>/…` |
| `s3.path` | `/pgbackrest` | prefix inside the bucket |
| `environmentFile` | — | required; a sops secret, never the store |
| `fullSchedule` / `diffSchedule` | Sun 02:30 / Mon–Sat 02:30 | |
| `retentionDays` | `14` | how far back a point-in-time restore always reaches |
| `archiveTimeout` | `60` | seconds |
| `dump.schedule` / `dump.directory` / `dump.keepDays` | 03:30 / `/var/backups` / `14` | |
| `check.schedule` | `*:0/15` | |
| `check.maxBackupAgeHours` / `check.maxDumpAgeHours` | `30` / `30` | |
| `check.maxPendingWal` | `8` | WAL segments waiting to be archived |
| `check.maxDiskUsedPercent` | `80` | data volume and dump volume |
| `check.pingUrl` / `check.pingUrlFile` | — | healthchecks-style URL; prefer the file |

**The check is the point.** `keisi-pg-backup-check` runs every 15 minutes and
fails its unit when the newest backup or dump is too old, when PostgreSQL's
last WAL archive attempt failed or segments are queueing (a failing
archive_command does not stop the database — it fills the disk, and *then* the
database stops), when the stanza is not healthy, or when the disk is filling.
Anything it cannot determine counts as a failure. With a ping URL it pings on
success and `<url>/fail` on failure, so a dead box or a stopped timer raises
the alarm by going quiet.

What is on the box:

```
postgresql.service                  the server; archive_command = pgbackrest archive-push
keisi-pg-stanza.service             first boot: stanza-create, a first full backup, a first dump
pgbackrest-default-{full,diff}      the backup jobs (.timer + .service, from nixpkgs)
keisi-pg-dump                       nightly pg_dump (.timer + .service)
keisi-pg-backup-check               the check (.timer + .service)
sudo keisi-pgbackrest <args>        pgBackRest by hand, with the credentials loaded:
                                      sudo keisi-pgbackrest info
                                      sudo keisi-pgbackrest --postgres … restore
```

Nothing here is a daemon holding stale configuration: pgBackRest re-reads
`/etc/pgbackrest/pgbackrest.conf` on every invocation, and any change to
PostgreSQL's settings changes `postgresql.service` itself, so `nixos-rebuild`
restarts it.

Not yet proven against a real bucket — see the PR that added this for the
list of assumptions to test first.

Secrets are sops-nix (see `../ENV-VARS.md`); dev apps usually need none
(graceful degradation). Local dev is unchanged: `op run --environment <Dev>`.
Full workflow + promotion: `../GITOPS.md`.
